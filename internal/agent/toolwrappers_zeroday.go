package agent

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/0xP4X/drogonclaw-go/internal/shellutil"
	"github.com/openai/openai-go"
)

var reR2Target = regexp.MustCompile(`^[A-Za-z0-9_.$:+@\-\[\]]{1,120}$`)

func (r *ToolRegistry) registerZeroDayWrappers() {
	r.builtins["run_afl"] = func(ctx context.Context, args map[string]any) string {
		target, _ := args["target"].(string)
		inputDir, _ := args["input_dir"].(string)
		outputDir, _ := args["output_dir"].(string)
		dict, _ := args["dict"].(string)
		extra, _ := args["extra_args"].(string)
		durRaw, _ := args["duration_secs"].(float64)
		duration := int(durRaw)
		if target == "" || inputDir == "" {
			return "[Error] target (instrumented binary path) and input_dir are required"
		}
		if duration <= 0 {
			duration = 180
		}
		if duration > 1800 {
			duration = 1800
		}
		if outputDir == "" {
			outputDir = "/workspace/afl_out"
		}
		if out, err := r.sandbox.Execute(ctx, "command -v afl-fuzz 2>/dev/null"); err != nil || strings.TrimSpace(out) == "" {
			return "[afl] afl-fuzz not found in the sandbox. Run install_tool with tool_name 'afl-fuzz' (installs afl++), then compile the target with afl-clang-fast."
		}
		seedCount, _ := r.sandbox.Execute(ctx, fmt.Sprintf("ls -1 %s 2>/dev/null | wc -l", shellutil.Quote(inputDir)))
		if strings.TrimSpace(seedCount) == "0" {
			return fmt.Sprintf("[Error] input_dir %s is empty — seed corpus required", inputDir)
		}
		optional := ""
		if dict != "" {
			optional += " -x " + shellutil.Quote(dict)
		}
		if extra != "" {
			optional += " " + extra
		}
		cmd := fmt.Sprintf("rm -rf %s; mkdir -p %s; AFL_NO_UI=1 AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 timeout %d afl-fuzz -V %d -i %s -o %s -m none%s -- %s @@ > /workspace/afl_run.log 2>&1; true",
			shellutil.Quote(outputDir), shellutil.Quote(outputDir), duration+60, duration, shellutil.Quote(inputDir), shellutil.Quote(outputDir), optional, shellutil.Quote(target))
		_, _ = r.sandbox.Execute(ctx, cmd)

		log, _ := r.sandbox.Execute(ctx, "tail -n 25 /workspace/afl_run.log 2>/dev/null")
		crashes, _ := r.sandbox.Execute(ctx, fmt.Sprintf("find %s -path '*crashes*' -type f ! -name 'README.txt' 2>/dev/null | head -n 40", shellutil.Quote(outputDir)))
		count, _ := r.sandbox.Execute(ctx, fmt.Sprintf("find %s -path '*crashes*' -type f ! -name 'README.txt' 2>/dev/null | wc -l", shellutil.Quote(outputDir)))
		hangs, _ := r.sandbox.Execute(ctx, fmt.Sprintf("find %s -path '*hangs*' -type f ! -name 'README.txt' 2>/dev/null | wc -l", shellutil.Quote(outputDir)))

		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("[AFL++ — %s — %ds]\nCrashes: %s | Hangs: %s\nOutput dir: %s\n", target, duration, strings.TrimSpace(count), strings.TrimSpace(hangs), outputDir))
		if strings.TrimSpace(crashes) != "" {
			sb.WriteString("Crash files:\n" + crashes + "\n")
			sb.WriteString(fmt.Sprintf("Next: run_crash_triage with target=%s and crash_dir pointing at the 'crashes' dir above.\n", target))
		}
		sb.WriteString("--- afl-fuzz log (tail) ---\n" + log)
		return sb.String()
	}

	r.builtins["run_crash_triage"] = func(ctx context.Context, args map[string]any) string {
		target, _ := args["target"].(string)
		crashDir, _ := args["crash_dir"].(string)
		limitRaw, _ := args["limit"].(float64)
		limit := int(limitRaw)
		stdinMode, _ := args["stdin"].(bool)
		wantGdb, _ := args["gdb"].(bool)
		if target == "" || crashDir == "" {
			return "[Error] target (binary path) and crash_dir are required"
		}
		if limit <= 0 {
			limit = 16
		}
		if limit > 40 {
			limit = 40
		}

		listOut, err := r.sandbox.Execute(ctx, fmt.Sprintf("find %s -maxdepth 1 -type f ! -name 'README.txt' 2>/dev/null | sort | head -n %d", shellutil.Quote(crashDir), limit))
		if err != nil || strings.TrimSpace(listOut) == "" {
			return fmt.Sprintf("[Crash Triage] No crash files found in %s", crashDir)
		}
		files := strings.Fields(strings.TrimSpace(listOut))

		hashOut, _ := r.sandbox.Execute(ctx, "sha256sum "+quoteAll(files)+" 2>/dev/null")
		hashes := parseSha256Lines(hashOut)

		type triaged struct {
			file     string
			class    string
			frame    string
			sig      string
			exitCode int
		}
		var unique []triaged
		seenHash := map[string]bool{}
		seenSig := map[string]bool{}
		for _, f := range files {
			if h, ok := hashes[f]; ok {
				if seenHash[h] {
					continue
				}
				seenHash[h] = true
			}
			invocation := fmt.Sprintf("timeout 10 %s %s", shellutil.Quote(target), shellutil.Quote(f))
			if stdinMode {
				invocation = fmt.Sprintf("timeout 10 %s < %s", shellutil.Quote(target), shellutil.Quote(f))
			}
			runOut, _ := r.sandbox.Execute(ctx, fmt.Sprintf("ulimit -c 0; %s 2>&1; printf '\\n__EXIT__%%d\\n' $?", invocation))
			out, code := splitExitMarker(runOut)
			class, frame := classifyCrashOutput(out, code)
			sig := crashSignature(class, frame)
			if seenSig[sig] {
				continue
			}
			seenSig[sig] = true
			unique = append(unique, triaged{file: f, class: class, frame: frame, sig: sig, exitCode: code})
			if len(unique) >= 12 {
				break
			}
		}

		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("=== Crash Triage — %s ===\n", crashDir))
		sb.WriteString(fmt.Sprintf("Inputs analyzed: %d | Unique by content: %d | Unique signatures: %d\n\n", len(files), len(seenHash), len(unique)))
		classCount := map[string]int{}
		for i, u := range unique {
			classCount[u.class]++
			sb.WriteString(fmt.Sprintf("[%d] %s  sig:%s\n    input: %s\n    exit: %d\n", i+1, u.class, u.sig, u.file, u.exitCode))
			if u.frame != "" {
				sb.WriteString("    frame: " + u.frame + "\n")
			}
		}
		if len(classCount) > 0 {
			sb.WriteString("\nBy class: ")
			first := true
			for class, n := range classCount {
				if !first {
					sb.WriteString(", ")
				}
				sb.WriteString(fmt.Sprintf("%s x%d", class, n))
				first = false
			}
			sb.WriteString("\n")
		}

		if wantGdb {
			if gdbOut, _ := r.sandbox.Execute(ctx, "command -v gdb 2>/dev/null"); strings.TrimSpace(gdbOut) != "" {
				for i, u := range unique {
					if i >= 3 {
						break
					}
					runExpr := "run"
					argsExpr := fmt.Sprintf("%s %s", shellutil.Quote(target), shellutil.Quote(u.file))
					if stdinMode {
						runExpr = "run < " + u.file
						argsExpr = shellutil.Quote(target)
					}
					bt, _ := r.sandbox.Execute(ctx, fmt.Sprintf("gdb -batch -q -ex '%s' -ex 'bt 8' --args %s 2>&1 | grep -E '^#[0-9]' | head -n 10", runExpr, argsExpr))
					if strings.TrimSpace(bt) != "" {
						sb.WriteString(fmt.Sprintf("\n--- backtrace [%d] %s ---\n%s", i+1, u.sig, bt))
					}
				}
			}
		}

		sb.WriteString("\nNext: run_ropper / run_one_gadget / run_angr on the target for primitives, binary_gdb_run for a full trace, run_pwntools or write_and_run_script for the PoC.\n")
		return sb.String()
	}

	r.builtins["run_asan"] = func(ctx context.Context, args map[string]any) string {
		source, _ := args["source"].(string)
		outBin, _ := args["output"].(string)
		runArgs, _ := args["run_args"].(string)
		compiler, _ := args["compiler"].(string)
		doRun, _ := args["run"].(bool)
		if source == "" {
			return "[Error] source (path to .c/.cpp in the sandbox) is required"
		}
		if outBin == "" {
			outBin = "/workspace/asan_bin"
		}
		if compiler != "gcc" && compiler != "clang" && compiler != "g++" && compiler != "clang++" {
			compiler = "gcc"
		}
		buildCmd := fmt.Sprintf("%s -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -o %s %s 2>&1 | head -n 120",
			compiler, shellutil.Quote(outBin), shellutil.Quote(source))
		buildOut, buildErr := r.sandbox.Execute(ctx, buildCmd)
		header := fmt.Sprintf("[ASAN build — %s → %s]\n", source, outBin)
		if buildErr != nil || strings.Contains(buildOut, "error:") {
			return header + "Compilation FAILED:\n" + buildOut
		}
		res := header + "Compilation OK (address+undefined sanitizers, -fno-omit-frame-pointer)\n"
		if doRun {
			runOut, _ := r.sandbox.Execute(ctx, fmt.Sprintf("ulimit -c 0; timeout 30 %s %s 2>&1 | head -n 160", shellutil.Quote(outBin), runArgs))
			res += "--- run output ---\n" + runOut
		} else {
			res += fmt.Sprintf("Run it with: %s %s\n", outBin, runArgs)
		}
		return res
	}

	r.builtins["run_radare2"] = func(ctx context.Context, args map[string]any) string {
		binary, _ := args["binary"].(string)
		mode, _ := args["mode"].(string)
		target, _ := args["target"].(string)
		if binary == "" {
			return "[Error] binary is required"
		}
		if mode == "" {
			mode = "info"
		}
		script, scriptErr := r2Script(mode, target)
		if scriptErr != "" {
			return scriptErr
		}
		cmd := fmt.Sprintf("R2=\"$(command -v r2 || command -v rizin)\"; [ -z \"$R2\" ] && { echo MISSING_R2; exit 0; }; timeout 120 \"$R2\" -q -c %s %s 2>&1 | head -n 260", shellutil.Quote(script), shellutil.Quote(binary))
		out, cerr := r.sandbox.Execute(ctx, cmd)
		if cerr != nil {
			return fmt.Sprintf("[r2 Error] %v\nOutput: %s", cerr, out)
		}
		if strings.Contains(out, "MISSING_R2") {
			return "[r2] radare2/rizin not found in the sandbox. Run install_tool with tool_name 'r2' (apt radare2)."
		}
		return fmt.Sprintf("[R2 — %s — %s]\n%s", mode, binary, out)
	}

	r.builtins["run_binwalk"] = func(ctx context.Context, args map[string]any) string {
		binary, _ := args["binary"].(string)
		mode, _ := args["mode"].(string)
		extractDir, _ := args["extract_dir"].(string)
		if binary == "" {
			return "[Error] binary is required"
		}
		if mode == "" {
			mode = "list"
		}
		if out, err := r.sandbox.Execute(ctx, "command -v binwalk 2>/dev/null"); err != nil || strings.TrimSpace(out) == "" {
			return "[binwalk] binwalk not found in the sandbox. Run install_tool with tool_name 'binwalk'."
		}
		switch mode {
		case "list":
			out, err := r.sandbox.Execute(ctx, fmt.Sprintf("binwalk %s 2>&1 | head -n 150", shellutil.Quote(binary)))
			if err != nil {
				return fmt.Sprintf("[binwalk Error] %v\nOutput: %s", err, out)
			}
			return fmt.Sprintf("[binwalk — %s]\n%s", binary, out)
		case "extract":
			if extractDir == "" {
				extractDir = "/workspace/binwalk_extract"
			}
			cmd := fmt.Sprintf("rm -rf %s; cd /workspace && binwalk -e -C %s %s > /workspace/binwalk_extract.log 2>&1; find %s -maxdepth 3 -type f 2>/dev/null | head -n 80",
				shellutil.Quote(extractDir), shellutil.Quote(extractDir), shellutil.Quote(binary), shellutil.Quote(extractDir))
			out, _ := r.sandbox.Execute(ctx, cmd)
			log, _ := r.sandbox.Execute(ctx, "tail -n 10 /workspace/binwalk_extract.log 2>/dev/null")
			return fmt.Sprintf("[binwalk extract — %s]\n%s\n--- log tail ---\n%s", binary, out, log)
		default:
			return "[Error] mode must be list or extract"
		}
	}

	r.builtins["run_yara"] = func(ctx context.Context, args map[string]any) string {
		rules, _ := args["rules"].(string)
		target, _ := args["target"].(string)
		if rules == "" || target == "" {
			return "[Error] rules (path to .yar/.yara) and target (file or dir) are required"
		}
		if out, err := r.sandbox.Execute(ctx, "command -v yara 2>/dev/null"); err != nil || strings.TrimSpace(out) == "" {
			return "[yara] yara not found in the sandbox. Run install_tool with tool_name 'yara'."
		}
		out, err := r.sandbox.Execute(ctx, fmt.Sprintf("yara -r %s %s 2>&1 | head -n 200", shellutil.Quote(rules), shellutil.Quote(target)))
		if err != nil {
			return fmt.Sprintf("[yara Error] %v\nOutput: %s", err, out)
		}
		if strings.TrimSpace(out) == "" {
			return fmt.Sprintf("[yara] No matches for rules %s against %s", rules, target)
		}
		return fmt.Sprintf("[YARA — %s → %s]\n%s", rules, target, out)
	}

	r.builtins["run_gau"] = func(ctx context.Context, args map[string]any) string {
		domain, _ := args["domain"].(string)
		maxRaw, _ := args["max"].(float64)
		maxLines := int(maxRaw)
		subs, _ := args["subs"].(bool)
		if domain == "" {
			return "[Error] domain is required"
		}
		if maxLines <= 0 {
			maxLines = 150
		}
		if out, err := r.sandbox.Execute(ctx, "command -v gau 2>/dev/null"); err != nil || strings.TrimSpace(out) == "" {
			return "[gau] gau not found in the sandbox. Run install_tool with tool_name 'gau'."
		}
		subsFlag := ""
		if subs {
			subsFlag = "--subs "
		}
		out, err := r.sandbox.Execute(ctx, fmt.Sprintf("gau --threads 4 %s%s 2>/dev/null | sort -u | head -n %d", subsFlag, shellutil.Quote(domain), maxLines))
		if err != nil {
			return fmt.Sprintf("[gau Error] %v\nOutput: %s", err, out)
		}
		if strings.TrimSpace(out) == "" {
			return fmt.Sprintf("[gau] No archived URLs found for %s", domain)
		}
		return fmt.Sprintf("[GAU — archived URLs — %s]\n%s", domain, out)
	}
}

func r2Script(mode, target string) (string, string) {
	needsTarget := func(m string) string {
		if !reR2Target.MatchString(target) {
			return "[Error] " + m + " requires a 'target' — a symbol or address matching [A-Za-z0-9_.$:+@-[]]"
		}
		return ""
	}
	switch mode {
	case "info":
		return "iI;ie", ""
	case "entry":
		return "ie;pdf @ entry0", ""
	case "sections":
		return "iS", ""
	case "imports":
		return "ii", ""
	case "exports":
		return "iE", ""
	case "strings":
		return "iz", ""
	case "functions":
		return "aaa;afl", ""
	case "disasm":
		if err := needsTarget("disasm"); err != "" {
			return "", err
		}
		return fmt.Sprintf("aaa;s %s;pdf", target), ""
	case "xrefs":
		if err := needsTarget("xrefs"); err != "" {
			return "", err
		}
		return fmt.Sprintf("aaa;s %s;axt", target), ""
	case "decompile":
		if err := needsTarget("decompile"); err != "" {
			return "", err
		}
		return fmt.Sprintf("aaa;s %s;pdc", target), ""
	default:
		return "", "[Error] mode must be one of: info, entry, sections, imports, exports, strings, functions, disasm, xrefs, decompile"
	}
}

func zeroDayWrapperDefinitions() []openai.ChatCompletionToolParam {
	return []openai.ChatCompletionToolParam{
		{
			Type: "function",
			Function: openai.FunctionDefinitionParam{
				Name:        "run_afl",
				Description: openai.String("Run AFL++ coverage-guided fuzzing against an instrumented binary in the sandbox (compile with afl-clang-fast). Returns crash/hang counts and crash file paths. Installs via install_tool 'afl-fuzz'."),
				Parameters: openai.FunctionParameters{
					"type": "object",
					"properties": map[string]interface{}{
						"target":        map[string]interface{}{"type": "string", "description": "Path to the instrumented binary in the sandbox"},
						"input_dir":     map[string]interface{}{"type": "string", "description": "Seed corpus directory"},
						"output_dir":    map[string]interface{}{"type": "string", "description": "AFL output dir (default /workspace/afl_out)"},
						"duration_secs": map[string]interface{}{"type": "integer", "description": "Fuzz duration in seconds (default 180, cap 1800)"},
						"dict":          map[string]interface{}{"type": "string", "description": "Optional dictionary file (-x)"},
						"extra_args":    map[string]interface{}{"type": "string", "description": "Optional extra afl-fuzz flags"},
					},
					"required": []string{"target", "input_dir"},
				},
			},
		},
		{
			Type: "function",
			Function: openai.FunctionDefinitionParam{
				Name:        "run_crash_triage",
				Description: openai.String("Replay and classify crash files: dedupes by sha256 + crash signature, extracts top frame, classifies ASAN/UBSAN/signals, optional gdb backtraces. Use after run_afl."),
				Parameters: openai.FunctionParameters{
					"type": "object",
					"properties": map[string]interface{}{
						"target":    map[string]interface{}{"type": "string", "description": "Path to the target binary in the sandbox"},
						"crash_dir": map[string]interface{}{"type": "string", "description": "Directory containing crash inputs"},
						"limit":     map[string]interface{}{"type": "integer", "description": "Max crash files to analyze (default 16, cap 40)"},
						"stdin":     map[string]interface{}{"type": "boolean", "description": "Feed input via stdin instead of argv (default false)"},
						"gdb":       map[string]interface{}{"type": "boolean", "description": "Collect gdb backtraces for the first 3 unique crashes (default false)"},
					},
					"required": []string{"target", "crash_dir"},
				},
			},
		},
		{
			Type: "function",
			Function: openai.FunctionDefinitionParam{
				Name:        "run_asan",
				Description: openai.String("Compile C/C++ source with AddressSanitizer + UBSan and optionally run it. Primary harness builder for fuzzing and exploit development."),
				Parameters: openai.FunctionParameters{
					"type": "object",
					"properties": map[string]interface{}{
						"source":   map[string]interface{}{"type": "string", "description": "Path to .c/.cpp in the sandbox"},
						"output":   map[string]interface{}{"type": "string", "description": "Output binary path (default /workspace/asan_bin)"},
						"compiler": map[string]interface{}{"type": "string", "description": "gcc | clang | g++ | clang++ (default gcc)"},
						"run":      map[string]interface{}{"type": "boolean", "description": "Run the binary after a successful build (default false)"},
						"run_args": map[string]interface{}{"type": "string", "description": "Arguments when run=true"},
					},
					"required": []string{"source"},
				},
			},
		},
		{
			Type: "function",
			Function: openai.FunctionDefinitionParam{
				Name:        "run_radare2",
				Description: openai.String("Reverse engineering via radare2/rizin: info, entry, sections, imports, exports, strings, functions, disasm, xrefs, decompile (pdc). Fast static triage and primitive hunting."),
				Parameters: openai.FunctionParameters{
					"type": "object",
					"properties": map[string]interface{}{
						"binary": map[string]interface{}{"type": "string", "description": "Path to binary in the sandbox"},
						"mode":   map[string]interface{}{"type": "string", "description": "info | entry | sections | imports | exports | strings | functions | disasm | xrefs | decompile"},
						"target": map[string]interface{}{"type": "string", "description": "Symbol or address (required for disasm/xrefs/decompile), e.g. sym.main or 0x401186"},
					},
					"required": []string{"binary"},
				},
			},
		},
		{
			Type: "function",
			Function: openai.FunctionDefinitionParam{
				Name:        "run_binwalk",
				Description: openai.String("Firmware/binary signature scan and extraction: list embedded filesystems, kernels, compressed blobs, or extract them for deeper RE."),
				Parameters: openai.FunctionParameters{
					"type": "object",
					"properties": map[string]interface{}{
						"binary":      map[string]interface{}{"type": "string", "description": "Path to the binary/firmware image"},
						"mode":        map[string]interface{}{"type": "string", "description": "list (default) | extract"},
						"extract_dir": map[string]interface{}{"type": "string", "description": "Extraction dir (default /workspace/binwalk_extract)"},
					},
					"required": []string{"binary"},
				},
			},
		},
		{
			Type: "function",
			Function: openai.FunctionDefinitionParam{
				Name:        "run_yara",
				Description: openai.String("Scan files/directories with YARA rules — malware patterns, obfuscation signatures, embedded IOCs during RE and forensics."),
				Parameters: openai.FunctionParameters{
					"type": "object",
					"properties": map[string]interface{}{
						"rules":  map[string]interface{}{"type": "string", "description": "Path to .yar/.yara rules in the sandbox"},
						"target": map[string]interface{}{"type": "string", "description": "File or directory to scan"},
					},
					"required": []string{"rules", "target"},
				},
			},
		},
		{
			Type: "function",
			Function: openai.FunctionDefinitionParam{
				Name:        "run_gau",
				Description: openai.String("Fetch known URLs for a domain from Wayback/CommonCrawl/OTX via gau — historical endpoints, parameters, and forgotten assets for attack-surface mapping."),
				Parameters: openai.FunctionParameters{
					"type": "object",
					"properties": map[string]interface{}{
						"domain": map[string]interface{}{"type": "string", "description": "Domain to fetch archived URLs for"},
						"max":    map[string]interface{}{"type": "integer", "description": "Max URLs (default 150)"},
						"subs":   map[string]interface{}{"type": "boolean", "description": "Include subdomains (--subs)"},
					},
					"required": []string{"domain"},
				},
			},
		},
	}
}
