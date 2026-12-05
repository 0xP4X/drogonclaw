package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xP4X/drogonclaw-go/internal/sandbox"
)

func TestCoderToolsetExposesCodingSurfaceOnly(t *testing.T) {
	r := NewToolRegistry(nil, nil, nil, nil, nil, nil, nil)
	if !r.CoderMode() {
		t.Fatal("coder toolset must be the default")
	}
	defs := r.Definitions()
	names := make(map[string]bool, len(defs))
	for _, d := range defs {
		names[d.Function.Name] = true
	}
	for _, want := range []string{"shell_execute", "read_file", "write_file", "edit_file", "list_files", "glob_files", "search_text", "ctf_triage", "catch_shell", "shell_session_exec", "web_search", "fetch_url", "todo_write", "update_neural_memory", "ask_operator"} {
		if !names[want] {
			t.Errorf("coder toolset missing %s", want)
		}
	}
	for _, hidden := range []string{"run_nmap", "run_nuclei", "run_sqlmap", "spawn_subagent", "run_parallel_subagents"} {
		if names[hidden] {
			t.Errorf("coder toolset should not advertise %s", hidden)
		}
	}
	if len(defs) > 16 {
		t.Errorf("coder toolset is too large (%d tools); it should stay focused", len(defs))
	}
}

func TestSetToolsetRestoresArsenalCatalog(t *testing.T) {
	r := NewToolRegistry(nil, nil, nil, nil, nil, nil, nil)
	r.SetToolset("arsenal")
	if r.CoderMode() {
		t.Fatal("expected arsenal mode")
	}
	defs := r.Definitions()
	names := make(map[string]bool, len(defs))
	for _, d := range defs {
		names[d.Function.Name] = true
	}
	if !names["run_nmap"] || !names["run_nuclei"] || !names["spawn_subagent"] {
		t.Fatal("arsenal toolset must expose the curated wrapper catalog")
	}
	r.SetToolset("coder")
	if !r.CoderMode() {
		t.Fatal("expected coder mode after switching back")
	}
}

func TestCoderModeLetsShellRunSecurityBinaries(t *testing.T) {
	r := &ToolRegistry{graph: nil}
	msg := r.gateToolExecution("shell_execute", map[string]any{"command": "nmap -sV 10.10.10.10"})
	if msg != "" {
		t.Fatalf("coder mode must not redirect shell nmap to a wrapper, got %q", msg)
	}
}

func TestFileToolsRoundTrip(t *testing.T) {
	sb, _ := sandbox.New()
	if err := sb.Initialize(context.Background(), true); err != nil {
		t.Skipf("native sandbox unavailable: %v", err)
	}
	r := NewToolRegistry(nil, sb, nil, nil, nil, nil, nil)
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "exploit.py")

	out := r.Execute(ctx, "write_file", `{"path":"`+path+`","content":"print('hello')\n# payload\n"}`)
	if !strings.Contains(out, "[Written]") {
		t.Fatalf("write_file failed: %s", out)
	}

	out = r.Execute(ctx, "read_file", `{"path":"`+path+`","offset":1,"limit":1}`)
	if strings.TrimSpace(out) != "print('hello')" {
		t.Fatalf("read_file returned %q", out)
	}

	out = r.Execute(ctx, "edit_file", `{"path":"`+path+`","old_string":"print('hello')","new_string":"print('pwned')"}`)
	if !strings.Contains(out, "[Edited]") {
		t.Fatalf("edit_file failed: %s", out)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), "print('pwned')") {
		t.Fatalf("edit was not persisted: %s", content)
	}

	out = r.Execute(ctx, "search_text", `{"pattern":"pwned","path":"`+dir+`"}`)
	if !strings.Contains(out, "exploit.py") {
		t.Fatalf("search_text did not find the edited file: %s", out)
	}

	out = r.Execute(ctx, "glob_files", `{"pattern":"*.py","path":"`+dir+`"}`)
	if !strings.Contains(out, "exploit.py") {
		t.Fatalf("glob_files did not find the file: %s", out)
	}
}

func TestShellExecutePreservesOutputOnFailure(t *testing.T) {
	sb, _ := sandbox.New()
	if err := sb.Initialize(context.Background(), true); err != nil {
		t.Skipf("native sandbox unavailable: %v", err)
	}
	r := NewToolRegistry(nil, sb, nil, nil, nil, nil, nil)
	out := r.Execute(context.Background(), "shell_execute", `{"command":"echo useful-evidence; exit 3"}`)
	if !strings.Contains(out, "useful-evidence") {
		t.Fatalf("non-zero exit output was discarded: %s", out)
	}
	if !strings.Contains(out, "[Exit Status]") {
		t.Fatalf("failure marker missing: %s", out)
	}
	flagOut := r.Execute(context.Background(), "shell_execute", `{"command":"echo flag{nonzero_still_counts}; exit 3"}`)
	if verified, _, _ := r.EvaluateTool("shell_execute", flagOut); !verified {
		t.Fatal("a real flag in non-zero-exit output must remain verified evidence")
	}
}

func TestCoderShellDoesNotReuseStaleResults(t *testing.T) {
	sb, _ := sandbox.New()
	if err := sb.Initialize(context.Background(), true); err != nil {
		t.Skipf("native sandbox unavailable: %v", err)
	}
	r := NewToolRegistry(nil, sb, nil, nil, nil, nil, nil)
	cmd := `{"command":"echo rerun-me"}`
	first := r.Execute(context.Background(), "shell_execute", cmd)
	second := r.Execute(context.Background(), "shell_execute", cmd)
	if strings.HasPrefix(first, "[Dedup]") || strings.HasPrefix(second, "[Dedup]") {
		t.Fatalf("coder mode must re-execute legitimate retries: first=%q second=%q", first, second)
	}
}

func TestCTFTriageFindsFlag(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "flag.txt"), []byte("prefix flag{c0der_m0de_works} suffix"), 0644); err != nil {
		t.Fatal(err)
	}
	r := NewToolRegistry(nil, nil, nil, nil, nil, nil, nil)
	out := r.Execute(context.Background(), "ctf_triage", `{"path":"`+dir+`"}`)
	if !strings.Contains(out, "flag{c0der_m0de_works}") {
		t.Fatalf("ctf_triage did not surface the flag: %s", out)
	}
	if !strings.Contains(out, "state=verified") {
		t.Fatalf("ctf_triage did not report verified state: %s", out)
	}
}

func TestSanitizeToolOutputPreservesExactOutput(t *testing.T) {
	in := `<html><script>var payload = "<img src=x onerror=alert(1)>";</script></html> flag{x}</html>`
	out := sanitizeToolOutput(in)
	if out != in {
		t.Fatalf("tool output was altered:\n got: %q\nwant: %q", out, in)
	}
}

func TestCTFObjectiveDetection(t *testing.T) {
	for _, q := range []string{
		"Solve this CTF web challenge and capture the flag",
		"find the flag in ./challenge",
		"pwn this binary, flag is in /flag.txt",
	} {
		if !isCTFObjective(q) {
			t.Errorf("expected CTF objective: %q", q)
		}
	}
	for _, q := range []string{
		"explain how a CTF works",
		"scan 10.0.0.0/24 for open ports",
	} {
		if isCTFObjective(q) {
			t.Errorf("expected non-CTF objective: %q", q)
		}
	}
}

func TestCapToolOutputKeepsHeadAndTail(t *testing.T) {
	in := strings.Repeat("A", 1000) + "MIDDLE" + strings.Repeat("Z", 1000)
	out := capToolOutput(in, 400)
	if !strings.HasPrefix(out, "A") || !strings.HasSuffix(out, "Z") {
		t.Fatalf("capToolOutput lost an end: %q", out)
	}
	if len(out) > 400+200 {
		t.Fatalf("capToolOutput exceeded its budget: %d", len(out))
	}
	if !strings.Contains(out, "truncated") {
		t.Fatal("capToolOutput did not mark the truncation")
	}
}

func TestCoderModeAllowsCaughtShellSession(t *testing.T) {
	r := &ToolRegistry{}
	msg := r.gateToolExecution("shell_session_exec", map[string]any{"session_id": "s1", "command": "id"})
	if msg != "" {
		t.Fatalf("coder mode must allow an already-caught reverse shell, got %q", msg)
	}
}
