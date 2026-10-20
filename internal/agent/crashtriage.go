package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/0xP4X/drogonclaw-go/internal/shellutil"
)

var (
	reCrashFrame  = regexp.MustCompile(`(?m)^\s*#0\s+0x[0-9a-fA-F]+\s+in\s+(.+)$`)
	reASANSummary = regexp.MustCompile(`(?m)^SUMMARY:\s*(.+)$`)
	reUBSanIssue  = regexp.MustCompile(`runtime error:\s*([^\n]+)`)
)

func classifyCrashOutput(out string, exitCode int) (string, string) {
	lower := strings.ToLower(out)
	class := ""
	switch {
	case strings.Contains(lower, "heap-buffer-overflow"):
		class = "heap-buffer-overflow (ASAN)"
	case strings.Contains(lower, "stack-buffer-overflow"):
		class = "stack-buffer-overflow (ASAN)"
	case strings.Contains(lower, "global-buffer-overflow"):
		class = "global-buffer-overflow (ASAN)"
	case strings.Contains(lower, "use-after-free"):
		class = "use-after-free (ASAN)"
	case strings.Contains(lower, "double-free"):
		class = "double-free (ASAN)"
	case strings.Contains(lower, "alloc-dealloc-mismatch"):
		class = "alloc-dealloc-mismatch (ASAN)"
	case strings.Contains(lower, "stack-overflow"):
		class = "stack-overflow (ASAN)"
	case strings.Contains(lower, "stack smashing detected"):
		class = "stack smashing"
	case strings.Contains(lower, "malloc(): corrupted") || strings.Contains(lower, "free(): invalid") ||
		strings.Contains(lower, "corrupted top size") || strings.Contains(lower, "corrupted size vs. prev_size"):
		class = "heap corruption"
	case reUBSanIssue.MatchString(out):
		m := reUBSanIssue.FindStringSubmatch(out)
		class = "ubsan: " + strings.TrimSpace(m[1])
		if len(class) > 90 {
			class = class[:90] + "…"
		}
	case strings.Contains(lower, "segv on unknown address") || strings.Contains(lower, "sigsegv") || exitCode == 139:
		class = "segfault (SIGSEGV)"
	case strings.Contains(lower, "sigabrt") || exitCode == 134:
		class = "abort (SIGABRT)"
	case strings.Contains(lower, "sigfpe") || exitCode == 136:
		class = "arithmetic (SIGFPE)"
	case strings.Contains(lower, "sigill") || exitCode == 132:
		class = "illegal instruction (SIGILL)"
	case exitCode == 124:
		class = "hang/timeout"
	case exitCode == 0:
		class = "no crash (exit 0)"
	default:
		class = fmt.Sprintf("unknown (exit %d)", exitCode)
	}

	frame := ""
	if m := reCrashFrame.FindStringSubmatch(out); len(m) == 2 {
		frame = strings.TrimSpace(m[1])
	} else if m := reASANSummary.FindStringSubmatch(out); len(m) == 2 {
		frame = strings.TrimSpace(m[1])
	}
	if len(frame) > 100 {
		frame = frame[:100] + "…"
	}
	return class, frame
}

func crashSignature(class, frame string) string {
	sum := sha256.Sum256([]byte(class + "|" + frame))
	return hex.EncodeToString(sum[:])[:10]
}

func splitExitMarker(out string) (string, int) {
	idx := strings.LastIndex(out, "__EXIT__")
	if idx < 0 {
		return out, -1
	}
	tail := strings.TrimSpace(out[idx+len("__EXIT__"):])
	if nl := strings.IndexByte(tail, '\n'); nl >= 0 {
		tail = tail[:nl]
	}
	code, err := strconv.Atoi(strings.TrimSpace(tail))
	if err != nil {
		code = -1
	}
	return strings.TrimRight(out[:idx], "\n"), code
}

func parseSha256Lines(raw string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && len(fields[0]) == 64 {
			out[fields[1]] = fields[0]
		}
	}
	return out
}

func quoteAll(items []string) string {
	quoted := make([]string, 0, len(items))
	for _, item := range items {
		quoted = append(quoted, shellutil.Quote(item))
	}
	return strings.Join(quoted, " ")
}
