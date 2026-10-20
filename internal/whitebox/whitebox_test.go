package whitebox

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xP4X/drogonclaw-go/internal/agent"
	"github.com/0xP4X/drogonclaw-go/internal/memory"
	"github.com/0xP4X/drogonclaw-go/internal/planner"
)

func TestSeverityFromText(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want Severity
	}{
		{"critical keyword", "CRITICAL: exposed admin panel", SeverityCritical},
		{"rce word", "possible rce in upload handler", SeverityCritical},
		{"remote code execution", "Remote Code Execution via template", SeverityCritical},
		{"command execution", "command execution observed", SeverityCritical},
		{"high keyword", "high risk finding", SeverityHigh},
		{"sqli word", "Sqli detected in id parameter", SeverityHigh},
		{"sql injection phrase", "SQL injection in login form", SeverityHigh},
		{"authentication bypass", "Authentication Bypass via cookie", SeverityHigh},
		{"medium keyword", "medium severity issue", SeverityMedium},
		{"xss word", "stored XSS in profile", SeverityMedium},
		{"ssrf word", "SSRF through image URL", SeverityMedium},
		{"csrf word", "missing CSRF token", SeverityMedium},
		{"idor word", "IDOR on /api/orders", SeverityMedium},
		{"empty", "", SeverityLow},
		{"informational", "informational banner disclosure", SeverityLow},
		{"low keyword", "low risk configuration note", SeverityLow},
		{"rce inside resource", "resource limit reached", SeverityLow},
		{"critically", "critically flawed but not matching", SeverityLow},
		{"sqli inside nosqli", "nosqli parser warning", SeverityLow},
		{"critical wins precedence", "critical reflected xss", SeverityCritical},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := severityFromText(tc.in); got != tc.want {
				t.Fatalf("severityFromText(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestContainsWord(t *testing.T) {
	cases := []struct {
		name     string
		haystack string
		token    string
		want     bool
	}{
		{"standalone start", "rce found", "rce", true},
		{"standalone end", "found rce", "rce", true},
		{"punctuation boundaries", "found (rce).", "rce", true},
		{"hyphen boundary", "pre-rce", "rce", true},
		{"trailing hyphen", "rce-2", "rce", true},
		{"embedded prefix", "resource", "rce", false},
		{"embedded suffix", "rce2", "rce", false},
		{"underscore boundary", "x_rce", "rce", false},
		{"uppercase boundary", "XRCE", "rce", false},
		{"case sensitive", "RCE", "rce", false},
		{"later standalone", "resource rce", "rce", true},
		{"absent", "nothing here", "rce", false},
		{"empty haystack", "", "rce", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := containsWord(tc.haystack, tc.token); got != tc.want {
				t.Fatalf("containsWord(%q, %q) = %v, want %v", tc.haystack, tc.token, got, tc.want)
			}
		})
	}
}

func TestCveRef(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"plain", "CVE-2023-1234", "CVE-2023-1234"},
		{"embedded", "prefix CVE-2021-44228 suffix", "CVE-2021-44228"},
		{"first of many", "CVE-2020-1111 and CVE-2021-2222", "CVE-2020-1111"},
		{"in url", "http://example.test/CVE-2019-12345/detail", "CVE-2019-12345"},
		{"long sequence", "CVE-2023-12345678", "CVE-2023-12345678"},
		{"word prefix", "xCVE-2023-1234", ""},
		{"lowercase", "cve-2020-1234", ""},
		{"too few digits", "CVE-2020-12", ""},
		{"missing sequence", "CVE-2020", ""},
		{"empty", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := cveRef(tc.in); got != tc.want {
				t.Fatalf("cveRef(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestCallInvokesTool(t *testing.T) {
	tools := &agent.ToolRegistry{}
	calls := 0
	out := call(context.Background(), tools, "web_probe", map[string]any{"url": "http://127.0.0.1:9"}, &calls)
	if calls != 1 {
		t.Fatalf("call count = %d, want 1", calls)
	}
	if strings.TrimSpace(out) == "" {
		t.Fatal("call should return tool output")
	}
}

func TestRunRequiresTargetOrRepo(t *testing.T) {
	rep, err := Run(context.Background(), Config{}, nil, nil, nil)
	if err == nil {
		t.Fatal("Run with empty config must fail")
	}
	if rep != nil {
		t.Fatalf("Run with empty config returned report: %+v", rep)
	}
	if !strings.Contains(err.Error(), "provide at least one") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestRunTargetOnly(t *testing.T) {
	t.Chdir(t.TempDir())
	graph := memory.NewGraph("wb-run-target")
	cfg := Config{TargetURL: "http://127.0.0.1:9", SessionID: "wb-run-target"}
	rep, err := Run(context.Background(), cfg, &agent.ToolRegistry{}, graph, nil)
	if err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
	if rep.TargetURL != cfg.TargetURL || rep.SessionID != cfg.SessionID {
		t.Fatalf("report metadata mismatch: %+v", rep)
	}
	if rep.RepoPath != "" {
		t.Fatalf("RepoPath = %q, want empty", rep.RepoPath)
	}
	if len(rep.Findings) != 0 {
		t.Fatalf("expected no findings without tool support, got %d", len(rep.Findings))
	}
	if rep.ToolCalls != 13 {
		t.Fatalf("ToolCalls = %d, want 13", rep.ToolCalls)
	}
	if rep.Started.IsZero() || rep.Finished.IsZero() || rep.Finished.Before(rep.Started) {
		t.Fatalf("invalid timestamps: started=%v finished=%v", rep.Started, rep.Finished)
	}
	if got := planner.New(graph).Pending(); got != 1 {
		t.Fatalf("pending tasks = %d, want 1 unstarted verify task", got)
	}
}

func TestRunTargetWithVerify(t *testing.T) {
	t.Chdir(t.TempDir())
	graph := memory.NewGraph("wb-run-verify")
	cfg := Config{TargetURL: "http://127.0.0.1:9", SessionID: "wb-run-verify", Verify: true}
	rep, err := Run(context.Background(), cfg, &agent.ToolRegistry{}, graph, nil)
	if err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
	if rep.ToolCalls != 13 {
		t.Fatalf("ToolCalls = %d, want 13", rep.ToolCalls)
	}
	if got := planner.New(graph).Pending(); got != 0 {
		t.Fatalf("pending tasks = %d, want 0", got)
	}
}

func TestRunRepoOnly(t *testing.T) {
	t.Chdir(t.TempDir())
	graph := memory.NewGraph("wb-run-repo")
	cfg := Config{RepoPath: "/definitely/missing/repo", SessionID: "wb-run-repo"}
	rep, err := Run(context.Background(), cfg, &agent.ToolRegistry{}, graph, nil)
	if err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
	if rep.RepoPath != cfg.RepoPath {
		t.Fatalf("RepoPath = %q, want %q", rep.RepoPath, cfg.RepoPath)
	}
	if len(rep.Findings) != 0 {
		t.Fatalf("expected no findings, got %d", len(rep.Findings))
	}
	if rep.ToolCalls != 1 {
		t.Fatalf("ToolCalls = %d, want 1", rep.ToolCalls)
	}
	if got := planner.New(graph).Pending(); got != 0 {
		t.Fatalf("pending tasks = %d, want 0", got)
	}
}

func TestRunResumeSkipsCompletedPhases(t *testing.T) {
	t.Chdir(t.TempDir())
	graph := memory.NewGraph("wb-run-resume")
	pl := planner.New(graph)
	pl.BuildWhiteboxPlan("http://127.0.0.1:9", "")
	for _, class := range []string{"recon", "injection", "xss", "ssrf", "authn", "authz"} {
		task := pl.TaskByClass(class)
		if task == nil {
			t.Fatalf("missing planned task for class %q", class)
		}
		pl.MarkDone(task.ID, "completed earlier")
	}
	cfg := Config{TargetURL: "http://127.0.0.1:9", SessionID: "wb-run-resume"}
	rep, err := Run(context.Background(), cfg, &agent.ToolRegistry{}, graph, nil)
	if err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
	if rep.ToolCalls != 0 {
		t.Fatalf("resumed run executed %d tool calls, want 0", rep.ToolCalls)
	}
	if len(rep.Findings) != 0 {
		t.Fatalf("resumed run produced findings: %+v", rep.Findings)
	}
	if got := planner.New(graph).Pending(); got != 1 {
		t.Fatalf("pending tasks = %d, want 1", got)
	}
}

func TestRunCollectsSASTFindings(t *testing.T) {
	tools := sastTestRegistry(t)
	repo := writeVulnerableRepo(t)
	graph := memory.NewGraph("wb-run-sast")
	cfg := Config{RepoPath: repo, SessionID: "wb-run-sast"}
	rep, err := Run(context.Background(), cfg, tools, graph, nil)
	if err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
	if rep.ToolCalls != 1 {
		t.Fatalf("ToolCalls = %d, want 1", rep.ToolCalls)
	}
	if len(rep.Findings) != 1 {
		t.Fatalf("findings = %d, want 1: %+v", len(rep.Findings), rep.Findings)
	}
	f := rep.Findings[0]
	if f.Source != "sast" || f.Class != "injection" || f.Verified {
		t.Fatalf("unexpected finding: %+v", f)
	}
	if f.Location != filepath.Join(repo, "app.py")+":2" {
		t.Fatalf("Location = %q, want app.py:2", f.Location)
	}
	if got := planner.New(graph).Pending(); got != 0 {
		t.Fatalf("pending tasks = %d, want 0", got)
	}
}

func TestRunSkipsUnverifiedFindingsForLoot(t *testing.T) {
	tools := sastTestRegistry(t)
	repo := writeVulnerableRepo(t)
	loot, err := memory.NewLootDB()
	if err != nil {
		t.Fatalf("NewLootDB: %v", err)
	}
	defer loot.Close()
	graph := memory.NewGraph("wb-run-loot")
	cfg := Config{RepoPath: repo, SessionID: "wb-run-loot"}
	rep, err := Run(context.Background(), cfg, tools, graph, loot)
	if err != nil {
		t.Fatalf("Run returned error: %v", err)
	}
	if len(rep.Findings) != 1 || rep.Findings[0].Verified {
		t.Fatalf("expected one unverified finding, got %+v", rep.Findings)
	}
	findings, err := loot.Findings(10)
	if err != nil {
		t.Fatalf("loot.Findings: %v", err)
	}
	if len(findings.Items) != 0 {
		t.Fatalf("unverified finding leaked into loot DB: %+v", findings.Items)
	}
}

func sastTestRegistry(t *testing.T) *agent.ToolRegistry {
	t.Helper()
	t.Chdir(t.TempDir())
	t.Setenv("PATH", filepath.Join(t.TempDir(), "empty-path"))
	return agent.NewToolRegistry(nil, nil, nil, nil, nil, nil, nil)
}

func writeVulnerableRepo(t *testing.T) string {
	t.Helper()
	repo := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatalf("create repo: %v", err)
	}
	src := "def handler(request):\n    eval(request.GET[\"code\"])\n"
	if err := os.WriteFile(filepath.Join(repo, "app.py"), []byte(src), 0o644); err != nil {
		t.Fatalf("write source: %v", err)
	}
	return repo
}
