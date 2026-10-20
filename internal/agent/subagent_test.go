package agent

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestSubagentManagerExecuteParallel(t *testing.T) {
	// Test with a simple mock - just verify the structure works
	sm := NewSubagentManager(nil, nil, 2)
	if sm.maxConc != 2 {
		t.Errorf("maxConc = %d, want 2", sm.maxConc)
	}
}

func TestStandardReconTasks(t *testing.T) {
	tasks := StandardReconTasks("10.0.0.1")
	if len(tasks) != 3 {
		t.Fatalf("Expected 3 tasks, got %d", len(tasks))
	}

	ids := make(map[string]bool)
	for _, task := range tasks {
		ids[task.ID] = true
		if task.Tool == "run_subfinder" {
			if task.Args["domain"] != "10.0.0.1" {
				t.Errorf("Task %s must pass domain, got %v", task.ID, task.Args)
			}
			continue
		}
		if task.Args["target"] != "10.0.0.1" {
			t.Errorf("Task %s has wrong target: %v", task.ID, task.Args["target"])
		}
	}

	if !ids["port_scan"] || !ids["subdomain_enum"] || !ids["web_recon"] {
		t.Errorf("Missing expected tasks: %v", ids)
	}
}

func TestFullWebReconTasks(t *testing.T) {
	tasks := FullWebReconTasks("example.com")
	if len(tasks) != 5 {
		t.Fatalf("Expected 5 tasks, got %d", len(tasks))
	}

	// Check dependencies exist
	for _, task := range tasks {
		for _, dep := range task.DependsOn {
			found := false
			for _, other := range tasks {
				if other.ID == dep {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("Task %s depends on non-existent task %s", task.ID, dep)
			}
		}
	}
}

func TestCloudTasks(t *testing.T) {
	tasks := CloudTasks("aws-target.com")
	if len(tasks) != 3 {
		t.Fatalf("Expected 3 tasks, got %d", len(tasks))
	}
}

func TestFormatResultsForLLM(t *testing.T) {
	results := []SubagentResult{
		{TaskID: "scan1", Tool: "nmap", Output: "80/open", Duration: 5 * time.Second},
		{TaskID: "scan2", Tool: "httpx", Output: "Status: 200", Duration: 3 * time.Second},
	}

	output := FormatResultsForLLM(results)
	if output == "" {
		t.Error("Expected non-empty output")
	}
}

func TestFormatResultsForLLMReportsFailure(t *testing.T) {
	results := []SubagentResult{
		{TaskID: "scan1", Tool: "nmap", Output: "[nmap Error] command not found", Error: fmt.Errorf("[nmap Error] command not found")},
		{TaskID: "scan2", Tool: "httpx", Output: "[httpx Error] not installed", Error: fmt.Errorf("[httpx Error] not installed")},
	}
	output := FormatResultsForLLM(results)
	if !strings.Contains(output, "[FAILED]") {
		t.Fatalf("failed tasks must not be reported as SUCCESS: %s", output)
	}
	if strings.Contains(output, "[SUCCESS]") {
		t.Fatalf("no task succeeded, yet output claims SUCCESS: %s", output)
	}
	if !strings.Contains(output, "repeating the same batch") {
		t.Fatalf("all-failed output must steer away from repeating the batch: %s", output)
	}
}

func TestFormatResultsForLLMPartialSuccess(t *testing.T) {
	results := []SubagentResult{
		{TaskID: "dns", Tool: "osint_dns", Output: "A 1.2.3.4", Duration: time.Second},
		{TaskID: "whois", Tool: "osint_whois", Output: "[WHOIS Error] RDAP unavailable", Error: fmt.Errorf("[WHOIS Error] RDAP unavailable")},
	}
	output := FormatResultsForLLM(results)
	if !strings.Contains(output, "1/2 tasks succeeded") {
		t.Fatalf("header must show partial success: %s", output)
	}
	if !strings.Contains(output, "Re-run ONLY the failed tasks (whois)") {
		t.Fatalf("partial output must steer retry to failed task only: %s", output)
	}
}

func TestLookupRecentWithinSubagentWindow(t *testing.T) {
	r := &ToolRegistry{recentCommands: make(map[string]recentCmd)}
	r.rememberCommand("parallel:test", "cached")
	if got, ok := r.lookupRecentWithin("parallel:test", subagentDedupWindow); !ok || got != "cached" {
		t.Fatalf("expected cached result within window, got %q ok=%v", got, ok)
	}
	if _, ok := r.lookupRecentWithin("parallel:test", 0); ok {
		t.Fatal("zero window must never hit cache")
	}
	r.recentCommands["parallel:old"] = recentCmd{result: "stale", executed: time.Now().Add(-3 * time.Minute)}
	if _, ok := r.lookupRecentWithin("parallel:old", subagentDedupWindow); ok {
		t.Fatal("entries older than the subagent window must not hit cache")
	}
}

func TestSubagentTaskErrorDetectsToolFailure(t *testing.T) {
	if err := subagentTaskError("[nmap Error] command not found"); err == nil {
		t.Fatal("expected tool error string to become an error")
	}
	if err := subagentTaskError("80/tcp open http"); err != nil {
		t.Fatalf("clean output should not be an error: %v", err)
	}
}

func TestDomainFromTarget(t *testing.T) {
	cases := map[string]string{
		"https://www.example.com:8443/path?q=1": "www.example.com",
		"example.com":                           "example.com",
		"*.example.com":                         "example.com",
		"10.0.0.1":                              "10.0.0.1",
	}
	for in, want := range cases {
		if got := domainFromTarget(in); got != want {
			t.Errorf("domainFromTarget(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFormatResultsForLMEmpty(t *testing.T) {
	output := FormatResultsForLLM(nil)
	if output != "" {
		t.Errorf("Expected empty for nil results, got %q", output)
	}
}

func TestExtractPortFindings(t *testing.T) {
	output := "80/tcp open  http\n443/tcp open  https\n22/tcp closed ssh"
	findings := extractPortFindings(output)

	if len(findings) < 2 {
		t.Errorf("Expected at least 2 port findings, got %d", len(findings))
	}
}

func TestExtractServiceFindings(t *testing.T) {
	output := "Service: http\nhttp/nginx 1.18\nService: ssh"
	findings := extractServiceFindings(output)

	if len(findings) == 0 {
		t.Error("Expected service findings")
	}
}
