package tui

import (
	"strings"
	"testing"

	"github.com/0xP4X/drogonclaw-go/internal/agent"
)

func TestToolLifecycleCompact(t *testing.T) {
	m := &Model{theme: DefaultTheme, width: 100}

	// Simulate tool start
	m.handleAgentEvent(agent.Event{Type: agent.EvToolStart, Tool: "run_nmap", Args: "target=192.168.1.1 -sS"})

	// Verify single start row
	t.Logf("Lines after start: %d, content: %v", len(m.lines), m.lines)
	for i, line := range m.lines {
		t.Logf("  Line %d: %q", i, line)
	}
	if len(m.lines) != 1 {
		t.Fatalf("Tool start must produce exactly 1 line, got %d: %v", len(m.lines), m.lines)
	}
	if !strings.Contains(m.lines[0], "⏺ run_nmap") {
		t.Fatalf("Tool start line must contain tool name: %v", m.lines)
	}
	if strings.Contains(m.lines[0], "-sS") {
		t.Fatalf("Tool args must NOT be in primary transcript: %v", m.lines)
	}

	// Simulate tool completion with findings
	m.handleAgentEvent(agent.Event{Type: agent.EvToolDone, Tool: "run_nmap", Result: "PORT 22/tcp open ssh\nPORT 80/tcp open http\n[+] Vulnerability found: SSH weak cipher"})

	// After completion, should have compact lifecycle: start + done + max 4 output lines
	joined := strings.Join(m.lines, "\n")

	// Should contain completion marker
	if !strings.Contains(joined, "run_nmap") || !strings.Contains(joined, "⏺") {
		t.Fatalf("Tool completion must show checkmark: %v", m.lines)
	}

	// Should NOT contain verbose args in transcript
	if strings.Contains(joined, "target=192.168.1.1") {
		t.Fatalf("Tool args must not appear in transcript after completion: %v", m.lines)
	}

	// Output preview should be limited (max ~4 lines + done marker)
	// The preview should show meaningful lines only
	if strings.Contains(joined, "open ssh") && strings.Contains(joined, "open http") {
		// Good - evidence lines present
	} else {
		t.Fatalf("Evidence lines (open ports) must appear in preview: %v", m.lines)
	}

	// Should have a hint for full output
	if !strings.Contains(joined, "details") && !strings.Contains(joined, "full output") {
		t.Logf("Warning: consider adding full output hint, got: %v", m.lines)
	}

	// lastToolResult should retain full raw output
	if m.lastToolResult == "" {
		t.Fatal("lastToolResult must retain full raw output for detail view")
	}
	if !strings.Contains(m.lastToolResult, "PORT 22/tcp") {
		t.Fatal("lastToolResult must contain full raw output")
	}
}

func TestToolLifecycleWithError(t *testing.T) {
	m := &Model{theme: DefaultTheme, width: 100}

	m.handleAgentEvent(agent.Event{Type: agent.EvToolStart, Tool: "run_nmap", Args: "target=192.168.1.1"})
	m.handleAgentEvent(agent.Event{Type: agent.EvToolDone, Tool: "run_nmap", Result: "ERROR: command not found: nmap"})

	joined := strings.Join(m.lines, "\n")

	// Error should show ✗ marker
	if !strings.Contains(joined, "✗") {
		t.Fatalf("Failed tool must show error marker: %v", m.lines)
	}

	// Error output should be visible
	if !strings.Contains(joined, "command not found") {
		t.Fatalf("Error message must be in preview: %v", m.lines)
	}
}

func TestFindingEvidenceFirst(t *testing.T) {
	m := &Model{theme: DefaultTheme, width: 100}

	// Tool completes with vulnerability finding
	m.handleAgentEvent(agent.Event{Type: agent.EvToolStart, Tool: "run_nuclei"})
	m.handleAgentEvent(agent.Event{Type: agent.EvToolDone, Tool: "run_nuclei", Result: "[+] CVE-2024-1234: SQL Injection in /search"})

	joined := strings.Join(m.lines, "\n")

	// Finding should be evidence-first: type/severity + evidence + source
	// Format: "[VULNERABILITY] CVE-2024-1234: SQL Injection in /search (source: run_nuclei)"
	if !strings.Contains(joined, "VULNERABILITY") && !strings.Contains(joined, "VULN") {
		t.Fatalf("Finding must show type/severity: %v", m.lines)
	}
	if !strings.Contains(joined, "CVE-2024-1234") {
		t.Fatalf("Finding must show evidence: %v", m.lines)
	}
	if !strings.Contains(joined, "run_nuclei") {
		t.Fatalf("Finding must show source tool: %v", m.lines)
	}

	// Should NOT have duplicate generic badges
	count := strings.Count(joined, "VULN")
	if count > 1 {
		t.Fatalf("Must not have duplicate finding badges, got %d: %v", count, m.lines)
	}
}

func TestFindingCredentialRedaction(t *testing.T) {
	m := &Model{theme: DefaultTheme, width: 100}

	m.handleAgentEvent(agent.Event{Type: agent.EvToolStart, Tool: "run_sqlmap"})
	m.handleAgentEvent(agent.Event{Type: agent.EvToolDone, Tool: "run_sqlmap", Result: "Found credential: password=admin123"})

	joined := strings.Join(m.lines, "\n")

	// Credentials must be redacted in transcript
	if strings.Contains(joined, "admin123") {
		t.Fatalf("Credential must be redacted in transcript: %v", m.lines)
	}
	if !strings.Contains(joined, "[REDACTED]") {
		t.Fatalf("Redacted credential placeholder must appear: %v", m.lines)
	}

	// But finding entry must also be redacted
	if !strings.Contains(joined, "CREDENTIAL") && !strings.Contains(joined, "CRED") {
		t.Fatalf("Finding must show credential type: %v", m.lines)
	}
}

func TestSanitizeToolOutputLinesCollapsesLongOutput(t *testing.T) {
	m := &Model{theme: DefaultTheme, width: 100}

	// Generate 20 lines of output
	lines := make([]string, 20)
	for i := 0; i < 20; i++ {
		lines[i] = "Line " + string(rune('A'+i)) + ": data"
	}
	longOutput := strings.Join(lines, "\n")

	m.handleAgentEvent(agent.Event{Type: agent.EvToolStart, Tool: "run_nmap"})
	m.handleAgentEvent(agent.Event{Type: agent.EvToolDone, Tool: "run_nmap", Result: longOutput})

	joined := strings.Join(m.lines, "\n")

	// Should collapse to head + summary + tail
	// Head: first ~8 lines, then collapse line, then last ~4 lines
	if !strings.Contains(joined, "lines collapsed") {
		t.Fatalf("Long output must show collapse summary: %v", m.lines)
	}

	// Should show head
	if !strings.Contains(joined, "Line A") {
		t.Fatalf("Must show head of output: %v", m.lines)
	}

	// Should show tail
	if !strings.Contains(joined, "Line T") {
		t.Fatalf("Must show tail of output: %v", m.lines)
	}
}

func TestTodoWriteNoFindings(t *testing.T) {
	m := &Model{theme: DefaultTheme, width: 100}

	// Set up todos first (normally done via EvTodos event from agent)
	m.todos = []agent.Todo{
		{Content: "Recon", Status: agent.TodoCompleted},
		{Content: "Scan", Status: agent.TodoPending},
	}

	// todo_write should never produce findings
	m.handleAgentEvent(agent.Event{Type: agent.EvToolStart, Tool: "todo_write"})
	m.handleAgentEvent(agent.Event{Type: agent.EvToolDone, Tool: "todo_write", Result: "[completed] 1. Recon"})

	if m.findingCount != 0 {
		t.Fatalf("todo_write must never produce findings, got %d: %v", m.findingCount, m.findings)
	}

	// Should show task list
	joined := strings.Join(m.lines, "\n")
	if !strings.Contains(joined, "Recon") {
		t.Fatalf("Task list must be shown: %v", m.lines)
	}
}