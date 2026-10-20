package tui

import (
	"strings"
	"testing"

	"github.com/0xP4X/drogonclaw-go/internal/agent"
)

func TestAgentEventTodosMirrorsList(t *testing.T) {
	m := &Model{theme: DefaultTheme}
	m.handleAgentEvent(agent.Event{Type: agent.EvTodos, Todos: []agent.Todo{
		{Content: "Recon", Status: agent.TodoCompleted},
		{Content: "Scan", Status: agent.TodoInProgress, ActiveForm: "Scanning"},
		{Content: "Report", Status: agent.TodoPending},
	}})
	if len(m.todos) != 3 {
		t.Fatalf("todo list not mirrored, got %d", len(m.todos))
	}
	if m.phaseDetail != "todos 1/3" {
		t.Fatalf("phase detail should surface progress, got %q", m.phaseDetail)
	}
}

func TestRenderTodoRowsIconsAndActiveForm(t *testing.T) {
	m := &Model{theme: DefaultTheme, width: 120, todos: []agent.Todo{
		{Content: "Recon", Status: agent.TodoCompleted},
		{Content: "Scan ports", Status: agent.TodoInProgress, ActiveForm: "Scanning TCP ports"},
		{Content: "Report", Status: agent.TodoPending},
	}}
	rows := m.renderTodoRows(8, 60)
	joined := strings.Join(rows, "\n")
	for _, want := range []string{"✓", "◐", "○", "Scanning TCP ports", "Report"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("row render missing %q:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "Scan ports") {
		t.Fatalf("in-progress row must prefer active_form:\n%s", joined)
	}

	m.todos = make([]agent.Todo, 12)
	for i := range m.todos {
		m.todos[i] = agent.Todo{Content: "task", Status: agent.TodoPending}
	}
	truncated := m.renderTodoRows(5, 60)
	if !strings.Contains(strings.Join(truncated, "\n"), "+7 more") {
		t.Fatalf("overflow row missing:\n%s", strings.Join(truncated, "\n"))
	}
}

func TestThinkingBufferFlushesAsBlock(t *testing.T) {
	m := &Model{theme: DefaultTheme, width: 100}
	m.handleAgentEvent(agent.Event{Type: agent.EvReasoning, Content: "first line\nsecond line"})
	if m.thinkingBuf == "" {
		t.Fatal("reasoning deltas must accumulate in the buffer")
	}
	if len(m.lines) != 0 {
		t.Fatal("thinking must not hit the transcript before it is flushed")
	}
	m.flushThinking()
	joined := strings.Join(m.lines, "\n")
	if !strings.Contains(joined, "Thinking") || !strings.Contains(joined, "first line") || !strings.Contains(joined, "second line") {
		t.Fatalf("flushed block wrong:\n%s", joined)
	}
	if m.thinkingBuf != "" {
		t.Fatal("buffer must clear after flush")
	}
}

func TestThinkingBlockTruncates(t *testing.T) {
	m := &Model{theme: DefaultTheme, width: 100}
	var lines []string
	for i := 0; i < 20; i++ {
		lines = append(lines, "reasoning line")
	}
	block := m.renderThinkingBlock(strings.Join(lines, "\n"))
	if !strings.Contains(block, "+12 more lines") {
		t.Fatalf("long reasoning must be truncated with a count:\n%s", block)
	}
}

func TestTodoWriteToolDoneSkipsFindings(t *testing.T) {
	m := &Model{theme: DefaultTheme, width: 100}
	m.handleAgentEvent(agent.Event{Type: agent.EvToolDone, Tool: "todo_write", Result: "[completed] 1. Scan port 22 and service 80 on target"})
	if m.findingCount != 0 {
		t.Fatalf("task-list bookkeeping must never yield findings, got %d", m.findingCount)
	}
	m.handleAgentEvent(agent.Event{Type: agent.EvToolDone, Tool: "run_nmap", Result: "PORT 22/tcp open ssh"})
	if m.findingCount == 0 {
		t.Fatal("scanner output must still produce findings")
	}
}

func TestStatusBarShowsTodoProgress(t *testing.T) {
	m := &Model{theme: DefaultTheme, width: 120, todos: []agent.Todo{
		{Content: "Recon", Status: agent.TodoCompleted},
		{Content: "Report", Status: agent.TodoPending},
	}}
	out := m.renderStatusBar()
	if !strings.Contains(out, "☑ 1/2") {
		t.Fatalf("status bar must show todo progress:\n%s", out)
	}
}
