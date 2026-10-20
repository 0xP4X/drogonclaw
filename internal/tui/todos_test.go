package tui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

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

func TestThinkingBufferFlushesCollapsed(t *testing.T) {
	m := &Model{theme: DefaultTheme, width: 100}
	m.handleAgentEvent(agent.Event{Type: agent.EvReasoning, Content: "first line\nsecond line"})
	if m.thinkingBuf == "" {
		t.Fatal("reasoning deltas must accumulate in the buffer")
	}
	if len(m.lines) != 0 {
		t.Fatal("thinking must not hit the transcript before it is flushed")
	}
	m.flushThinking()
	if len(m.lines) != 1 {
		t.Fatalf("collapsed thinking must occupy one line, got %d:\n%s", len(m.lines), strings.Join(m.lines, "\n"))
	}
	header := m.lines[0]
	if !strings.Contains(header, "+ Thought") || !strings.Contains(header, "+") {
		t.Fatalf("collapsed header wrong: %s", header)
	}
	if strings.Contains(header, "┃") {
		t.Fatalf("opencode-style thinking has no pipe header: %s", header)
	}
	if strings.Contains(header, "first line") {
		t.Fatal("thinking body must stay hidden until expanded")
	}
	if m.thinkingBuf != "" {
		t.Fatal("buffer must clear after flush")
	}
}

func TestThinkingToggleExpandsAndCollapses(t *testing.T) {
	m := &Model{theme: DefaultTheme, width: 100}
	m.handleAgentEvent(agent.Event{Type: agent.EvReasoning, Content: "first line\nsecond line"})
	m.flushThinking()
	if !m.expandLatestThinking() {
		t.Fatal("collapsed thinking block must expand")
	}
	joined := strings.Join(m.lines, "\n")
	if !strings.Contains(joined, "first line") || !strings.Contains(joined, "second line") || !strings.Contains(joined, "- Thought") {
		t.Fatalf("expanded block wrong:\n%s", joined)
	}
	if !m.collapseLatestThinking() {
		t.Fatal("expanded thinking block must collapse")
	}
	joined = strings.Join(m.lines, "\n")
	if len(m.lines) != 1 || strings.Contains(joined, "first line") || !strings.Contains(joined, "+ Thought") {
		t.Fatalf("collapse must hide body:\n%s", joined)
	}
}

func TestThinkingStreamingShowsSpinnerHeader(t *testing.T) {
	m := &Model{theme: DefaultTheme, width: 100, executing: true, thinkingBuf: "live reasoning"}
	m.updateViewportContent()
	view := m.viewport.View()
	if !strings.Contains(view, "Thinking") {
		t.Fatalf("streaming reasoning must show a Thinking header:\n%s", view)
	}
	if strings.Contains(view, "live reasoning") {
		t.Fatal("streaming reasoning body must stay collapsed")
	}
	if strings.Contains(view, "+ Thought") || strings.Contains(view, "┃") {
		t.Fatalf("streaming header must animate, not use +/+ pipe:\n%s", view)
	}
}

func TestThinkingToggleViaKeys(t *testing.T) {
	m := &Model{theme: DefaultTheme, width: 100}
	m.handleAgentEvent(agent.Event{Type: agent.EvReasoning, Content: "hidden reasoning"})
	m.flushThinking()
	updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'+'}})
	got := updated.(*Model)
	if !strings.Contains(strings.Join(got.lines, "\n"), "hidden reasoning") {
		t.Fatalf("+ must expand the latest thinking block:\n%s", strings.Join(got.lines, "\n"))
	}
	updated, _ = got.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'-'}})
	got = updated.(*Model)
	if len(got.lines) != 1 || strings.Contains(strings.Join(got.lines, "\n"), "hidden reasoning") {
		t.Fatalf("- must collapse the thinking block:\n%s", strings.Join(got.lines, "\n"))
	}
}

func TestThinkingExpandShowsAllLines(t *testing.T) {
	m := &Model{theme: DefaultTheme, width: 100}
	lines := make([]string, 20)
	for i := range lines {
		lines[i] = "reasoning line"
	}
	m.handleAgentEvent(agent.Event{Type: agent.EvReasoning, Content: strings.Join(lines, "\n")})
	m.flushThinking()
	if !strings.Contains(m.lines[0], "+ Thought") {
		t.Fatalf("collapsed header wrong: %s", m.lines[0])
	}
	m.expandLatestThinking()
	joined := strings.Join(m.lines, "\n")
	if !strings.Contains(joined, "reasoning line") || strings.Count(joined, "reasoning line") != 20 {
		t.Fatalf("expanded thinking must show every line, got:\n%s", joined)
	}
	if strings.Contains(joined, "more lines") {
		t.Fatalf("expanded thinking must not truncate:\n%s", joined)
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
