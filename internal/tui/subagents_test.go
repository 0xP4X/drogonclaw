package tui

import (
	"strings"
	"testing"
	"time"

	"github.com/0xP4X/drogonclaw-go/internal/agent"
	"github.com/charmbracelet/bubbles/spinner"
	tea "github.com/charmbracelet/bubbletea"
)

func mouseClickAt(row int) tea.MouseMsg {
	return tea.MouseMsg{X: 1, Y: row, Action: tea.MouseActionPress, Button: tea.MouseButtonLeft}
}

func keyMsg(t *testing.T, s string) tea.KeyMsg {
	t.Helper()
	switch s {
	case "down":
		return tea.KeyMsg{Type: tea.KeyDown}
	case "up":
		return tea.KeyMsg{Type: tea.KeyUp}
	case "left":
		return tea.KeyMsg{Type: tea.KeyLeft}
	case "right":
		return tea.KeyMsg{Type: tea.KeyRight}
	case "home":
		return tea.KeyMsg{Type: tea.KeyHome}
	case "end":
		return tea.KeyMsg{Type: tea.KeyEnd}
	case "pgup":
		return tea.KeyMsg{Type: tea.KeyPgUp}
	case "pgdown":
		return tea.KeyMsg{Type: tea.KeyPgDown}
	case "enter":
		return tea.KeyMsg{Type: tea.KeyEnter}
	case "f8":
		return tea.KeyMsg{Type: tea.KeyF8}
	case "esc":
		return tea.KeyMsg{Type: tea.KeyEscape}
	case "x":
		return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'x'}}
	}
	t.Fatalf("unhandled key %q", s)
	return tea.KeyMsg{}
}

func TestSubagentTrackerLifecycle(t *testing.T) {
	m := &Model{}
	m.initSubagentState()

	m.handleSubagentEvent(agent.Event{
		Type:     agent.EvSubagentStart,
		TaskID:   "t1",
		TaskName: "recon",
		Tool:     "run_nmap",
		Args:     `{"target":"10.0.0.1"}`,
	})
	if len(m.subagents) != 1 {
		t.Fatalf("expected 1 tracked run, got %d", len(m.subagents))
	}
	run := m.subagentLookup("t1")
	if run == nil || run.Status != "running" {
		t.Fatalf("expected running run, got %+v", run)
	}

	m.handleSubagentEvent(agent.Event{Type: agent.EvToolStart, TaskID: "t1", Tool: "run_nmap", Args: `{"target":"10.0.0.1"}`})
	if len(run.Calls) != 1 || run.Calls[0].Status != "running" {
		t.Fatalf("expected 1 running call, got %+v", run.Calls)
	}

	m.handleSubagentEvent(agent.Event{Type: agent.EvSubagentProgress, TaskID: "t1", Content: "analyzing ports"})
	if run.Phase != "analyzing ports" {
		t.Fatalf("expected phase update, got %q", run.Phase)
	}

	m.handleSubagentEvent(agent.Event{
		Type:     agent.EvToolDone,
		TaskID:   "t1",
		Tool:     "run_nmap",
		Result:   "22/tcp open ssh",
		Duration: 1500 * time.Millisecond,
	})
	if run.Calls[0].Status != "done" || run.Calls[0].Duration != 1500*time.Millisecond {
		t.Fatalf("call not completed: %+v", run.Calls[0])
	}
	if run.Calls[0].LineIdx < 0 {
		t.Fatal("expected in-place line index for the nested call")
	}
	if !strings.Contains(m.lines[run.Calls[0].LineIdx], "✓") {
		t.Fatalf("nested call line not updated in place: %q", m.lines[run.Calls[0].LineIdx])
	}

	m.handleSubagentEvent(agent.Event{
		Type:     agent.EvSubagentDone,
		TaskID:   "t1",
		TaskName: "recon",
		Result:   "22/tcp open ssh",
		Duration: 2 * time.Second,
	})
	if run.Status != "done" {
		t.Fatalf("expected done, got %q", run.Status)
	}
	if run.headerLine < 0 || !strings.Contains(m.lines[run.headerLine], "✓") {
		t.Fatalf("header line not updated: idx=%d lines=%v", run.headerLine, m.lines)
	}
	if !strings.Contains(m.lines[run.headerLine], "1 tool call") {
		t.Fatalf("expected call stats in header, got %q", m.lines[run.headerLine])
	}
}

func TestSubagentErrorStatus(t *testing.T) {
	m := &Model{}
	m.initSubagentState()
	m.handleSubagentEvent(agent.Event{Type: agent.EvSubagentStart, TaskID: "t2", TaskName: "exploit", Tool: "run_sqlmap"})
	m.handleSubagentEvent(agent.Event{Type: agent.EvToolStart, TaskID: "t2", Tool: "run_sqlmap", Args: "{}"})
	m.handleSubagentEvent(agent.Event{Type: agent.EvToolDone, TaskID: "t2", Tool: "run_sqlmap", Result: "[Subagent Error] connection refused", Duration: time.Second})
	m.handleSubagentEvent(agent.Event{Type: agent.EvSubagentDone, TaskID: "t2", Result: "[Subagent Error] connection refused", Duration: time.Second})

	run := m.subagentLookup("t2")
	if run.Status != "error" {
		t.Fatalf("expected error status, got %q", run.Status)
	}
	if run.Calls[0].Status != "error" {
		t.Fatalf("expected errored call, got %q", run.Calls[0].Status)
	}
}

func TestSubagentRoutingIgnoresPrimaryToolEvents(t *testing.T) {
	m := &Model{}
	m.initSubagentState()
	if m.handleSubagentEvent(agent.Event{Type: agent.EvToolStart, Tool: "run_nmap"}) {
		t.Fatal("primary-loop tool events must not be captured by the subagent tracker")
	}
	if m.handleSubagentEvent(agent.Event{Type: agent.EvToolDone, Tool: "run_nmap", Result: "ok"}) {
		t.Fatal("primary-loop tool done must not be captured")
	}
	if m.handleSubagentEvent(agent.Event{Type: agent.EvThinking, Content: "..."}) {
		t.Fatal("unrelated events must not be captured")
	}
}

func TestSubagentDropdownKeyNavigation(t *testing.T) {
	m := &Model{}
	m.initSubagentState()
	m.showSubagents = true
	m.handleSubagentEvent(agent.Event{Type: agent.EvSubagentStart, TaskID: "a", TaskName: "one"})
	m.handleSubagentEvent(agent.Event{Type: agent.EvSubagentStart, TaskID: "b", TaskName: "two"})

	if m.subagentSel != 0 {
		t.Fatalf("expected selection 0, got %d", m.subagentSel)
	}
	if _, handled := m.handleSubagentKey(keyMsg(t, "down")); !handled || m.subagentSel != 1 {
		t.Fatalf("down not handled or selection wrong: sel=%d", m.subagentSel)
	}
	if _, handled := m.handleSubagentKey(keyMsg(t, "enter")); !handled || !m.subagentDetail {
		t.Fatal("enter should open detail view")
	}
	if _, handled := m.handleSubagentKey(keyMsg(t, "esc")); !handled || m.subagentDetail || !m.showSubagents {
		t.Fatal("first esc should leave detail but keep panel open")
	}
	if _, handled := m.handleSubagentKey(keyMsg(t, "esc")); !handled || m.showSubagents {
		t.Fatal("second esc should close panel")
	}
	if _, handled := m.handleSubagentKey(keyMsg(t, "x")); handled {
		t.Fatal("unrelated keys must pass through when panel is closed")
	}
}

func TestSubagentMouseSelection(t *testing.T) {
	m := &Model{}
	m.initSubagentState()
	m.showSubagents = true
	m.panelSubagentHits = []subagentHit{{Row: 5, Index: 1}}
	m.subagents = []*SubagentRun{
		{ID: "a", Name: "one", Status: "running"},
		{ID: "b", Name: "two", Status: "done"},
	}
	click := mouseClickAt
	if !m.handleSubagentMouse(click(5)) {
		t.Fatal("expected click on tracked row to be handled")
	}
	if m.subagentSel != 1 {
		t.Fatalf("expected selection 1, got %d", m.subagentSel)
	}
	if !m.handleSubagentMouse(click(5)) || !m.subagentDetail {
		t.Fatal("re-clicking the selected row should open detail")
	}
	if m.handleSubagentMouse(click(99)) {
		t.Fatal("click outside tracked rows must pass through")
	}
}

func TestWrappedLinesIncrementalCache(t *testing.T) {
	m := &Model{}
	m.lines = []string{"first line"}
	m.wrappedLines(40)
	if len(m.wrapCache) != 1 || m.wrapWidth != 40 {
		t.Fatalf("cache not primed: len=%d width=%d", len(m.wrapCache), m.wrapWidth)
	}
	first := m.wrapCache[0]

	m.lines = append(m.lines, "second line")
	m.wrappedLines(40)
	if len(m.wrapCache) != 2 {
		t.Fatalf("expected incremental append, got %d entries", len(m.wrapCache))
	}
	if m.wrapCache[0] != first {
		t.Fatal("existing line was re-wrapped unnecessarily")
	}

	m.invalidateWrapCache()
	if m.wrapWidth != 0 || len(m.wrapCache) != 0 {
		t.Fatal("invalidate must clear the cache")
	}
	m.wrappedLines(40)
	if len(m.wrapCache) != 2 || m.wrapWidth != 40 {
		t.Fatal("rebuild after invalidate failed")
	}
}

func TestScrollbackTruncationInvalidatesSubagentLines(t *testing.T) {
	m := &Model{}
	m.initSubagentState()
	m.handleSubagentEvent(agent.Event{Type: agent.EvSubagentStart, TaskID: "t", TaskName: "long"})
	run := m.subagentLookup("t")
	if run.headerLine < 0 {
		t.Fatal("expected header line index")
	}
	m.lines = make([]string, maxOutputLines+1)
	m.invalidateSubagentLineIndices()
	if run.headerLine != -1 {
		t.Fatalf("expected header index reset, got %d", run.headerLine)
	}
}

func TestRenderSubagentsPanelSmoke(t *testing.T) {
	m := &Model{theme: DefaultTheme, spinner: spinner.New()}
	m.initSubagentState()
	m.handleSubagentEvent(agent.Event{Type: agent.EvSubagentStart, TaskID: "a", TaskName: "recon", Tool: "run_nmap"})
	m.handleSubagentEvent(agent.Event{Type: agent.EvToolStart, TaskID: "a", Tool: "run_nmap", Args: `{"target":"10.0.0.1"}`})
	m.handleSubagentEvent(agent.Event{Type: agent.EvSubagentStart, TaskID: "b", TaskName: "web", Tool: "run_httpx"})
	m.handleSubagentEvent(agent.Event{Type: agent.EvSubagentDone, TaskID: "b", TaskName: "web", Duration: 3 * time.Second, Result: "200 OK"})

	out := m.renderSubagentsPanel(80, 20)
	if !strings.Contains(out, "SUBAGENT TASKS") {
		t.Fatalf("panel header missing: %q", out)
	}
	if len(m.panelSubagentHits) != 2 {
		t.Fatalf("expected 2 clickable rows, got %d", len(m.panelSubagentHits))
	}
	if m.panelSubagentHits[0].Index != 1 || m.panelSubagentHits[1].Index != 0 {
		t.Fatalf("rows should be newest-first: %+v", m.panelSubagentHits)
	}

	m.subagentSel = 0
	m.subagentDetail = true
	detail := m.renderSubagentsPanel(80, 20)
	if !strings.Contains(detail, "TASK DETAIL") || !strings.Contains(detail, "TOOL CALLS") {
		t.Fatalf("detail view missing sections: %q", detail)
	}
}

func TestRenderSidebarSubagentsSmoke(t *testing.T) {
	m := &Model{theme: DefaultTheme, spinner: spinner.New()}
	m.initSubagentState()
	m.handleSubagentEvent(agent.Event{Type: agent.EvSubagentStart, TaskID: "a", TaskName: "recon"})

	var lines []string
	lineCount := 0
	addLine := func(s string) bool {
		lines = append(lines, s)
		lineCount++
		return true
	}
	m.renderSidebarSubagents(addLine, &lineCount, 30, 3)

	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "SUBAGENTS") {
		t.Fatalf("sidebar section missing: %q", joined)
	}
	if len(m.sidebarSubagentHits) != 1 {
		t.Fatalf("expected 1 clickable sidebar row, got %d", len(m.sidebarSubagentHits))
	}
	// topY(3) + blank(0) + title(1) + rule(2) → run row at 6.
	if m.sidebarSubagentHits[0].Row != 6 {
		t.Fatalf("expected run row at y=6, got %d", m.sidebarSubagentHits[0].Row)
	}
}
