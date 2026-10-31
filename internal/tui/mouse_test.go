package tui

import (
	"fmt"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"
)

func msgTypeName(cmd tea.Cmd) string {
	if cmd == nil {
		return "<nil>"
	}
	return fmt.Sprintf("%T", cmd())
}

func TestF8TogglesMouseCapture(t *testing.T) {
	m := &Model{mouseClicks: true}
	if !m.mouseClicks {
		t.Fatal("mouse capture must default to on so text can be selected without pressing F8")
	}

	next, cmd := m.Update(keyMsg(t, "f8"))
	m = next.(*Model)
	if m.mouseClicks {
		t.Fatal("first F8 must hand the mouse back to the terminal")
	}
	if name := msgTypeName(cmd); !strings.Contains(name, "disableMouse") {
		t.Fatalf("disable must be broadcast to the terminal, got %s", name)
	}

	next, cmd = m.Update(keyMsg(t, "f8"))
	m = next.(*Model)
	if !m.mouseClicks {
		t.Fatal("second F8 must re-enable mouse capture")
	}
	if name := msgTypeName(cmd); !strings.Contains(name, "enableMouseCellMotion") {
		t.Fatalf("enable must be broadcast to the terminal, got %s", name)
	}
	if !strings.Contains(strings.Join(m.lines, "\n"), "Mouse capture ON") {
		t.Fatalf("operator feedback missing: %q", strings.Join(m.lines, "\n"))
	}
}

func TestMouseCommandMatchesF8(t *testing.T) {
	m := &Model{mouseClicks: true}
	cmd := m.runSlashCommandByName("/mouse")
	if m.mouseClicks {
		t.Fatal("/mouse must disable mouse capture from the default-on state")
	}
	if name := msgTypeName(cmd); !strings.Contains(name, "disableMouse") {
		t.Fatalf("/mouse must broadcast disable to the terminal, got %s", name)
	}

	cmd = m.runSlashCommandByName("/mouse")
	if !m.mouseClicks {
		t.Fatal("/mouse must re-enable mouse capture on second invocation")
	}
	if name := msgTypeName(cmd); !strings.Contains(name, "enableMouseCellMotion") {
		t.Fatalf("/mouse must broadcast enable to the terminal, got %s", name)
	}
}

func TestMouseClickTogglesThinkingBlock(t *testing.T) {
	m := &Model{}
	m.width, m.height = 80, 24
	m.layout = calculateLayoutWithSidebar(m.width, m.height, false)
	m.mouseClicks = true
	m.viewport.Width = m.layout.contentWidth
	m.viewport.Height = m.layout.contentHeight
	m.appendLine("alpha")
	m.appendLine("beta")
	m.appendLine(m.thinkingHeader(true))
	m.thinkingBlocks = append(m.thinkingBlocks, &thinkingBlock{
		start:     2,
		end:       3,
		collapsed: true,
		body:      []string{"    detail one", "    detail two"},
	})
	m.updateViewportContent()
	m.viewport.YOffset = 0

	y := m.contentTopY() + 2
	next, _ := m.Update(tea.MouseMsg{X: 4, Y: y, Action: tea.MouseActionPress, Button: tea.MouseButtonLeft})
	m = next.(*Model)
	if m.selActive {
		t.Fatal("thought header click must not start a text selection")
	}
	if m.thinkingBlocks[0].collapsed {
		t.Fatalf("click must expand the Thought block: %v", m.lines)
	}
	if !strings.Contains(strings.Join(m.lines, "\n"), "detail one") {
		t.Fatalf("expanded body missing: %v", m.lines)
	}

	next, _ = m.Update(tea.MouseMsg{X: 4, Y: y, Action: tea.MouseActionPress, Button: tea.MouseButtonLeft})
	m = next.(*Model)
	if !m.thinkingBlocks[0].collapsed {
		t.Fatal("second click must collapse the Thought block")
	}
	if strings.Contains(strings.Join(m.lines, "\n"), "detail one") {
		t.Fatalf("collapsed body still visible: %v", m.lines)
	}
}

func TestMouseDragSelectHighlightsAndClears(t *testing.T) {
	prevProfile := lipgloss.ColorProfile()
	lipgloss.SetColorProfile(termenv.TrueColor)
	defer lipgloss.SetColorProfile(prevProfile)

	m := &Model{}
	m.width, m.height = 80, 24
	m.layout = calculateLayoutWithSidebar(m.width, m.height, false)
	m.mouseClicks = true
	m.viewport.Width = m.layout.contentWidth
	m.viewport.Height = m.layout.contentHeight
	m.appendLine("first")
	m.appendLine("second")
	m.appendLine("third")
	m.updateViewportContent()
	m.viewport.YOffset = 0

	top := m.contentTopY()
	next, _ := m.Update(tea.MouseMsg{X: 3, Y: top, Action: tea.MouseActionPress, Button: tea.MouseButtonLeft})
	m = next.(*Model)
	if !m.selActive {
		t.Fatal("press inside the viewport must begin a selection")
	}
	next, _ = m.Update(tea.MouseMsg{X: 3, Y: top + 1, Action: tea.MouseActionMotion, Button: tea.MouseButtonLeft})
	m = next.(*Model)
	if m.selLo != 0 || m.selHi != 1 {
		t.Fatalf("selection range = [%d,%d], want [0,1]", m.selLo, m.selHi)
	}
	if !strings.Contains(m.viewport.View(), "\x1b[7m") {
		t.Fatal("dragged rows must render a reverse-video highlight")
	}

	before := len(m.lines)
	next, _ = m.Update(tea.MouseMsg{X: 3, Y: top + 1, Action: tea.MouseActionRelease})
	m = next.(*Model)
	if m.selActive {
		t.Fatal("release must end the selection")
	}
	if len(m.lines) != before {
		t.Fatalf("release must copy silently, got %d -> %d lines", before, len(m.lines))
	}
}

func TestSelectionTextStripsANSIAndClamps(t *testing.T) {
	m := &Model{}
	m.width = 80
	m.viewport.Width = 40
	m.viewport.Height = 10
	m.lines = []string{
		"\x1b[31mred line\x1b[0m",
		"plain line",
		"\x1b[32mgreen\x1b[0m",
	}
	if got := m.selectionText(0, 1); got != "red line\nplain line" {
		t.Fatalf("selection text = %q", got)
	}
	if got := m.selectionText(1, 2); got != "plain line\ngreen" {
		t.Fatalf("selection text = %q", got)
	}
	if got := m.selectionText(9, 12); got != "" {
		t.Fatalf("out-of-range selection must be empty, got %q", got)
	}
}

func TestViewportMouseDefersToOverlays(t *testing.T) {
	m := &Model{}
	m.width, m.height = 80, 24
	m.mouseClicks = true
	m.showSubagents = true
	if m.handleViewportMouse(tea.MouseMsg{X: 3, Y: 5, Action: tea.MouseActionPress, Button: tea.MouseButtonLeft}) {
		t.Fatal("viewport mouse must defer while the subagent panel is open")
	}
	m.showSubagents = false
	m.showModelPicker = true
	if m.handleViewportMouse(tea.MouseMsg{X: 3, Y: 5, Action: tea.MouseActionPress, Button: tea.MouseButtonLeft}) {
		t.Fatal("viewport mouse must defer while the model picker is open")
	}
}

func TestViewportMouseIgnoredWithoutCapture(t *testing.T) {
	m := &Model{}
	if m.handleViewportMouse(tea.MouseMsg{X: 3, Y: 5, Action: tea.MouseActionPress, Button: tea.MouseButtonLeft}) {
		t.Fatal("viewport mouse must be ignored while capture is off")
	}
}
