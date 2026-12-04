package tui

import (
	"fmt"
	"strings"
	"testing"

	"github.com/0xP4X/drogonclaw-go/internal/config"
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

func TestInitEnablesMouseCapture(t *testing.T) {
	m := Model{mouseClicks: true, cfg: config.Get()}
	if name := msgTypeName(m.Init()); !strings.Contains(name, "BatchMsg") {
		t.Fatalf("startup must include mouse capture command, got %s", name)
	}
}

func TestMouseCaptureCannotBeDisabled(t *testing.T) {
	m := &Model{mouseClicks: true}
	next, cmd := m.Update(keyMsg(t, "f8"))
	m = next.(*Model)
	if !m.mouseClicks {
		t.Fatal("F8 must not disable mandatory mouse capture")
	}
	if cmd != nil {
		t.Fatalf("F8 must not send a terminal mouse command, got %s", msgTypeName(cmd))
	}

	cmd = m.runSlashCommandByName("/mouse")
	if !m.mouseClicks {
		t.Fatal("/mouse must not disable mandatory mouse capture")
	}
	if cmd != nil {
		t.Fatalf("/mouse must not send a terminal mouse command, got %s", msgTypeName(cmd))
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
	t.Logf("Before first click: lines=%v, blocks[0].start=%d, blocks[0].end=%d, collapsed=%v", m.lines, m.thinkingBlocks[0].start, m.thinkingBlocks[0].end, m.thinkingBlocks[0].collapsed)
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
	t.Logf("After first click: lines=%v, blocks[0].start=%d, blocks[0].end=%d, collapsed=%v", m.lines, m.thinkingBlocks[0].start, m.thinkingBlocks[0].end, m.thinkingBlocks[0].collapsed)

	next, _ = m.Update(tea.MouseMsg{X: 4, Y: y, Action: tea.MouseActionPress, Button: tea.MouseButtonLeft})
	m = next.(*Model)
	t.Logf("After second click: lines=%v, blocks[0].start=%d, blocks[0].end=%d, collapsed=%v", m.lines, m.thinkingBlocks[0].start, m.thinkingBlocks[0].end, m.thinkingBlocks[0].collapsed)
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
