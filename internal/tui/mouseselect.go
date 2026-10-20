package tui

import (
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

func (m *Model) viewportMouseWidth() int {
	if m.viewport.Width > 0 {
		return m.viewport.Width
	}
	return max(8, m.width-OutputPaneStyle.GetHorizontalFrameSize())
}

func (m *Model) viewportMouseTop() int {
	return m.contentTopY()
}

func (m *Model) inViewportRows(y int) bool {
	top := m.viewportMouseTop()
	return y >= top && y < top+m.viewport.Height
}

func (m *Model) visualLineAt(y int) int {
	return m.viewport.YOffset + y - m.viewportMouseTop()
}

func (m *Model) logicalLineAtVisual(row int) (int, bool) {
	if row < 0 {
		return 0, false
	}
	acc := 0
	for i, w := range m.wrappedLines(m.viewportMouseWidth()) {
		n := strings.Count(w, "\n") + 1
		if row < acc+n {
			return i, true
		}
		acc += n
	}
	return 0, false
}

func (m *Model) logicalRangeForVisuals(lo, hi int) (int, int, bool) {
	if lo > hi {
		lo, hi = hi, lo
	}
	first, last := -1, -1
	acc := 0
	for i, w := range m.wrappedLines(m.viewportMouseWidth()) {
		n := strings.Count(w, "\n") + 1
		start, end := acc, acc+n-1
		if end >= lo && start <= hi {
			if first == -1 {
				first = i
			}
			last = i
		}
		acc += n
	}
	if first == -1 {
		return 0, 0, false
	}
	return first, last, true
}

func (m *Model) selectionText(lo, hi int) string {
	first, last, ok := m.logicalRangeForVisuals(lo, hi)
	if !ok || first < 0 || last >= len(m.lines) || first > last {
		return ""
	}
	out := make([]string, 0, last-first+1)
	for _, line := range m.lines[first : last+1] {
		out = append(out, strings.TrimRight(ansi.Strip(line), " \t"))
	}
	return strings.Join(out, "\n")
}

func (m *Model) applySelectionHighlight(base string) string {
	if !m.selActive || m.selLo > m.selHi {
		return base
	}
	lines := strings.Split(base, "\n")
	style := lipgloss.NewStyle().Reverse(true)
	for i := max(0, m.selLo); i <= m.selHi && i < len(lines); i++ {
		lines[i] = style.Render(ansi.Strip(lines[i]))
	}
	return strings.Join(lines, "\n")
}

func (m *Model) clearSelection() {
	m.selActive = false
	m.selMoved = false
	m.selLo = 0
	m.selHi = 0
}

func (m *Model) handleViewportMouse(msg tea.MouseMsg) bool {
	if !m.mouseClicks || m.showModelPicker || m.showSubagents {
		return false
	}
	switch msg.Action {
	case tea.MouseActionPress:
		if msg.Button != tea.MouseButtonLeft || !m.inViewportRows(msg.Y) {
			return false
		}
		row := m.visualLineAt(msg.Y)
		if line, ok := m.logicalLineAtVisual(row); ok && m.toggleThinkingBlockAtLine(line) {
			m.clearSelection()
			return true
		}
		if _, ok := m.logicalLineAtVisual(row); !ok {
			return true
		}
		m.selActive = true
		m.selMoved = false
		m.selAnchor = row
		m.selLo, m.selHi = row, row
		m.updateViewportContent()
		return true
	case tea.MouseActionMotion:
		if !m.selActive {
			return false
		}
		top := m.viewportMouseTop()
		y := max(top, min(msg.Y, top+m.viewport.Height-1))
		row := m.visualLineAt(y)
		m.selMoved = true
		lo, hi := m.selAnchor, row
		if lo > hi {
			lo, hi = hi, lo
		}
		if lo != m.selLo || hi != m.selHi {
			m.selLo, m.selHi = lo, hi
			m.updateViewportContent()
		}
		return true
	case tea.MouseActionRelease:
		if !m.selActive {
			return false
		}
		lo, hi, moved := m.selLo, m.selHi, m.selMoved
		m.clearSelection()
		m.updateViewportContent()
		if !moved {
			return true
		}
		text := m.selectionText(lo, hi)
		if strings.TrimSpace(text) == "" {
			return true
		}
		lines := strings.Count(text, "\n") + 1
		if copyToClipboard(text) {
			m.appendLine(InfoStyle.Render(fmt.Sprintf("  [copy] Copied %d line(s) to clipboard", lines)))
		} else {
			m.appendLine(InfoStyle.Render("  [copy] No clipboard tool found (xclip / xsel / wl-clipboard)"))
		}
		return true
	}
	return false
}
