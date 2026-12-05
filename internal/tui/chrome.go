package tui

import (
	"fmt"
	"github.com/0xP4X/drogonclaw-go/internal/agent"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/0xP4X/drogonclaw-go/internal/core"
	"github.com/charmbracelet/lipgloss"
)

// The screen is a transcript followed by three fixed rows: an activity line
// (what is running, or what is waiting on the operator), a rounded input box,
// and a footer with session state. No header bar and no rules.
const (
	activityRows    = 1
	footerRows      = 1
	inputBorderCols = 2
	inputBorderRows = 2
	inputPadCols    = 2
	maxInputRows    = 6
	defaultChrome   = activityRows + inputBorderRows + 1 + footerRows
)

// syncInputSize sizes the textarea to its content so the box grows with a
// multi-line prompt, up to maxInputRows.
func (m *Model) syncInputSize() {
	width := max(1, m.width-inputBorderCols-inputPadCols-lipgloss.Width(m.inputPrompt()))
	m.input.SetWidth(width)
	text := m.input.Value()
	rows := 1
	if text != "" {
		rows = 0
		for _, line := range strings.Split(text, "\n") {
			n := utf8.RuneCountInString(line)
			if n == 0 {
				rows++
			} else {
				rows += (n + width - 1) / width
			}
		}
	}
	m.input.SetHeight(clamp(rows, 1, maxInputRows))
}

// chromeLines is the number of rows below the transcript at the current input
// size. The transcript fills whatever remains.
func (m *Model) chromeLines() int {
	m.syncInputSize()
	return activityRows + m.input.Height() + inputBorderRows + footerRows
}

func (m *Model) renderInputBox() string {
	m.syncInputSize()
	border := m.theme.Border
	switch {
	case m.pendingConfirm != "" || (m.executing && core.GlobalHitL.HasPending()):
		border = m.theme.Warning
	case m.input.Value() != "":
		border = m.theme.TextMuted
	}
	body := lipgloss.JoinHorizontal(lipgloss.Top, m.inputPrompt(), m.input.View())
	return lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(border).
		Padding(0, 1).
		Width(m.width - inputBorderCols).
		Render(body)
}

func (m *Model) renderActivityLine() string {
	muted := lipgloss.NewStyle().Foreground(m.theme.TextMuted)
	var line string
	switch {
	case m.pendingConfirm != "":
		line = WarningStyle.Render("Type " + m.confirmationPhrase() + " to confirm, or press Enter to cancel.")
	case m.executing && core.GlobalHitL.HasPending():
		line = WarningStyle.Render("Approval needed. Answer below.")
	case m.executing:
		line = m.renderRunningLine()
	}
	if n := len(m.promptQueue); n > 0 {
		if line != "" {
			line += muted.Render("   ")
		}
		line += muted.Render(fmt.Sprintf("%d queued", n))
	}
	return truncateVisible(line, m.width)
}

func (m *Model) renderRunningLine() string {
	muted := lipgloss.NewStyle().Foreground(m.theme.TextMuted)
	dim := lipgloss.NewStyle().Foreground(m.theme.TextDim)

	phase := fallback(m.phase, "working")
	parts := []string{
		m.spinner.View(),
		lipgloss.NewStyle().Foreground(m.phaseColor()).Bold(true).Render(phase),
	}
	if m.totalSteps > 0 {
		parts = append(parts, dim.Render(fmt.Sprintf("step %d of %d", m.stepCount, m.totalSteps)))
	} else if m.stepCount > 0 {
		parts = append(parts, dim.Render(fmt.Sprintf("step %d", m.stepCount)))
	}
	if !m.execStartTime.IsZero() {
		parts = append(parts, dim.Render(time.Since(m.execStartTime).Round(time.Second).String()))
	}
	tool := m.activeToolName
	if tool == "" {
		tool = m.lastTool
	}
	if tool != "" {
		parts = append(parts, lipgloss.NewStyle().Foreground(m.theme.Accent).Render(truncateVisible(agent.ToolLabel(tool), max(8, m.width/4))))
	}
	return strings.Join(parts, muted.Render("  ·  "))
}

func (m *Model) renderStatusBar() string {
	muted := lipgloss.NewStyle().Foreground(m.theme.TextMuted)
	dim := lipgloss.NewStyle().Foreground(m.theme.TextDim)

	var left []string
	if m.autopilot {
		left = append(left, lipgloss.NewStyle().Foreground(m.theme.Warning).Render("auto"))
	} else {
		left = append(left, dim.Render("manual"))
	}
	left = append(left, lipgloss.NewStyle().Foreground(m.phaseColor()).Render("● ")+muted.Render(fallback(m.phase, "idle")))
	if m.mouseClicks {
		left = append(left, lipgloss.NewStyle().Foreground(m.theme.Accent).Render("mouse"))
	}
	if m.toolCount > 0 && m.width >= 55 {
		left = append(left, dim.Render(fmt.Sprintf("%d tools run", m.toolCount)))
	}
	if len(m.todos) > 0 && m.width >= 50 {
		done, _, _ := todoCounts(m.todos)
		todoStyle := lipgloss.NewStyle().Foreground(m.theme.Accent)
		if done == len(m.todos) {
			todoStyle = lipgloss.NewStyle().Foreground(m.theme.Success)
		}
		left = append(left, todoStyle.Render(fmt.Sprintf("☑ %d/%d", done, len(m.todos))))
	}
	line := strings.Join(left, "   ")

	avail := max(1, m.width-2)
	if m.width >= 60 {
		keys := []string{"ctrl+p commands", "ctrl+b sidebar"}
		if !m.executing {
			keys = append(keys, "/help")
		}
		hints := dim.Render(strings.Join(keys, "   "))
		gap := avail - lipgloss.Width(line) - lipgloss.Width(hints)
		if gap >= 2 {
			line += strings.Repeat(" ", gap) + hints
		}
	}
	return truncateVisible(line, avail)
}

func (m *Model) View() string {
	if m.width == 0 {
		return m.renderSplash()
	}

	m.layout = calculateLayoutWithChrome(m.width, m.height, m.showSidebar, m.chromeLines())

	content := m.renderContentArea()
	if m.showSidebar && m.layout.sidebarWidth > 0 {
		sidebar := m.renderSidebar(m.layout.sidebarWidth, m.layout.sidebarHeight)
		fixed := lipgloss.NewStyle().
			Width(m.layout.mainWidth).
			Height(m.layout.contentHeight).
			Render(content)
		content = lipgloss.JoinHorizontal(lipgloss.Top, fixed, sidebar)
	}

	activity := lipgloss.NewStyle().Width(m.width).Height(activityRows).Render(m.renderActivityLine())
	footer := lipgloss.NewStyle().Width(m.width).Height(footerRows).Padding(0, 1).Render(m.renderStatusBar())

	return lipgloss.JoinVertical(lipgloss.Left, content, activity, m.renderInputBox(), footer)
}
