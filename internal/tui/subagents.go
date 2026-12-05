package tui

import (
	"fmt"
	"strings"
	"time"

	"github.com/0xP4X/drogonclaw-go/internal/agent"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// SubagentCall is a single tool invocation performed by a subagent worker.
type SubagentCall struct {
	Tool      string
	Args      string
	Status    string // running | done | error
	StartedAt time.Time
	Duration  time.Duration
	Result    string
	LineIdx   int
}

// SubagentRun is a delegated task rendered as a live, persistent entry. Every
// field is populated from real agent events — there is no simulated progress.
type SubagentRun struct {
	ID         string
	Name       string
	Tool       string
	Args       string
	Status     string // running | done | error
	Phase      string
	StartedAt  time.Time
	EndedAt    time.Time
	Duration   time.Duration
	Calls      []SubagentCall
	Output     string
	Err        string
	headerLine int
	runningIdx int
}

// subagentHit maps a terminal row to a subagent index for mouse selection.
type subagentHit struct {
	Row   int
	Index int
}

const maxTrackedSubagents = 50

// toggleSubagentsPanel opens/closes the live subagent task panel.
func (m *Model) toggleSubagentsPanel() {
	m.showSubagents = !m.showSubagents
	m.showModelPicker = false
	m.subagentDetail = false
	if m.showSubagents && m.subagentSel >= len(m.subagents) {
		m.subagentSel = max(0, len(m.subagents)-1)
	}
}

func (m *Model) initSubagentState() {
	if m.subagentIndex == nil {
		m.subagentIndex = make(map[string]*SubagentRun)
	}
}

func (m *Model) subagentLookup(id string) *SubagentRun {
	if m.subagentIndex == nil {
		return nil
	}
	return m.subagentIndex[id]
}

func (m *Model) subagentIndexOf(id string) int {
	for i, r := range m.subagents {
		if r.ID == id {
			return i
		}
	}
	return -1
}

// handleSubagentEvent routes structured subagent events into the tracker.
// It returns false for events that belong to the primary agent loop.
func (m *Model) handleSubagentEvent(ev agent.Event) bool {
	switch ev.Type {
	case agent.EvSubagentStart:
		m.subagentBegin(ev)
		return true
	case agent.EvSubagentProgress:
		if run := m.subagentLookup(ev.TaskID); run != nil {
			run.Phase = ev.Content
		}
		return true
	case agent.EvSubagentDone:
		m.subagentFinish(ev)
		return true
	case agent.EvToolStart:
		if ev.TaskID == "" {
			return false
		}
		m.subagentCallStart(ev)
		return true
	case agent.EvToolDone:
		if ev.TaskID == "" {
			return false
		}
		m.subagentCallDone(ev)
		return true
	}
	return false
}

func (m *Model) subagentBegin(ev agent.Event) {
	m.initSubagentState()
	if run := m.subagentLookup(ev.TaskID); run != nil {
		// Duplicate start (e.g. retry): reset to running instead of forking.
		run.Status = "running"
		run.StartedAt = time.Now()
		run.Phase = ""
		return
	}

	run := &SubagentRun{
		ID:         ev.TaskID,
		Name:       ev.TaskName,
		Tool:       ev.Tool,
		Args:       ev.Args,
		Status:     "running",
		StartedAt:  time.Now(),
		headerLine: -1,
	}
	if run.Name == "" {
		run.Name = run.ID
	}
	m.subagents = append(m.subagents, run)
	m.subagentIndex[run.ID] = run
	if len(m.subagents) > maxTrackedSubagents {
		dropped := m.subagents[0]
		delete(m.subagentIndex, dropped.ID)
		m.subagents = m.subagents[1:]
	}

	label := fmt.Sprintf("◈ Task ── %s", run.Name)
	if run.Tool != "" {
		label += fmt.Sprintf(" [%s]", agent.ToolLabel(run.Tool))
	}
	m.appendLine(subagentStartStyle(m).Render(label))
	run.headerLine = len(m.lines) - 1
	if m.subagentSel >= len(m.subagents) {
		m.subagentSel = len(m.subagents) - 1
	}
}

func (m *Model) subagentCallStart(ev agent.Event) {
	run := m.subagentLookup(ev.TaskID)
	if run == nil {
		// Event arrived before its start (channel reordering is impossible on a
		// single channel, but dropped starts are possible). Synthesize a run so
		// the activity is still visible rather than silently lost.
		m.subagentBegin(agent.Event{
			Type:     agent.EvSubagentStart,
			TaskID:   ev.TaskID,
			TaskName: ev.TaskName,
			Tool:     ev.Tool,
			Args:     ev.Args,
		})
		run = m.subagentLookup(ev.TaskID)
		if run == nil {
			return
		}
	}

	call := SubagentCall{
		Tool:      ev.Tool,
		Args:      ev.Args,
		Status:    "running",
		StartedAt: time.Now(),
		LineIdx:   -1,
	}
	run.Calls = append(run.Calls, call)

	line := fmt.Sprintf("  └─▶ %s", formatSubagentCall(ev.Tool, ev.Args))
	m.appendLine(subagentCallStyle(m).Render(line))
	run.Calls[len(run.Calls)-1].LineIdx = len(m.lines) - 1
	if len(run.Calls) == 1 {
		run.runningIdx = 0
	}
}

func (m *Model) subagentCallDone(ev agent.Event) {
	run := m.subagentLookup(ev.TaskID)
	if run == nil {
		return
	}
	idx := -1
	for i := len(run.Calls) - 1; i >= 0; i-- {
		if run.Calls[i].Tool == ev.Tool && run.Calls[i].Status == "running" {
			idx = i
			break
		}
	}
	if idx == -1 {
		return
	}
	call := &run.Calls[idx]
	call.Status = "done"
	call.Duration = ev.Duration
	call.Result = ev.Result
	if subagentResultFailed(ev.Result) {
		call.Status = "error"
	}

	glyph := "✓"
	style := subagentCallDoneStyle(m)
	if call.Status == "error" {
		glyph = "✗"
		style = subagentCallErrStyle(m)
	}
	dur := ev.Duration.Round(100 * time.Millisecond)
	line := fmt.Sprintf("  └─%s %s (%s)", glyph, formatSubagentCall(ev.Tool, ev.Args), dur)
	if call.LineIdx >= 0 {
		m.setLine(call.LineIdx, style.Render(line))
	} else {
		m.appendLine(style.Render(line))
	}
}

func (m *Model) subagentFinish(ev agent.Event) {
	run := m.subagentLookup(ev.TaskID)
	if run == nil {
		m.subagentBegin(agent.Event{
			Type:     agent.EvSubagentStart,
			TaskID:   ev.TaskID,
			TaskName: ev.TaskName,
			Tool:     ev.Tool,
		})
		run = m.subagentLookup(ev.TaskID)
		if run == nil {
			return
		}
	}
	run.EndedAt = time.Now()
	run.Duration = ev.Duration
	run.Output = ev.Result
	run.Status = "done"
	run.Phase = ""
	if subagentResultFailed(ev.Result) || ev.Content == "[Subagent Error]" {
		run.Status = "error"
	}

	label := fmt.Sprintf("◈ Task ── %s", run.Name)
	if run.Status == "error" {
		label += " ✗ failed"
	} else {
		label += fmt.Sprintf(" ✓ %s", subagentStats(run))
	}
	style := subagentDoneStyle(m)
	if run.Status == "error" {
		style = subagentErrStyle(m)
	}
	if run.headerLine >= 0 {
		m.setLine(run.headerLine, style.Render(label))
	} else {
		m.appendLine(style.Render(label))
	}
}

func subagentResultFailed(result string) bool {
	low := strings.ToLower(result)
	if strings.Contains(low, "[subagent error]") ||
		strings.Contains(low, "[sandbox error]") ||
		strings.Contains(low, "[native error]") ||
		strings.Contains(low, "exit status 127") ||
		strings.Contains(low, "command not found") {
		return true
	}
	for _, line := range strings.Split(low, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") && strings.Contains(line, " error]") {
			return true
		}
	}
	return false
}

func subagentStats(run *SubagentRun) string {
	calls := len(run.Calls)
	dur := run.Duration
	if dur == 0 && !run.EndedAt.IsZero() {
		dur = run.EndedAt.Sub(run.StartedAt)
	}
	callWord := "calls"
	if calls == 1 {
		callWord = "call"
	}
	if calls == 0 {
		return fmt.Sprintf("%s", dur.Round(time.Second))
	}
	return fmt.Sprintf("%d tool %s · %s", calls, callWord, dur.Round(time.Second))
}

func formatSubagentCall(tool, args string) string {
	label := "task"
	if tool != "" {
		label = agent.ToolLabel(tool)
	}
	detail := agent.ToolDetail(args)
	if detail == "" {
		return label
	}
	return label + "  " + truncate(detail, 72)
}

// ── Keyboard ────────────────────────────────────────────────────────────────

// handleSubagentKey handles navigation while the subagent panel is open.
func (m *Model) handleSubagentKey(msg tea.KeyMsg) (tea.Cmd, bool) {
	if !m.showSubagents {
		return nil, false
	}
	switch msg.String() {
	case "esc":
		if m.subagentDetail {
			m.subagentDetail = false
		} else {
			m.showSubagents = false
		}
		return nil, true
	case "up", "k":
		if m.subagentSel > 0 {
			m.subagentSel--
		}
		return nil, true
	case "down", "j":
		if m.subagentSel < len(m.subagents)-1 {
			m.subagentSel++
		}
		return nil, true
	case "enter", "tab":
		if len(m.subagents) > 0 {
			m.subagentDetail = !m.subagentDetail
		}
		return nil, true
	case "pgup":
		m.subagentSel = 0
		return nil, true
	case "pgdown":
		if len(m.subagents) > 0 {
			m.subagentSel = len(m.subagents) - 1
		}
		return nil, true
	}
	return nil, false
}

// ── Mouse ───────────────────────────────────────────────────────────────────

// handleSubagentMouse selects a subagent when its row is clicked. Clicking the
// sidebar entry opens the panel with details for that run.
func (m *Model) handleSubagentMouse(msg tea.MouseMsg) bool {
	if msg.Action != tea.MouseActionPress || msg.Button != tea.MouseButtonLeft {
		return false
	}
	if m.showSubagents {
		for _, hit := range m.panelSubagentHits {
			if hit.Row != msg.Y {
				continue
			}
			if m.subagentSel == hit.Index && !m.subagentDetail {
				m.subagentDetail = true
			} else {
				m.subagentSel = hit.Index
			}
			return true
		}
	}
	if m.showSidebar {
		for _, hit := range m.sidebarSubagentHits {
			if hit.Row != msg.Y {
				continue
			}
			m.subagentSel = hit.Index
			m.showSubagents = true
			m.subagentDetail = true
			return true
		}
	}
	return false
}

// ── Rendering ───────────────────────────────────────────────────────────────

func subagentStartStyle(m *Model) lipgloss.Style {
	return lipgloss.NewStyle().Foreground(m.theme.Secondary).Bold(true).MarginTop(1)
}

func subagentDoneStyle(m *Model) lipgloss.Style {
	return lipgloss.NewStyle().Foreground(m.theme.Success).Bold(true).MarginTop(1)
}

func subagentErrStyle(m *Model) lipgloss.Style {
	return lipgloss.NewStyle().Foreground(m.theme.Error).Bold(true).MarginTop(1)
}

func subagentCallStyle(m *Model) lipgloss.Style {
	return lipgloss.NewStyle().Foreground(m.theme.TextMuted)
}

func subagentCallDoneStyle(m *Model) lipgloss.Style {
	return lipgloss.NewStyle().Foreground(m.theme.Secondary)
}

func subagentCallErrStyle(m *Model) lipgloss.Style {
	return lipgloss.NewStyle().Foreground(m.theme.Error)
}

// renderSidebarSubagents draws the live SUBAGENTS section and records clickable
// rows. topY is the absolute terminal row of the first line inside the sidebar.
func (m *Model) renderSidebarSubagents(addLine func(string) bool, lineCount *int, innerWidth, topY int) {
	if len(m.subagents) == 0 {
		return
	}
	if !addLine("") {
		return
	}
	title := lipgloss.NewStyle().Foreground(m.theme.TextMuted).Bold(true).Render("Subagents")
	rule := lipgloss.NewStyle().Foreground(m.theme.BorderSubtle).Render(strings.Repeat("─", max(4, innerWidth-1)))
	if !addLine(title) || !addLine(rule) {
		return
	}

	start := len(m.subagents) - 4
	if start < 0 {
		start = 0
	}
	for i := start; i < len(m.subagents); i++ {
		run := m.subagents[i]
		icon := m.subagentIcon(run)
		name := truncate(run.Name, max(1, innerWidth-10))
		detail := ""
		if run.Status == "running" {
			detail = lipgloss.NewStyle().Foreground(m.theme.TextDim).Render(fmt.Sprintf(" %d·%s", len(run.Calls), time.Since(run.StartedAt).Round(time.Second)))
		} else {
			detail = lipgloss.NewStyle().Foreground(m.theme.TextDim).Render(fmt.Sprintf(" %s", run.Duration.Round(time.Second)))
		}
		rowY := topY + *lineCount
		row := " " + icon + " " + name + detail
		if !addLine(truncateVisible(row, max(4, innerWidth))) {
			return
		}
		m.sidebarSubagentHits = append(m.sidebarSubagentHits, subagentHit{Row: rowY, Index: i})
	}
	if len(m.subagents) > 4 {
		_ = addLine(lipgloss.NewStyle().Foreground(m.theme.TextDim).Render(fmt.Sprintf(" … +%d more", len(m.subagents)-4)))
	}
}

func (m *Model) subagentIcon(run *SubagentRun) string {
	switch run.Status {
	case "running":
		return m.spinner.View()
	case "error":
		return lipgloss.NewStyle().Foreground(m.theme.Error).Render("✗")
	default:
		return lipgloss.NewStyle().Foreground(m.theme.Success).Render("✓")
	}
}

// renderSubagentsPanel renders the selectable subagent list. When detail mode
// is active it renders the selected run's tool-call tree and output.
func (m *Model) renderSubagentsPanel(width, height int) string {
	m.panelSubagentHits = m.panelSubagentHits[:0]
	if width <= 0 || height <= 0 {
		return ""
	}
	if len(m.subagents) == 0 {
		return lipgloss.NewStyle().
			Width(width).
			Height(height).
			Foreground(m.theme.TextMuted).
			Render("  No subagent tasks yet. They appear when the agent delegates work. Esc returns.")
	}
	if m.subagentSel >= len(m.subagents) {
		m.subagentSel = len(m.subagents) - 1
	}
	if m.subagentSel < 0 {
		m.subagentSel = 0
	}
	if m.subagentDetail {
		return m.renderSubagentDetail(width, height, m.subagents[m.subagentSel])
	}

	var lines []string
	header := lipgloss.NewStyle().Foreground(m.theme.Primary).Bold(true).Render("Subagent tasks")
	hint := lipgloss.NewStyle().Foreground(m.theme.TextDim).Render("↑↓ select · Enter details · Esc close")
	lines = append(lines, "  "+header+"  "+hint)
	lines = append(lines, lipgloss.NewStyle().Foreground(m.theme.BorderSubtle).Render("  "+strings.Repeat("─", max(4, width-6))))

	// Panel style applies 1 row of top padding, so the first rendered line
	// sits one row below the content-area origin.
	topY := m.contentTopY() + 1
	for i := len(m.subagents) - 1; i >= 0; i-- {
		run := m.subagents[i]
		arrow := "  "
		nameStyle := lipgloss.NewStyle().Foreground(m.theme.Text)
		if i == m.subagentSel {
			arrow = lipgloss.NewStyle().Foreground(m.theme.Primary).Bold(true).Render("▸ ")
			nameStyle = lipgloss.NewStyle().Foreground(m.theme.Primary).Bold(true)
		}
		name := nameStyle.Render(truncate(run.Name, max(10, width-30)))
		meta := ""
		if run.Status == "running" {
			phase := run.Phase
			if phase == "" {
				if n := len(run.Calls); n > 0 && run.Calls[n-1].Status == "running" {
					phase = "running " + run.Calls[n-1].Tool
				} else {
					phase = "starting"
				}
			}
			meta = lipgloss.NewStyle().Foreground(m.theme.Accent).Render(fmt.Sprintf("%d calls · %s · %s", len(run.Calls), time.Since(run.StartedAt).Round(time.Second), truncate(phase, 40)))
		} else if run.Status == "error" {
			meta = lipgloss.NewStyle().Foreground(m.theme.Error).Render("✗ failed · " + run.Duration.Round(time.Second).String())
		} else {
			meta = lipgloss.NewStyle().Foreground(m.theme.Success).Render("✓ " + subagentStats(run))
		}
		row := fmt.Sprintf("  %s%s %s  %s", arrow, m.subagentIcon(run), name, meta)
		row = truncateVisible(row, max(8, width-2))
		rowY := topY + len(lines)
		lines = append(lines, row)
		m.panelSubagentHits = append(m.panelSubagentHits, subagentHit{Row: rowY, Index: i})
	}

	body := strings.Join(lines, "\n")
	return lipgloss.NewStyle().
		Width(width).
		Height(height).
		Background(m.theme.BackgroundPanel).
		Padding(1, 1).
		Render(body)
}

func (m *Model) renderSubagentDetail(width, height int, run *SubagentRun) string {
	w := max(20, width-6)
	var lines []string
	title := lipgloss.NewStyle().Foreground(m.theme.Primary).Bold(true).Render("Task detail")
	hint := lipgloss.NewStyle().Foreground(m.theme.TextDim).Render("Esc back")
	lines = append(lines, "  "+title+"  "+hint, "")
	lines = append(lines, fmt.Sprintf("  %s %s",
		lipgloss.NewStyle().Foreground(m.theme.TextMuted).Render("Task:"),
		lipgloss.NewStyle().Foreground(m.theme.Text).Bold(true).Render(run.Name)))
	if run.Tool != "" {
		lines = append(lines, fmt.Sprintf("  %s %s",
			lipgloss.NewStyle().Foreground(m.theme.TextMuted).Render("Tool:"),
			lipgloss.NewStyle().Foreground(m.theme.Accent).Render(agent.ToolLabel(run.Tool))))
	}
	status := lipgloss.NewStyle().Foreground(m.theme.Success).Render("✓ complete " + run.Duration.Round(time.Second).String())
	if run.Status == "running" {
		status = lipgloss.NewStyle().Foreground(m.theme.Accent).Render(m.spinner.View() + " running " + time.Since(run.StartedAt).Round(time.Second).String())
	} else if run.Status == "error" {
		status = lipgloss.NewStyle().Foreground(m.theme.Error).Render("✗ failed")
	}
	lines = append(lines, fmt.Sprintf("  %s %s",
		lipgloss.NewStyle().Foreground(m.theme.TextMuted).Render("Status:"), status))
	lines = append(lines, "")

	if len(run.Calls) == 0 {
		phase := run.Phase
		if phase == "" {
			phase = "No nested tool activity recorded yet."
		}
		lines = append(lines, "  "+lipgloss.NewStyle().Foreground(m.theme.TextMuted).Render(truncate(phase, w)))
	} else {
		lines = append(lines, "  "+lipgloss.NewStyle().Foreground(m.theme.TextMuted).Bold(true).Render("Tool calls"))
		for _, call := range run.Calls {
			glyphStyle := lipgloss.NewStyle().Foreground(m.theme.Secondary)
			glyph := "✓"
			if call.Status == "running" {
				glyph = "▶"
				glyphStyle = lipgloss.NewStyle().Foreground(m.theme.Accent)
			} else if call.Status == "error" {
				glyph = "✗"
				glyphStyle = lipgloss.NewStyle().Foreground(m.theme.Error)
			}
			dur := ""
			if call.Status != "running" {
				dur = " (" + call.Duration.Round(100*time.Millisecond).String() + ")"
			}
			lines = append(lines, fmt.Sprintf("   %s %s %s%s",
				glyphStyle.Render(glyph),
				lipgloss.NewStyle().Foreground(m.theme.Text).Render(agent.ToolLabel(call.Tool)),
				lipgloss.NewStyle().Foreground(m.theme.TextDim).Render(truncate(call.Args, max(8, w-40))),
				lipgloss.NewStyle().Foreground(m.theme.TextDim).Render(dur)))
			if call.Result != "" && call.Status != "running" {
				maxLines := 4
				resultLines := strings.Split(strings.TrimSpace(call.Result), "\n")
				shown := 0
				for _, rl := range resultLines {
					if shown >= maxLines || len(lines) >= height-3 {
						break
					}
					lines = append(lines, "       "+lipgloss.NewStyle().Foreground(m.theme.TextMuted).Render(
						truncateVisible(rl, max(10, w-10))))
					shown++
				}
				if len(resultLines) > shown {
					lines = append(lines, "       "+lipgloss.NewStyle().Foreground(m.theme.TextDim).Render(
						fmt.Sprintf("… %d more line(s)", len(resultLines)-shown)))
				}
			}
			if len(lines) >= height-3 {
				break
			}
		}
	}

	if len(lines) > height-2 {
		lines = lines[:height-2]
	}
	body := strings.Join(lines, "\n")
	return lipgloss.NewStyle().
		Width(width).
		Height(height).
		Background(m.theme.BackgroundPanel).
		Padding(1, 1).
		Render(body)
}

// contentTopY is the absolute terminal row where the content area begins
// (header + horizontal rule occupy rows 0 and 1).
func (m *Model) contentTopY() int {
	return 0
}

// invalidateSubagentLineIndices drops in-place line references after the
// scrollback was truncated/shifted, so status updates append fresh lines
// instead of overwriting unrelated output.
func (m *Model) invalidateSubagentLineIndices() {
	for _, run := range m.subagents {
		run.headerLine = -1
		run.runningIdx = -1
		for i := range run.Calls {
			run.Calls[i].LineIdx = -1
		}
	}
}

// setLine replaces one output line in place and refreshes its cached wrap.
func (m *Model) setLine(idx int, content string) {
	if idx < 0 || idx >= len(m.lines) {
		return
	}
	m.lines[idx] = content
	if m.wrapWidth > 0 && idx < len(m.wrapCache) {
		m.wrapCache[idx] = wrapStyledLine(content, m.wrapWidth)
	}
	m.updateViewportContent()
}
