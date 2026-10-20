package tui

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/0xP4X/drogonclaw-go/internal/agent"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

// ModelListMsg carries the result of an async model catalog fetch.
type ModelListMsg struct {
	Models []string
	Err    error
}

// modelPickerHit maps a terminal cell region to a picker index for mouse
// selection. Rows in the grid contain several entries, so hits carry the
// horizontal span of each entry.
type modelPickerHit struct {
	Row   int
	X0    int
	X1    int
	Index int
}

// pickerModel is a filtered catalog entry. Num is the stable 1-based position
// in the deduplicated catalog so displayed numbers always match
// `/models <index>` regardless of the active filter.
type pickerModel struct {
	ID  string
	Num int
}

// dedupeModelIDs collapses exact and case-insensitive duplicate ids from a
// provider catalog while preserving first-seen order.
func dedupeModelIDs(ids []string) []string {
	seen := make(map[string]bool, len(ids))
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		key := strings.ToLower(id)
		if id == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, id)
	}
	return out
}

// openModelPicker shows the interactive model selector and starts fetching the
// live catalog for the active provider.
func (m *Model) openModelPicker() tea.Cmd {
	m.showModelPicker = true
	m.showSubagents = false
	m.pickerLoading = true
	m.pickerErr = ""
	m.pickerModels = nil
	m.pickerSel = 0
	m.pickerScroll = 0
	m.pickerFilter = ""
	m.pickerHits = m.pickerHits[:0]
	m.pickerProvider = ""
	if m.cfg != nil {
		m.pickerProvider = m.cfg.GetProvider()
	}
	m.pickerCurrent = m.currentModelName()

	if m.orch == nil || m.orch.GetProvider() == nil {
		m.pickerLoading = false
		m.pickerErr = "No active LLM provider — configure one with /setup."
		return nil
	}
	p := m.orch.GetProvider()
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		ids, err := p.ListModels(ctx)
		return ModelListMsg{Models: ids, Err: err}
	}
}

func (m *Model) currentModelName() string {
	if m.modelName != "" {
		return m.modelName
	}
	if m.cfg != nil {
		return m.cfg.GetModel()
	}
	return ""
}

// handleModelListMsg stores a deduplicated catalog and preselects the active
// model.
func (m *Model) handleModelListMsg(msg ModelListMsg) {
	if !m.showModelPicker {
		return
	}
	m.pickerLoading = false
	if msg.Err != nil {
		m.pickerErr = msg.Err.Error()
		return
	}
	m.pickerModels = dedupeModelIDs(msg.Models)
	if m.pickerCurrent == "" {
		m.pickerCurrent = m.currentModelName()
	}
	m.pickerFilter = ""
	m.pickerSel = 0
	for i, id := range m.pickerModels {
		if id == m.pickerCurrent {
			m.pickerSel = i
			break
		}
	}
	m.pickerScroll = 0
	m.ensurePickerSelectionVisible()
}

// pickerFiltered returns catalog entries matching the current filter. Every
// whitespace-separated token must appear as a case-insensitive substring of
// the model id, so "llama 70" narrows to llama-3.1-70b variants.
func (m *Model) pickerFiltered() []pickerModel {
	if m.pickerFilter == "" {
		out := make([]pickerModel, len(m.pickerModels))
		for i, id := range m.pickerModels {
			out[i] = pickerModel{ID: id, Num: i + 1}
		}
		return out
	}
	tokens := strings.Fields(strings.ToLower(m.pickerFilter))
	out := make([]pickerModel, 0, len(m.pickerModels))
	for i, id := range m.pickerModels {
		low := strings.ToLower(id)
		match := true
		for _, tok := range tokens {
			if !strings.Contains(low, tok) {
				match = false
				break
			}
		}
		if match {
			out = append(out, pickerModel{ID: id, Num: i + 1})
		}
	}
	return out
}

// applyModelSelection switches the active provider to the highlighted model.
func (m *Model) applyModelSelection() {
	filtered := m.pickerFiltered()
	if m.pickerSel < 0 || m.pickerSel >= len(filtered) {
		return
	}
	model := filtered[m.pickerSel].ID
	if m.cfg != nil {
		m.cfg.SetModel(model)
	}
	if m.orch != nil && m.orch.GetProvider() != nil {
		m.orch.GetProvider().SetModel(model)
	}
	m.modelName = model
	m.pickerCurrent = model
	m.showModelPicker = false
	m.appendLine(ToolDoneStyle.Render(fmt.Sprintf("  [✓] Model → %s  (provider: %s)", model, m.pickerProvider)))
	m.appendLine(HintDescStyle.Render("      Persisted to config — applies to the next LLM call immediately."))
}

// pickerColumns is 3 on normal terminals and degrades to a single column on
// narrow ones so entries are never clipped into mush.
func (m *Model) pickerColumns() int {
	width := m.layout.mainWidth
	if width <= 0 {
		width = m.width
	}
	if width < 66 {
		return 1
	}
	return 3
}

// pickerVisibleRows is how many grid rows fit on screen.
func (m *Model) pickerVisibleRows() int {
	height := m.layout.contentHeight
	if height <= 0 {
		height = m.height - 6
	}
	rows := height - 8
	if rows < 2 {
		rows = 2
	}
	return rows
}

// ensurePickerSelectionVisible scrolls the grid so the selection stays on
// screen. pickerScroll counts grid rows, not models.
func (m *Model) ensurePickerSelectionVisible() {
	cols := m.pickerColumns()
	rows := m.pickerVisibleRows()
	if cols < 1 {
		cols = 1
	}
	total := len(m.pickerFiltered())
	if total == 0 {
		m.pickerSel = 0
		m.pickerScroll = 0
		return
	}
	if m.pickerSel < 0 {
		m.pickerSel = 0
	}
	if m.pickerSel >= total {
		m.pickerSel = total - 1
	}
	selRow := m.pickerSel / cols
	if selRow < m.pickerScroll {
		m.pickerScroll = selRow
	}
	if selRow >= m.pickerScroll+rows {
		m.pickerScroll = selRow - rows + 1
	}
	totalRows := (total + cols - 1) / cols
	maxScroll := totalRows - rows
	if maxScroll < 0 {
		maxScroll = 0
	}
	if m.pickerScroll > maxScroll {
		m.pickerScroll = maxScroll
	}
	if m.pickerScroll < 0 {
		m.pickerScroll = 0
	}
}

func (m *Model) resetPickerFilter() {
	m.pickerFilter = ""
	m.pickerSel = 0
	m.pickerScroll = 0
}

// handleModelPickerKey handles navigation and live filtering while the picker
// is open. Printable characters build the filter; arrows move the selection.
func (m *Model) handleModelPickerKey(msg tea.KeyMsg) (tea.Cmd, bool) {
	if !m.showModelPicker {
		return nil, false
	}

	switch msg.Type {
	case tea.KeyRunes:
		if !msg.Alt && len(msg.Runes) > 0 {
			m.pickerFilter += string(msg.Runes)
			m.pickerSel = 0
			m.pickerScroll = 0
			return nil, true
		}
	case tea.KeySpace:
		m.pickerFilter += " "
		m.pickerSel = 0
		m.pickerScroll = 0
		return nil, true
	case tea.KeyBackspace:
		if m.pickerFilter != "" {
			r := []rune(m.pickerFilter)
			m.pickerFilter = string(r[:len(r)-1])
			m.pickerSel = 0
			m.pickerScroll = 0
		}
		return nil, true
	case tea.KeyCtrlU:
		m.resetPickerFilter()
		return nil, true
	case tea.KeyCtrlR:
		if !m.pickerLoading {
			return m.openModelPicker(), true
		}
		return nil, true
	}

	total := len(m.pickerFiltered())
	cols := m.pickerColumns()
	move := func(delta int) {
		if total == 0 {
			return
		}
		m.pickerSel += delta
		if m.pickerSel < 0 {
			m.pickerSel = 0
		}
		if m.pickerSel >= total {
			m.pickerSel = total - 1
		}
		m.ensurePickerSelectionVisible()
	}
	switch msg.String() {
	case "esc":
		if m.pickerFilter != "" {
			m.resetPickerFilter()
		} else {
			m.showModelPicker = false
		}
		return nil, true
	case "up":
		move(-cols)
		return nil, true
	case "down":
		move(cols)
		return nil, true
	case "left":
		move(-1)
		return nil, true
	case "right":
		move(1)
		return nil, true
	case "pgup":
		move(-m.pickerVisibleRows() * cols)
		return nil, true
	case "pgdown":
		move(m.pickerVisibleRows() * cols)
		return nil, true
	case "home":
		if total > 0 {
			m.pickerSel = 0
			m.ensurePickerSelectionVisible()
		}
		return nil, true
	case "end":
		if total > 0 {
			m.pickerSel = total - 1
			m.ensurePickerSelectionVisible()
		}
		return nil, true
	case "enter":
		m.applyModelSelection()
		return nil, true
	}
	return nil, false
}

// handleModelPickerMouse selects or applies a model entry on click, and lets
// the wheel walk the grid while the picker owns the screen.
func (m *Model) handleModelPickerMouse(msg tea.MouseMsg) bool {
	if !m.showModelPicker {
		return false
	}
	if msg.Action != tea.MouseActionPress {
		return false
	}
	cols := m.pickerColumns()
	total := len(m.pickerFiltered())
	switch msg.Button {
	case tea.MouseButtonWheelUp:
		m.pickerSel -= cols
		if m.pickerSel < 0 {
			m.pickerSel = 0
		}
		m.ensurePickerSelectionVisible()
		return true
	case tea.MouseButtonWheelDown:
		if total > 0 {
			m.pickerSel += cols
			if m.pickerSel >= total {
				m.pickerSel = total - 1
			}
		}
		m.ensurePickerSelectionVisible()
		return true
	case tea.MouseButtonLeft:
		for _, hit := range m.pickerHits {
			if hit.Row != msg.Y {
				continue
			}
			if msg.X < hit.X0 || msg.X >= hit.X1 {
				continue
			}
			if hit.Index == m.pickerSel {
				m.applyModelSelection()
			} else {
				m.pickerSel = hit.Index
				m.ensurePickerSelectionVisible()
			}
			return true
		}
	}
	return false
}

// pickerEntry renders one model entry ("12. vendor/model") within colW visible
// cells. The vendor prefix gets an accent color so long catalogs stay scannable.
func (m *Model) pickerEntry(pm pickerModel, colW int, selected bool) string {
	numW := len(strconv.Itoa(max(1, len(m.pickerModels))))
	num := fmt.Sprintf("%*d.", numW, pm.Num)

	dead := agent.ModelUnavailableReason(pm.ID) != ""

	marker := " "
	markerStyle := lipgloss.NewStyle().Foreground(m.theme.TextDim)
	switch {
	case selected:
		marker = "▸"
		markerStyle = lipgloss.NewStyle().Foreground(m.theme.Primary).Bold(true)
	case pm.ID == m.pickerCurrent:
		marker = "●"
		markerStyle = lipgloss.NewStyle().Foreground(m.theme.Success)
	case dead:
		marker = "†"
	}

	numStyle := lipgloss.NewStyle().Foreground(m.theme.TextDim)
	nameStyle := lipgloss.NewStyle().Foreground(m.theme.Text)
	prefixStyle := lipgloss.NewStyle().Foreground(m.theme.Accent)
	if selected {
		markerStyle = lipgloss.NewStyle().Foreground(m.theme.Background).Bold(true)
		numStyle = lipgloss.NewStyle().Foreground(m.theme.Background).Bold(true)
		nameStyle = lipgloss.NewStyle().Foreground(m.theme.Background).Bold(true)
		prefixStyle = nameStyle
	} else if dead {
		nameStyle = nameStyle.Foreground(m.theme.TextDim)
		prefixStyle = prefixStyle.Foreground(m.theme.TextDim)
	}

	prefixW := 1 + 1 + len(num) + 1 // marker + space + "N." + space
	avail := colW - prefixW - 2
	name := truncate(pm.ID, max(4, avail))

	vendor, model := "", name
	if i := strings.Index(name, "/"); i > 0 {
		vendor, model = name[:i+1], name[i+1:]
	}

	entry := markerStyle.Render(marker) + " " + numStyle.Render(num) + " "
	if vendor != "" {
		entry += prefixStyle.Render(vendor)
	}
	entry += nameStyle.Render(model)

	pad := colW - ansi.StringWidth(entry)
	if pad > 0 {
		entry += strings.Repeat(" ", pad)
	}

	if selected {
		entry = lipgloss.NewStyle().
			Background(m.theme.Primary).
			Foreground(m.theme.Background).
			Bold(true).Render(entry)
	}

	return entry
}

// renderModelPicker renders the overlay: the provider's model catalog as a
// three-column grid of "index. name" entries with the current model marked.
// Typing filters the grid live; indices stay tied to the full catalog so
// `/models <index>` always matches what is displayed.
func (m *Model) renderModelPicker(width, height int) string {
	m.pickerHits = m.pickerHits[:0]
	if width <= 0 || height <= 0 {
		return ""
	}

	cols := m.pickerColumns()
	total := len(m.pickerModels)
	filtered := m.pickerFiltered()
	count := len(filtered)

	title := lipgloss.NewStyle().Foreground(m.theme.Primary).Bold(true).Render("SELECT MODEL")
	providerTag := lipgloss.NewStyle().Foreground(m.theme.Accent).Render(m.pickerProvider)
	if total > 0 {
		providerTag += lipgloss.NewStyle().Foreground(m.theme.TextDim).Render(fmt.Sprintf(" (%d models)", total))
	}

	var statusLine string
	switch {
	case m.pickerFilter != "":
		statusLine = fmt.Sprintf("  %s %s %s",
			lipgloss.NewStyle().Foreground(m.theme.TextMuted).Render("Filter:"),
			lipgloss.NewStyle().Foreground(m.theme.Primary).Bold(true).Render(m.pickerFilter),
			lipgloss.NewStyle().Foreground(m.theme.TextDim).Render(fmt.Sprintf("· %d/%d matches · Esc clears · ctrl+u clears", count, total)),
		)
	default:
		statusLine = "  " + lipgloss.NewStyle().Foreground(m.theme.TextDim).Render("type to filter · ↑↓←→ move · Enter apply · ctrl+r refresh · Esc close")
	}

	lines := []string{
		fmt.Sprintf("  %s — %s", title, providerTag),
		fmt.Sprintf("  %s %s",
			lipgloss.NewStyle().Foreground(m.theme.TextMuted).Render("Current:"),
			StatusOnStyle.Render(m.pickerCurrent)),
		statusLine,
		lipgloss.NewStyle().Foreground(m.theme.BorderSubtle).Render("  " + strings.Repeat("─", max(4, width-6))),
	}

	switch {
	case m.pickerLoading:
		lines = append(lines, "", "  "+lipgloss.NewStyle().Foreground(m.theme.TextMuted).Italic(true).Render("Fetching model catalog…"))
	case m.pickerErr != "":
		lines = append(lines, "",
			"  "+lipgloss.NewStyle().Foreground(m.theme.Error).Render("✗ "+truncate(m.pickerErr, max(20, width-6))),
			"  "+lipgloss.NewStyle().Foreground(m.theme.TextDim).Render("  Set a specific id instead: /models <id>"),
			"  "+lipgloss.NewStyle().Foreground(m.theme.TextDim).Render("  Press ctrl+r to retry, Esc to close."))
	case total == 0:
		lines = append(lines, "", "  "+lipgloss.NewStyle().Foreground(m.theme.TextMuted).Render("No models returned by the provider."))
	case count == 0:
		lines = append(lines, "",
			"  "+lipgloss.NewStyle().Foreground(m.theme.Warning).Render(fmt.Sprintf("No models match %q", truncate(m.pickerFilter, 40))),
			"  "+lipgloss.NewStyle().Foreground(m.theme.TextDim).Render("  Backspace to edit · Esc to clear the filter"))
	default:
		rows := m.pickerVisibleRows()
		colW := (width - 2 - (cols - 1)) / cols
		if cols == 1 {
			colW = width - 2
		}
		if colW < 12 {
			colW = 12
		}

		startRow := m.pickerScroll
		totalRows := (count + cols - 1) / cols
		endRow := startRow + rows
		if endRow > totalRows {
			endRow = totalRows
		}
		if startRow > endRow {
			startRow = endRow
		}

		if startRow > 0 {
			lines = append(lines, "  "+lipgloss.NewStyle().Foreground(m.theme.TextDim).Render(fmt.Sprintf("↑ %d more", startRow*cols)))
		}
		for r := startRow; r < endRow; r++ {
			rowStr := ""
			rowY := m.contentTopY() + 1 + len(lines)
			base := r * cols
			for c := 0; c < cols; c++ {
				idx := base + c
				if idx >= count {
					break
				}
				selected := idx == m.pickerSel
				rowStr += m.pickerEntry(filtered[idx], colW, selected)
				x0 := 1 + c*colW
				m.pickerHits = append(m.pickerHits, modelPickerHit{Row: rowY, X0: x0, X1: x0 + colW, Index: idx})
			}
			lines = append(lines, strings.TrimRight(rowStr, " "))
		}
		if endRow < totalRows {
			lines = append(lines, "  "+lipgloss.NewStyle().Foreground(m.theme.TextDim).Render(fmt.Sprintf("↓ %d more", (totalRows-endRow)*cols)))
		}
	}

	lines = append(lines, "",
		"  "+lipgloss.NewStyle().Foreground(m.theme.TextDim).Render("● current  ▸ selected  † retired   ·   /models <index>"))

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
