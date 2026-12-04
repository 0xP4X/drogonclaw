package tui

import (
	"errors"
	"strings"
	"testing"

	"github.com/0xP4X/drogonclaw-go/internal/agent"
	tea "github.com/charmbracelet/bubbletea"
)

func TestModelPickerWithoutProviderShowsError(t *testing.T) {
	m := &Model{}
	cmd := m.openModelPicker()
	if cmd != nil {
		t.Fatal("expected no fetch command without an active provider")
	}
	if !m.showModelPicker || m.pickerLoading {
		t.Fatal("picker should be open and not loading")
	}
	if m.pickerErr == "" {
		t.Fatal("expected a configuration error message")
	}
}

func TestModelPickerMutualExclusionWithSubagents(t *testing.T) {
	m := &Model{}
	m.openModelPicker()
	m.toggleSubagentsPanel()
	if m.showModelPicker {
		t.Fatal("opening the subagent panel must close the model picker")
	}
	m.openModelPicker()
	if m.showSubagents {
		t.Fatal("opening the model picker must close the subagent panel")
	}
}

func TestModelPickerPreselectAndApply(t *testing.T) {
	m := &Model{}
	m.modelName = "b"
	m.showModelPicker = true
	m.handleModelListMsg(ModelListMsg{Models: []string{"a", "b", "c"}})

	if m.pickerLoading {
		t.Fatal("loading flag must clear after a catalog arrives")
	}
	if m.pickerSel != 1 {
		t.Fatalf("expected current model preselect index 1, got %d", m.pickerSel)
	}

	if _, handled := m.handleModelPickerKey(keyMsg(t, "down")); !handled || m.pickerSel != 2 {
		t.Fatalf("down must move selection to 2, got %d", m.pickerSel)
	}
	if _, handled := m.handleModelPickerKey(keyMsg(t, "enter")); !handled {
		t.Fatal("enter must be handled by the picker")
	}
	if m.showModelPicker {
		t.Fatal("applying a model must close the picker")
	}
	if m.modelName != "c" {
		t.Fatalf("expected modelName c, got %q", m.modelName)
	}
	if m.pickerCurrent != "c" {
		t.Fatalf("picker current must follow the applied model, got %q", m.pickerCurrent)
	}
}

func TestModelPickerKeyboardClampsAndEscapes(t *testing.T) {
	m := &Model{modelName: "a"}
	m.showModelPicker = true
	m.handleModelListMsg(ModelListMsg{Models: []string{"a", "b"}})

	m.handleModelPickerKey(keyMsg(t, "up"))
	if m.pickerSel != 0 {
		t.Fatalf("selection must clamp at 0, got %d", m.pickerSel)
	}
	m.handleModelPickerKey(keyMsg(t, "down"))
	m.handleModelPickerKey(keyMsg(t, "down"))
	if m.pickerSel != 1 {
		t.Fatalf("selection must clamp at last index, got %d", m.pickerSel)
	}
	if _, handled := m.handleModelPickerKey(keyMsg(t, "esc")); !handled || m.showModelPicker {
		t.Fatal("esc must close the picker")
	}
	if _, handled := m.handleModelPickerKey(keyMsg(t, "down")); handled {
		t.Fatal("keys must pass through once the picker is closed")
	}
}

func TestModelPickerErrorAndClosedMessages(t *testing.T) {
	m := &Model{}
	m.handleModelListMsg(ModelListMsg{Models: []string{"a"}})
	if m.pickerModels != nil {
		t.Fatal("catalogs for a closed picker must be ignored")
	}

	m.showModelPicker = true
	m.pickerLoading = true
	m.handleModelListMsg(ModelListMsg{Err: errors.New("boom")})
	if m.pickerLoading || !strings.Contains(m.pickerErr, "boom") {
		t.Fatalf("error state not recorded: loading=%v err=%q", m.pickerLoading, m.pickerErr)
	}
}

func TestModelPickerRenderAndMouseApply(t *testing.T) {
	m := &Model{theme: DefaultTheme, width: 120, height: 30}
	m.showModelPicker = true
	m.pickerProvider = "nvidia"
	m.pickerCurrent = "b"
	m.pickerModels = []string{"a", "b", "c"}
	m.pickerSel = 1

	out := m.renderModelPicker(80, 20)
	if !strings.Contains(out, "Select model") || !strings.Contains(out, "nvidia") {
		t.Fatalf("picker header missing: %q", out)
	}
	if len(m.pickerHits) != 3 {
		t.Fatalf("expected 3 clickable entries, got %d", len(m.pickerHits))
	}
	if m.pickerHits[0].Row != 5 {
		t.Fatalf("first model row should be at absolute y=5, got %d", m.pickerHits[0].Row)
	}
	if m.pickerHits[0].Row != m.pickerHits[1].Row || m.pickerHits[1].Row != m.pickerHits[2].Row {
		t.Fatalf("3-column grid must place the first three models on one row: %+v", m.pickerHits)
	}

	clickHit := func(hit modelPickerHit) tea.MouseMsg {
		return tea.MouseMsg{X: hit.X0 + 1, Y: hit.Row, Action: tea.MouseActionPress, Button: tea.MouseButtonLeft}
	}
	target := m.pickerHits[2]
	if !m.handleModelPickerMouse(clickHit(target)) {
		t.Fatal("click on a picker entry must be handled")
	}
	if m.pickerSel != 2 {
		t.Fatalf("click must select index 2, got %d", m.pickerSel)
	}
	if !m.handleModelPickerMouse(clickHit(target)) || m.showModelPicker {
		t.Fatal("clicking the already-selected entry must apply and close")
	}
	if m.modelName != "c" {
		t.Fatalf("expected applied model c, got %q", m.modelName)
	}
}

func TestModelPickerGridNavigation(t *testing.T) {
	m := &Model{width: 120, height: 40}
	m.showModelPicker = true
	m.pickerModels = []string{"1", "2", "3", "4", "5", "6", "7"}
	m.pickerSel = 0

	if _, handled := m.handleModelPickerKey(keyMsg(t, "down")); !handled || m.pickerSel != 3 {
		t.Fatalf("down must move a full row (3 cols), got %d", m.pickerSel)
	}
	m.handleModelPickerKey(keyMsg(t, "right"))
	if m.pickerSel != 4 {
		t.Fatalf("right must move one entry, got %d", m.pickerSel)
	}
	m.handleModelPickerKey(keyMsg(t, "up"))
	if m.pickerSel != 1 {
		t.Fatalf("up must move back one row, got %d", m.pickerSel)
	}
	m.handleModelPickerKey(keyMsg(t, "left"))
	if m.pickerSel != 0 {
		t.Fatalf("left must move back one entry, got %d", m.pickerSel)
	}
	m.handleModelPickerKey(keyMsg(t, "left"))
	if m.pickerSel != 0 {
		t.Fatalf("selection must clamp at 0, got %d", m.pickerSel)
	}
	_, _ = m.handleModelPickerKey(keyMsg(t, "end"))
	if m.pickerSel != 6 {
		t.Fatalf("end must jump to the last model, got %d", m.pickerSel)
	}
}

func TestModelPickerDeduplicatesCatalog(t *testing.T) {
	m := &Model{}
	m.modelName = "b"
	m.showModelPicker = true
	m.handleModelListMsg(ModelListMsg{Models: []string{"a", "b", "a", "  ", "c", "b", "A"}})

	want := []string{"a", "b", "c"}
	if len(m.pickerModels) != len(want) {
		t.Fatalf("expected %d deduplicated models, got %v", len(want), m.pickerModels)
	}
	for i, id := range want {
		if m.pickerModels[i] != id {
			t.Fatalf("dedupe order not preserved: %v", m.pickerModels)
		}
	}
	if m.pickerSel != 1 {
		t.Fatalf("current model must stay preselected after dedupe, got %d", m.pickerSel)
	}
}

// typeFilter feeds a string to the picker one rune at a time, as keystrokes
// arrive from the terminal.
func typeFilter(t *testing.T, m *Model, s string) {
	t.Helper()
	for _, r := range s {
		msg := tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}}
		if r == ' ' {
			msg = tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}}
		}
		if _, handled := m.handleModelPickerKey(msg); !handled {
			t.Fatalf("rune %q must be consumed by the picker filter", r)
		}
	}
}

func TestModelPickerTypeToFilter(t *testing.T) {
	m := &Model{width: 120, height: 40}
	m.showModelPicker = true
	m.pickerModels = []string{
		"meta/llama-3.1-70b-instruct",
		"meta/llama-3.1-8b-instruct",
		"deepseek-ai/deepseek-r1",
		"google/gemma-2-27b",
	}
	m.pickerSel = 0

	typeFilter(t, m, "llama")
	if m.pickerFilter != "llama" {
		t.Fatalf("filter not recorded: %q", m.pickerFilter)
	}
	filtered := m.pickerFiltered()
	if len(filtered) != 2 {
		t.Fatalf("expected 2 llama matches, got %d (%v)", len(filtered), filtered)
	}
	if filtered[0].Num != 1 || filtered[1].Num != 2 {
		t.Fatalf("indices must stay tied to the full catalog, got %+v", filtered)
	}

	if _, handled := m.handleModelPickerKey(keyMsg(t, "down")); !handled || m.pickerSel != 1 {
		t.Fatalf("down on a 2-item filtered grid must select the second match, got %d", m.pickerSel)
	}
	if _, handled := m.handleModelPickerKey(keyMsg(t, "enter")); !handled || m.showModelPicker {
		t.Fatal("enter must apply the highlighted filtered model")
	}
	if m.modelName != "meta/llama-3.1-8b-instruct" {
		t.Fatalf("applied %q instead of the filtered match", m.modelName)
	}
}

func TestModelPickerFilterMultiTokenAndBackspace(t *testing.T) {
	m := &Model{width: 120, height: 40}
	m.showModelPicker = true
	m.pickerModels = []string{
		"meta/llama-3.1-70b-instruct",
		"meta/llama-3.1-8b-instruct",
		"deepseek-ai/deepseek-r1",
	}

	typeFilter(t, m, "llama 70b")
	filtered := m.pickerFiltered()
	if len(filtered) != 1 || filtered[0].ID != "meta/llama-3.1-70b-instruct" {
		t.Fatalf("multi-token filter must AND the tokens, got %v", filtered)
	}

	m.handleModelPickerKey(tea.KeyMsg{Type: tea.KeyBackspace})
	m.handleModelPickerKey(tea.KeyMsg{Type: tea.KeyBackspace})
	m.handleModelPickerKey(tea.KeyMsg{Type: tea.KeyBackspace})
	if m.pickerFilter != "llama " {
		t.Fatalf("backspace must trim one rune at a time, got %q", m.pickerFilter)
	}

	m.handleModelPickerKey(tea.KeyMsg{Type: tea.KeyCtrlU})
	if m.pickerFilter != "" || m.pickerSel != 0 {
		t.Fatalf("ctrl+u must clear the filter: filter=%q sel=%d", m.pickerFilter, m.pickerSel)
	}
}

func TestModelPickerEscClearsThenCloses(t *testing.T) {
	m := &Model{width: 120, height: 40}
	m.showModelPicker = true
	m.pickerModels = []string{"a", "b"}
	typeFilter(t, m, "b")

	if _, handled := m.handleModelPickerKey(keyMsg(t, "esc")); !handled {
		t.Fatal("esc must be handled")
	}
	if m.pickerFilter != "" {
		t.Fatalf("first esc must clear the filter, got %q", m.pickerFilter)
	}
	if !m.showModelPicker {
		t.Fatal("first esc must not close a non-empty filter's picker")
	}
	m.handleModelPickerKey(keyMsg(t, "esc"))
	if m.showModelPicker {
		t.Fatal("second esc must close the picker")
	}
}

func TestModelPickerFilteredRenderKeepsCatalogNumbers(t *testing.T) {
	m := &Model{theme: DefaultTheme, width: 120, height: 30}
	m.showModelPicker = true
	m.pickerProvider = "nvidia"
	m.pickerCurrent = "deepseek-ai/deepseek-r1"
	m.pickerModels = []string{"a-model", "b-model", "deepseek-ai/deepseek-r1", "c-model"}
	typeFilter(t, m, "deepseek")

	out := m.renderModelPicker(80, 20)
	if !strings.Contains(out, "3.") || !strings.Contains(out, "deepseek-ai/deepseek-r1") {
		t.Fatalf("filtered entry must keep its catalog number 3: %q", out)
	}
	if strings.Contains(out, "a-model") || strings.Contains(out, "b-model") {
		t.Fatalf("filtered-out models must not render: %q", out)
	}
	if len(m.pickerHits) != 1 || m.pickerHits[0].Index != 0 {
		t.Fatalf("mouse hits must index into the filtered list: %+v", m.pickerHits)
	}
	if !strings.Contains(out, "1/4") {
		t.Fatalf("status line must show filtered/total counts: %q", out)
	}
}

func TestModelPickerMarksUnavailableModels(t *testing.T) {
	const dead = "vendor/dead-model"
	agent.NoteModelUnavailable(dead, "end of life")
	t.Cleanup(func() { agent.MarkModelAvailable(dead) })

	m := &Model{theme: DefaultTheme, width: 120, height: 30}
	m.showModelPicker = true
	m.pickerProvider = "vendor"
	m.pickerCurrent = "vendor/alive-model"
	m.pickerModels = []string{"vendor/alive-model", dead}

	out := m.renderModelPicker(80, 20)
	if !strings.Contains(out, dead) {
		t.Fatalf("dead model must still be listed: %q", out)
	}
	if got := strings.Count(out, "†"); got != 2 {
		t.Fatalf("expected exactly one retired marker plus the one in the legend, got %d: %q", got, out)
	}
}
