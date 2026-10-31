package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/glamour"
	"github.com/charmbracelet/x/ansi"
)

func responseTestModel(t *testing.T, width int) Model {
	t.Helper()
	renderer, err := glamour.NewTermRenderer(glamour.WithAutoStyle(), glamour.WithWordWrap(width))
	if err != nil {
		t.Fatal(err)
	}
	return Model{width: width, mdRenderer: renderer}
}

func TestNormalizeAgentResponseCollapsesExcessBlankLines(t *testing.T) {
	got := normalizeAgentResponse("## Recon\n\n\n\n• nmap\n\n\n• httpx")
	if strings.Contains(got, "\n\n\n") {
		t.Fatalf("excessive blank lines retained: %q", got)
	}
}

func TestNormalizeAgentResponsePreservesCodeBlockSpacing(t *testing.T) {
	got := normalizeAgentResponse("before\n\n\n```text\na\n\n\nb\n```\n\n\nafter")
	if !strings.Contains(got, "a\n\n\nb") {
		t.Fatalf("code block spacing changed: %q", got)
	}
}

func TestRenderAgentResponseFormatsToolNamesCompactly(t *testing.T) {
	m := responseTestModel(t, 72)
	got := ansi.Strip(m.renderAgentResponseString("• `run_nmap` / `run_nuclei` — discovery"))
	if !strings.Contains(got, "run_nmap") || !strings.Contains(got, "run_nuclei") {
		t.Fatalf("tool names missing: %q", got)
	}
}
