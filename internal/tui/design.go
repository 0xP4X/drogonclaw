package tui

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/0xP4X/drogonclaw-go/internal/agent"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

// Glyph language. One job per glyph, the same as the Claude CLI transcript:
// ⏺ starts a turn (agent prose, or a tool call), ⎿ connects a tool call to
// its output, › marks what the operator typed, and the progress and state
// glyphs are used only in the footer and activity line.
const (
	glyphBullet    = "⏺"
	glyphConnector = "⎿"
	glyphDone      = "✓"
	glyphFail      = "✗"
	glyphBrand     = "◆"
	glyphPrompt    = "›"
	glyphFilled    = "▰"
	glyphEmpty     = "▱"
	glyphPending   = "○"
)

var (
	ToolRailStyle     = lipgloss.NewStyle().Foreground(DefaultTheme.TextDim)
	AgentGutterStyle  = lipgloss.NewStyle().Foreground(DefaultTheme.Text)
	SectionLabelStyle = lipgloss.NewStyle().Foreground(DefaultTheme.TextDim)
)

// progressBar draws done/total as a row of filled and empty cells.
func progressBar(done, total, width int, fill, empty lipgloss.Color) string {
	if total <= 0 || width <= 0 {
		return ""
	}
	done = clamp(done, 0, total)
	filled := done * width / total
	var sb strings.Builder
	sb.WriteString(lipgloss.NewStyle().Foreground(fill).Render(strings.Repeat(glyphFilled, filled)))
	sb.WriteString(lipgloss.NewStyle().Foreground(empty).Render(strings.Repeat(glyphEmpty, width-filled)))
	return sb.String()
}

// toolOutputPrefix connects the first output line of a tool call with ⎿ and
// indents the rest under it.
func toolOutputPrefix(first bool) string {
	if first {
		return ToolRailStyle.Render("  " + glyphConnector + "  ")
	}
	return "     "
}

// gutterBlock starts an agent turn with ⏺ on its first non-blank line and
// indents everything else to line up under the text.
func gutterBlock(lines []string) string {
	out := make([]string, len(lines))
	marked := false
	for i, l := range lines {
		if strings.TrimSpace(ansi.Strip(l)) == "" {
			out[i] = ""
			continue
		}
		if !marked {
			out[i] = AgentGutterStyle.Render(glyphBullet+" ") + l
			marked = true
			continue
		}
		out[i] = "  " + l
	}
	return strings.Join(out, "\n")
}

// streamingLines renders the in-flight agent reply as plain wrapped text. The
// markdown renderer runs once, when the reply is complete; running it on every
// streamed chunk made long replies redraw slowly.
func (m *Model) streamingLines(width int) string {
	raw := strings.TrimRight(m.currentResponse, "\n")
	if raw == "" {
		return ""
	}
	src := strings.Split(raw, "\n")
	plain := make([]string, len(src))
	for i, l := range src {
		plain[i] = AgentTextStyle.Render(l)
	}
	block := gutterBlock(plain)
	if width <= 4 {
		return block
	}
	return wrapStyledLine(block, width)
}

// userMessageLine renders what the operator typed as a band across the full
// width, so their turns stand apart from agent output.
func (m *Model) userMessageLine(raw string) string {
	return lipgloss.NewStyle().
		Background(m.theme.BackgroundSurface).
		Foreground(m.theme.Text).
		Bold(true).
		Width(max(1, m.width)).
		Render(glyphPrompt + " " + raw)
}

func brandText(s string) string {
	return lipgloss.NewStyle().Foreground(DefaultTheme.Primary).Bold(true).Render(s)
}

// toolRow renders one tool call on a single line: a coloured bullet, the short
// label, the argument that says what it is doing, and an optional trailing
// status such as the duration or "failed".
func (m *Model) toolRow(bullet lipgloss.Color, label, detail, meta string, failed bool) string {
	row := lipgloss.NewStyle().Foreground(bullet).Render(glyphBullet) + " " +
		lipgloss.NewStyle().Foreground(m.theme.Text).Bold(true).Render(label)
	if detail != "" {
		row += "  " + lipgloss.NewStyle().Foreground(m.theme.TextMuted).Render(detail)
	}
	if meta != "" {
		style := lipgloss.NewStyle().Foreground(m.theme.TextDim)
		if failed {
			style = lipgloss.NewStyle().Foreground(m.theme.Error)
		}
		row += "  " + style.Render(meta)
	}
	return row
}

// findingKind classifies a stored finding "[TYPE] description (source: tool)"
// by its type prefix, not by substring, so tool names cannot cause false hits.
func findingKind(f string) string {
	low := strings.ToLower(f)
	switch {
	case strings.HasPrefix(low, "[flag]") || strings.Contains(low, "flag{") || strings.Contains(low, "ctf{"):
		return "flag"
	case strings.HasPrefix(low, "[vulnerability]") || strings.Contains(low, "cve-"):
		return "vuln"
	case strings.HasPrefix(low, "[credential]"):
		return "cred"
	default:
		return "info"
	}
}

var findingSourceRe = regexp.MustCompile(`\(source:\s*([^)]*)\)`)

// findingSummary condenses the findings one tool call produced into a single
// line: counts by kind, the first piece of evidence, and where to see the rest.
// Long scans stay readable instead of printing one row per match.
func (m *Model) findingSummary(findings []string) string {
	counts := map[string]int{}
	for _, f := range findings {
		counts[findingKind(f)]++
	}
	var parts []string
	add := func(kind, one, many string, style lipgloss.Style) {
		if n := counts[kind]; n > 0 {
			word := one
			if n > 1 {
				word = fmt.Sprintf("%d %s", n, many)
			} else {
				word = fmt.Sprintf("1 %s", one)
			}
			parts = append(parts, style.Render(word))
		}
	}
	add("flag", "flag", "flags", StatusOnStyle)
	add("vuln", "vulnerability", "vulnerabilities", StatusAlertStyle)
	add("cred", "credential", "credentials", WarningStyle)
	add("info", "finding", "findings", InfoStyle)

	first := findings[0]
	source := ""
	if m := findingSourceRe.FindStringSubmatch(first); m != nil {
		source = agent.ToolLabel(strings.TrimSpace(m[1]))
	}
	display := strings.TrimSpace(findingSourceRe.ReplaceAllString(first, ""))
	evidence := display
	if idx := strings.Index(display, "] "); idx >= 0 {
		evidence = strings.TrimSpace(display[idx+2:])
	}
	line := strings.Join(parts, "  ") + "  " + truncate(evidence, 110)
	if source != "" {
		line += HintDescStyle.Render("  ← " + source)
	}
	return line + HintDescStyle.Render("  · /findings")
}
