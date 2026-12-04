package tui

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/0xP4X/drogonclaw-go/internal/agent"
	"github.com/charmbracelet/bubbles/textarea"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

type WelcomeBannerMsg struct {
	Show bool
}

func (m *Model) handleAgentEvent(ev agent.Event) []tea.Cmd {
	var cmds []tea.Cmd

	// Structured subagent activity is tracked as live entries (sidebar + panel)
	// and also annotated inline in the transcript.
	if m.handleSubagentEvent(ev) {
		cmds = append(cmds, waitForEvent(m.eventsCh()))
		return cmds
	}

	switch ev.Type {
	case agent.EvThinking:
		m.lastStatus = ev.Content
		m.phase = phaseFromStatus(ev.Content, "reasoning")
		m.phaseDetail = ev.Content

	case agent.EvReasoning:
		// Accumulate model thinking; it is flushed to the transcript as a
		// dim "Thinking" block when the next output arrives (opencode-style).
		m.thinkingBuf += ev.Content
		m.phase = "reasoning"
		m.phaseDetail = "thinking"

	case agent.EvTodos:
		m.todos = ev.Todos
		if len(ev.Todos) > 0 {
			done, _, _ := todoCounts(ev.Todos)
			m.phaseDetail = fmt.Sprintf("todos %d/%d", done, len(ev.Todos))
		}

	case agent.EvPlan:
		m.lastPlan = ev.Plan
		m.phase = "planning"
		if ev.Plan != nil && len(ev.Plan.Steps) > 0 {
			m.phaseDetail = fmt.Sprintf("plan: %d steps", len(ev.Plan.Steps))
			m.totalSteps = len(ev.Plan.Steps)
		} else {
			m.phaseDetail = "planning"
		}

	case agent.EvStatus:
		m.lastStatus = ev.Content
		m.phase = phaseFromStatus(ev.Content, m.phase)
		m.phaseDetail = ev.Content
		if strings.HasPrefix(ev.Content, "[SUBAGENT:") || strings.HasPrefix(ev.Content, "[PARALLEL]") {
			badge := SubagentBadgeStyle.Render("subagent")
			txt := SubagentTextStyle.Render(" " + ev.Content)
			m.appendLine(fmt.Sprintf("%s %s", badge, txt))
		}

	case agent.EvApproval:
		est := ev.Content
		if est == "" {
			est = "a while"
		}
		m.pendingApprovalTool = ev.Tool
		m.pendingApprovalEst = est
		m.appendLine(WarningStyle.Render(fmt.Sprintf("  ⏺ Approval needed: %s may take ~%s. Type y/n or press Enter to run.", ev.Tool, est)))
		m.phase = "waiting"
		m.phaseDetail = fmt.Sprintf("approval: %s", ev.Tool)

	case agent.EvToolStart:
		m.flushThinking()
		if m.currentResponse != "" {
			for _, line := range strings.Split(m.renderAgentResponseString(m.currentResponse), "\n") {
				m.lines = append(m.lines, line)
			}
			m.currentResponse = ""
			m.updateViewportContent()
		}

		m.activeToolName = ev.Tool
		m.lastTool = ev.Tool
		m.phase = "executing"
		m.phaseDetail = ev.Tool
		m.toolStartTime = time.Now()
		m.stepCount++

		// Track recent tools for sidebar display (keep last 10)
		m.recentTools = append([]string{ev.Tool}, m.recentTools...)
		if len(m.recentTools) > 10 {
			m.recentTools = m.recentTools[:10]
		}

		// Log to session timeline
		if m.sessionLog != nil {
			m.sessionLog.LogToolStart(ev.Tool, ev.Args, m.stepCount, m.totalSteps)
		}

		// Update tool detail panel
		if m.showToolDetail {
			m.updateToolDetail(ev.Tool, ev.Args, m.toolStartTime)
		}

		// Compact: single start row without args in transcript
		m.appendLine(ToolStartStyle.Render(glyphBullet + " " + ev.Tool))
		m.activeToolLine = len(m.lines) - 1

	case agent.EvToolDone:
		m.activeToolName = ""
		m.lastToolResult = ev.Result // Store full raw output for detail view
		m.phase = "verifying"
		m.phaseDetail = ev.Tool
		elapsed := time.Since(m.toolStartTime)
		m.toolCount++ // track total tool executions

		isError := strings.Contains(strings.ToLower(ev.Result), "error") ||
			strings.Contains(strings.ToLower(ev.Result), "failed") ||
			strings.Contains(strings.ToLower(ev.Result), "exit status 127")

		// Log to session timeline
		if m.sessionLog != nil {
			m.sessionLog.LogToolComplete(ev.Tool, ev.Result, elapsed.Round(time.Millisecond).String(), !isError)
		}

		// Complete tool detail panel
		if m.showToolDetail {
			m.completeToolDetail(ev.Result, elapsed, !isError)
		}

		// Detect and log findings (task-list management is bookkeeping, not
		// evidence — its checklist text must never be mined for findings).
		var newFindings []string
		if ev.Tool != "todo_write" {
			findings := detectFindings(ev.Result, ev.Tool)
			for _, finding := range findings {
				if m.sessionLog != nil {
					m.sessionLog.LogFinding(finding.Type, finding.Description, finding.Source)
				}
				// Store as "[TYPE] description (source: tool)" so /findings can show the real
				// evidence line and where it came from, instead of a generic encapsulated badge.
				entry := fmt.Sprintf("[%s] %s (source: %s)", strings.ToUpper(finding.Type), finding.Description, finding.Source)
				m.findings = append(m.findings, entry)
				newFindings = append(newFindings, entry)
				m.findingCount++
			}
		}

		// Replace start row with compact completion row
		completionLine := ""
		dur := elapsed.Round(10 * time.Millisecond).String()
		bullet, mark := m.theme.Success, glyphDone
		if isError {
			bullet, mark = m.theme.Error, glyphFail
		}
		completionLine = lipgloss.NewStyle().Foreground(bullet).Render(glyphBullet) + " " +
			lipgloss.NewStyle().Foreground(m.theme.Text).Bold(true).Render(ev.Tool) +
			HintDescStyle.Render("  "+mark+" "+dur)
		if m.activeToolLine >= 0 && m.activeToolLine < len(m.lines) {
			m.lines[m.activeToolLine] = completionLine
		} else {
			m.appendLine(completionLine)
		}

		if ev.Tool == "todo_write" {
			done, _, _ := todoCounts(m.todos)
			if len(m.todos) > 0 {
				m.appendLine(HintDescStyle.Render(fmt.Sprintf("  tasks %d/%d", done, len(m.todos))))
			}
			for _, row := range m.renderTodoRows(6, max(24, m.width-8)) {
				m.appendLine(row)
			}
		} else {
			// Compact output preview: meaningful evidence/error lines only, max 4 lines
			outputLines := sanitizeToolOutputLines(ev.Result)
			if len(outputLines) > 0 {
				// If output was collapsed, we want to show head + collapse summary + tail
				// but limited to a reasonable number of lines total
				if len(outputLines) > 6 {
					// Keep head (3), collapse summary (1), tail (2) = 6 lines max
					head := outputLines[:3]
					tail := outputLines[len(outputLines)-2:]
					// Find the collapse summary line
					var collapseLine string
					for _, l := range outputLines[3 : len(outputLines)-2] {
						if strings.Contains(l, "lines collapsed") {
							collapseLine = l
							break
						}
					}
					outputLines = head
					if collapseLine != "" {
						outputLines = append(outputLines, collapseLine)
					}
					outputLines = append(outputLines, tail...)
				} else if len(outputLines) > 4 {
					outputLines = outputLines[:4]
				}
				for i, line := range outputLines {
					line = strings.TrimLeft(line, " \t")
					// Redact credentials in output preview
					line = redactCredential(line)
					styledLine := colorizeOutputLine(truncateLine(stripXMLTags(line)))
					m.appendLine(toolOutputPrefix(i == 0) + styledLine)
				}
			}
		}

		// Inline findings as evidence-first rows (compact)
		if len(newFindings) > 0 {
			for _, f := range newFindings {
				// f is "[TYPE] description (source: tool)"
				display, source := splitFinding(f)
				evidence := display
				if idx := strings.Index(display, "] "); idx >= 0 {
					evidence = strings.TrimSpace(display[idx+2:])
				}
				if evidence == "" {
					evidence = display
				}
				low := strings.ToLower(f)
				var badge string
				// Classify by finding type prefix ("[TYPE] ...") rather than
				// substring matching, which false-positives on tool names that
				// happen to contain "rce" (e.g. "run_sqlmap" → "source" → "rce").
				switch {
				case strings.HasPrefix(low, "[flag]"):
					badge = StatusOnStyle.Render("🚩 FLAG")
				case strings.HasPrefix(low, "[vulnerability]"):
					badge = StatusAlertStyle.Render("⚡ VULN")
				case strings.HasPrefix(low, "[credential]"):
					badge = WarningStyle.Render("🔑 CRED")
				case strings.Contains(low, "flag{") || strings.Contains(low, "ctf{"):
					badge = StatusOnStyle.Render("🚩 FLAG")
				case strings.Contains(low, "cve-"):
					badge = StatusAlertStyle.Render("⚡ VULN")
				default:
					badge = InfoStyle.Render("🔍 INFO")
				}
				srcHint := ""
				if source != "" {
					srcHint = HintDescStyle.Render(fmt.Sprintf(" ← %s", source))
				}
				m.appendLine(toolOutputPrefix(false) + fmt.Sprintf("%s %s%s", badge, truncate(evidence, 96), srcHint))
			}
		}

		m.activeToolLine = -1

	case agent.EvToken:
		m.flushThinking()
		m.currentResponse += ev.Content
		// Update viewport in real-time for streaming responses (time-based throttle)
		if time.Since(m.lastStreamTime) >= 100*time.Millisecond {
			m.updateViewportContent()
			m.lastStreamTime = time.Now()
		}

	case agent.EvDone:
		m.flushThinking()
		if m.currentResponse != "" {
			for _, line := range strings.Split(m.renderAgentResponseString(m.currentResponse), "\n") {
				m.lines = append(m.lines, line)
			}
			m.currentResponse = ""
		} else if ev.Content != "" {
			for _, line := range strings.Split(m.renderAgentResponseString(ev.Content), "\n") {
				m.lines = append(m.lines, line)
			}
		}
		m.executing = false
		m.phase = "complete"
		m.phaseDetail = summarizeResult(ev.Content, 120)
		m.lastPlan = nil
		m.cancelFn = nil

		// Auto-surface any findings accumulated this turn
		if sessionFindings := m.sessionFindingsSince(m.lastFindingsIdx); len(sessionFindings) > 0 {
			m.appendLine(m.renderInlineFindingsBadges(sessionFindings))
			m.lastFindingsIdx += len(sessionFindings)
		}

		cmds = append(cmds, textarea.Blink)
		m.updateViewportContent()
		m.processQueue(&cmds)
		return cmds

	case agent.EvError:
		m.flushThinking()
		m.activeToolName = ""
		m.activeToolLine = -1
		m.phase = "error"
		m.phaseDetail = ev.Content
		m.lastPlan = nil
		m.appendLine(ErrorStyle.Render(fmt.Sprintf("  ✗ %s", ev.Content)))
		m.executing = false
		m.cancelFn = nil
		m.updateViewportContent()
		m.processQueue(&cmds)
		return cmds
	}

	cmds = append(cmds, waitForEvent(m.eventsCh()))
	return cmds
}

// sessionFindingsSince returns the findings added since the given index.
func (m *Model) sessionFindingsSince(fromIdx int) []string {
	if fromIdx >= len(m.findings) {
		return nil
	}
	return m.findings[fromIdx:]
}

// todoCounts tallies completed, in-progress and pending task entries.
func todoCounts(todos []agent.Todo) (done, inProgress, pending int) {
	for _, t := range todos {
		switch t.Status {
		case agent.TodoCompleted:
			done++
		case agent.TodoInProgress:
			inProgress++
		default:
			pending++
		}
	}
	return done, inProgress, pending
}

func (m *Model) flushThinking() {
	text := strings.TrimSpace(m.thinkingBuf)
	m.thinkingBuf = ""
	if text == "" {
		return
	}
	body := m.renderThinkingBody(text)
	if len(body) == 0 {
		return
	}
	b := &thinkingBlock{body: body, collapsed: true}
	m.thinkingBlocks = append(m.thinkingBlocks, b)
	if len(m.thinkingBlocks) > maxThinkingBlocks {
		m.thinkingBlocks = m.thinkingBlocks[len(m.thinkingBlocks)-maxThinkingBlocks:]
	}
}

// renderInlineFindingsBadges renders findings inline after each run with the
// actual evidence line and source tool — not just a generic badge. This is what
// the user asked for: "what the ai go, i should see details of that".
func (m *Model) renderInlineFindingsBadges(newFindings []string) string {
	if len(newFindings) == 0 {
		return ""
	}
	var parts []string
	for _, f := range newFindings {
		// f is "[TYPE] description (source: tool)" — split for structured rendering.
		display, source := splitFinding(f)
		evidence := display
		if idx := strings.Index(display, "] "); idx >= 0 {
			evidence = strings.TrimSpace(display[idx+2:])
		}
		if evidence == "" {
			evidence = display
		}
		low := strings.ToLower(f)
		var badge string
		// Classify by finding type prefix ("[TYPE] ...") rather than
		// substring matching, which false-positives on tool names that
		// happen to contain "rce" (e.g. "run_sqlmap" → "source" → "rce").
		switch {
		case strings.HasPrefix(low, "[flag]"):
			badge = StatusOnStyle.Render("🚩 FLAG")
		case strings.HasPrefix(low, "[vulnerability]"):
			badge = StatusAlertStyle.Render("⚡ VULN")
		case strings.HasPrefix(low, "[credential]"):
			badge = WarningStyle.Render("🔑 CRED")
		case strings.Contains(low, "flag{") || strings.Contains(low, "ctf{"):
			badge = StatusOnStyle.Render("🚩 FLAG")
		case strings.Contains(low, "cve-"):
			badge = StatusAlertStyle.Render("⚡ VULN")
		default:
			badge = InfoStyle.Render("🔍 INFO")
		}
		srcHint := ""
		if source != "" {
			srcHint = HintDescStyle.Render(fmt.Sprintf(" ← %s", source))
		}
		// Show the real evidence line (truncated only if absurdly long) + source.
		parts = append(parts, fmt.Sprintf("  %s %s%s", badge, truncate(evidence, 96), srcHint))
	}
	header := SectionHeaderStyle.Render("  ─── Findings Detected ─────────────────────────────")
	footer := HintDescStyle.Render("  tip: /findings for full list  ·  /timeline for raw evidence")
	return header + "\n" + strings.Join(parts, "\n") + "\n" + footer
}

// splitFinding splits "[TYPE] description (source: tool)" into display and source.
func splitFinding(f string) (string, string) {
	if idx := strings.LastIndex(f, " (source:"); idx > 0 {
		display := strings.TrimSpace(f[:idx])
		source := strings.TrimSuffix(strings.TrimSpace(f[idx:]), ")")
		source = strings.TrimPrefix(source, " (source:")
		return display, strings.TrimSpace(source)
	}
	return f, ""
}

// processQueue launches the next queued prompt (if any) once the current task
// finishes, so the operator can stack objectives without waiting around.
func (m *Model) processQueue(cmds *[]tea.Cmd) {
	if len(m.promptQueue) == 0 {
		return
	}
	next := m.promptQueue[0]
	m.promptQueue = m.promptQueue[1:]
	m.appendLine(QueueStyle.Render(fmt.Sprintf("  ▶ Running queued task (%d remaining): %s", len(m.promptQueue), next)))
	mm, cmd := m.handleInput(next)
	*m = *mm
	if cmd != nil {
		*cmds = append(*cmds, cmd)
	}
}

// colorizeOutputLine applies minimal styling so tool output stays readable
// without overwhelming the terminal. Errors and warnings get a color; everything
// else is plain.
func colorizeOutputLine(raw string) string {
	inner := strings.TrimSpace(raw)
	lower := strings.ToLower(inner)
	switch {
	case strings.HasPrefix(lower, "[error]") || strings.HasPrefix(lower, "error:") || strings.Contains(lower, " permission denied") || strings.Contains(lower, " connection refused") || strings.Contains(lower, " command not found") || strings.Contains(lower, "exit status 127"):
		return ErrorStyle.Render(raw)
	case strings.HasPrefix(lower, "[warning]") || strings.HasPrefix(lower, "warning:") || strings.HasPrefix(lower, "[!]"):
		return WarningStyle.Render(raw)
	case strings.HasPrefix(lower, "[+]") || strings.HasPrefix(lower, "[vulnerability]") || strings.HasPrefix(lower, "[flag]") || strings.HasPrefix(lower, "[ok]") || strings.HasPrefix(lower, "[✓]"):
		return ToolOutputSuccessStyle.Render(raw)
	default:
		return ToolOutputStyle.Render(raw)
	}
}

func sanitizeToolOutputLines(result string) []string {
	// Filter raw HTML index pages with font CSS dumps (useless for analysis)
	if strings.Contains(result, "@font-face") && strings.Contains(result, "--mat-sys-") {
		return []string{"[HTML/CSS Web Response — OWASP Juice Shop App Index]"}
	}
	// Filter raw Express 500 stacktrace dumps
	if strings.Contains(result, "Unexpected path:") && strings.Contains(result, "#stacktrace") {
		lines := strings.Split(result, "\n")
		for _, l := range lines {
			if strings.Contains(l, "Error:") {
				return []string{fmt.Sprintf("[HTTP 500 Server Error — %s]", strings.TrimSpace(l))}
			}
		}
		return []string{"[HTTP 500 Server Error — Unexpected path]"}
	}

	lines := strings.Split(result, "\n")
	var kept []string
	blankRun := 0
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			blankRun++
			if blankRun > 2 {
				continue
			}
			kept = append(kept, "")
			continue
		}
		blankRun = 0
		lower := strings.ToLower(trimmed)
		if isToolOutputNoise(lower) {
			continue
		}
		kept = append(kept, line)
	}
	if len(kept) > 0 && kept[len(kept)-1] == "" {
		kept = kept[:len(kept)-1]
	}

	if len(kept) <= 12 {
		return kept
	}
	// Keep the head and tail so the user sees both the start and the
	// important end of a long scan, with a compact summary line in between.
	out := make([]string, 0, 13)
	out = append(out, kept[:8]...)
	out = append(out, fmt.Sprintf("  … %d lines collapsed (Ctrl+E to view full output)", len(kept)-12))
	out = append(out, kept[len(kept)-4:]...)
	return out
}

// isToolOutputNoise filters progress bars, spinner frames, and other lines that
// add no information to the transcript.
func isToolOutputNoise(lower string) bool {
	for _, marker := range []string{
		"waiting for tool results", "fetching results", "waiting for results",
		"[*] pulling", "pulling ", "provisioning", "apt-get update",
		"[*] provisioning", "command produced no output",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	if strings.HasPrefix(lower, "\r") || strings.Contains(lower, "\r") {
		return true
	}
	return false
}

func waitForEvent(events <-chan agent.Event) tea.Cmd {
	return func() tea.Msg {
		ev, ok := <-events
		if !ok {
			return AgentEventMsg{Event: agent.Event{Type: agent.EvDone}}
		}
		return AgentEventMsg{Event: ev}
	}
}

// Finding represents a detected finding
type Finding struct {
	Type        string
	Description string
	Source      string
}

// Finding patterns — tightened to avoid false positives from incidental words
// like "No Results" / "Exploits: No Results" or agent narrative "further
// exploitation required". Only real scanner findings should count.
var (
	// Vulnerability patterns — require a concrete signal, not bare "exploit"
	vulnPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(sql\s*injection|xss|cross.site|csrf|ssrf|xxe|lfi|rfi)`),
		regexp.MustCompile(`(?i)(vulnerability|cve-\d{4}-\d+)`),
		regexp.MustCompile(`(?i)(critical|high|medium|low)\s*(severity|risk|vulnerability)`),
		// bare "exploit" only when it appears as a finding header or with evidence, not in prose
		regexp.MustCompile(`(?i)\[(?:vuln|exploit|finding)\][^\n]*exploit`),
		regexp.MustCompile(`(?i)exploitable\s+(?:vulnerability|endpoint|parameter|service)`),
	}

	// Credential patterns
	credPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(password|passwd|pwd)\s*[:=]\s*\S+`),
		regexp.MustCompile(`(?i)(api[_-]?key|apikey)\s*[:=]\s*\S+`),
		regexp.MustCompile(`(?i)(token|secret)\s*[:=]\s*\S+`),
		regexp.MustCompile(`(?i)(admin|root)\s*[:=]\s*\S+`),
		regexp.MustCompile(`(?i)(credential|login)\s*(found|discovered|extracted)`),
	}

	// Flag patterns
	flagPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(flag|ctf|htb|picoctf)\{[^\}]+\}`),
		regexp.MustCompile(`(?i)flag\s*[:=]\s*\S+`),
	}

	// Info patterns
	infoPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(port|service|version)\s+\d+`),
		regexp.MustCompile(`(?i)(open|closed|filtered)\s+port`),
		regexp.MustCompile(`(?i)(host|target)\s+(up|down|reachable)`),
	}
)

// detectFindings detects findings in tool output. At most one finding per
// category is emitted so overlapping patterns (e.g. "SQL injection vulnerability")
// do not produce duplicate counts. Description is the full matching line (not
// just the keyword) so /findings can show real detail.
func detectFindings(output, tool string) []Finding {
	var findings []Finding

	extractLine := func(output, match string) string {
		for _, line := range strings.Split(output, "\n") {
			if strings.Contains(strings.ToLower(line), strings.ToLower(match)) {
				trimmed := strings.TrimSpace(line)
				if len(trimmed) > 180 {
					trimmed = trimmed[:180] + "…"
				}
				if trimmed != "" {
					return trimmed
				}
			}
		}
		return strings.TrimSpace(match)
	}

	isNoResultsNoise := func(line string) bool {
		low := strings.ToLower(line)
		// e.g. "Exploits: No Results" or agent narrative, not a real finding
		for _, phrase := range []string{
			"no results", "0 results", "no exploits", "no vulnerabilities", "0 vulnerabilities",
			"no vulnerability", "not vulnerable", "no findings", "0 findings", "no issues",
			"no issues found", "no critical", "no high", "clean scan", "nothing found",
		} {
			if strings.Contains(low, phrase) {
				return true
			}
		}
		return false
	}

	// Vulnerability
	for _, pattern := range vulnPatterns {
		if matches := pattern.FindStringSubmatch(output); matches != nil {
			line := extractLine(output, matches[0])
			if isNoResultsNoise(line) {
				continue
			}
			findings = append(findings, Finding{
				Type:        "vulnerability",
				Description: line,
				Source:      tool,
			})
			break
		}
	}

	// Credential
	for _, pattern := range credPatterns {
		if matches := pattern.FindStringSubmatch(output); matches != nil {
			line := extractLine(output, matches[0])
			desc := redactCredential(line)
			findings = append(findings, Finding{
				Type:        "credential",
				Description: desc,
				Source:      tool,
			})
			break
		}
	}

	// Flag
	for _, pattern := range flagPatterns {
		if matches := pattern.FindStringSubmatch(output); matches != nil {
			line := extractLine(output, matches[0])
			findings = append(findings, Finding{
				Type:        "flag",
				Description: line,
				Source:      tool,
			})
			break
		}
	}

	// Info
	for _, pattern := range infoPatterns {
		if matches := pattern.FindStringSubmatch(output); matches != nil {
			line := extractLine(output, matches[0])
			findings = append(findings, Finding{
				Type:        "info",
				Description: line,
				Source:      tool,
			})
			break
		}
	}

	return findings
}

var credRedactRE = regexp.MustCompile(`(?i)(password|passwd|pwd|api[_-]?key|apikey|token|secret)\s*[:=]\s*(\S+)`)

// redactCredential redacts sensitive parts of credentials
func redactCredential(s string) string {
	return credRedactRE.ReplaceAllString(s, "${1}=[REDACTED]")
}
