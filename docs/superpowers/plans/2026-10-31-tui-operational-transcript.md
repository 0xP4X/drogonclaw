# TUI Operational Transcript Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make DrogonClaw’s TUI a compact, evidence-first operator console: mouse input is always active, the transcript contains only operationally relevant information, and details remain available without overwhelming the primary view.

**Architecture:** Keep the existing Bubble Tea model, viewport, event types, and thinking-block storage, but move interaction setup to Bubble Tea program options and enforce a non-toggleable mouse state. Normalize model responses before Glamour rendering, prevent UI state from entering `Model.lines`, represent tool execution as concise lifecycle rows, and retain raw/verbose content in existing detail and full-output paths. Render verified findings as structured evidence blocks while retaining `/findings` and `/timeline` as the complete views.

**Tech Stack:** Go 1.26+, Bubble Tea v1.3.10, Bubbles viewport/textarea/spinner, Lipgloss, Glamour, existing TUI and agent event packages.

**Spec:** This plan implements the senior-review findings and user-provided transcript from 2026-10-31.

## Global Constraints

- Go 1.26+ only.
- No comments in code unless explicitly requested.
- Follow existing patterns and preserve existing slash-command behavior unless this plan removes it.
- Mouse capture must be enabled by `tea.WithMouseCellMotion()` when creating the interactive program.
- Mouse capture is mandatory: neither F8 nor `/mouse` may disable it or emit mouse-mode transcript rows.
- Operator transcript rows must not include raw model reasoning, repeated control notices, or full raw tool output.
- Dangerous operations and approvals must retain their existing HitL behavior.
- Findings must continue to originate from the evidence pipeline; display changes must not create findings.
- Raw tool output and full transcript export must remain accessible on demand.
- Tests must pass with `go test ./...` before completion.

## Review Focus

1. Startup mouse protocol — an interactive `tea.NewProgram` starts with cell-motion enabled before the first render, and no later user input can send `tea.DisableMouse`.
2. Plain-text and malformed Markdown replies — renderer produces compact readable text without dropping content when Glamour returns an error or terminal escape sequences appear.
3. Very long tool output — primary transcript remains bounded while `lastToolResult`, tool detail, and full-output access preserve diagnostic material.
4. Approval/error events during a live tool row — a pending approval or tool failure renders a clear actionable row without corrupting the active tool’s lifecycle state.
5. False-positive/credential findings — structured finding display continues to redact credentials and only displays lines emitted by existing finding detection/evidence paths.

---

### Task 1: Make Mouse Capture Mandatory at Program Startup

**Files:**
- Modify: `cmd/drogonclaw/main.go:193-196`
- Modify: `internal/tui/model.go:250-268, 390-401, 1166-1192`
- Modify: `internal/tui/commands.go:659-665`
- Modify: `internal/tui/view.go:1416-1419`
- Modify: `internal/tui/mouse_test.go`
- Modify: `internal/tui/commands_test.go:140-156`

**Interfaces:**
- Consumes: `tea.NewProgram(model, ...)`, `tea.WithMouseCellMotion()`.
- Produces: interactive program startup with mandatory cell-motion support; no user-facing mouse-mode toggle command or keyboard action.

- [ ] **Step 1: Write failing startup and immutability tests**

Add tests that assert the model cannot change its `mouseClicks` state in response to F8 or `/mouse`, and add an injectable program-options helper if required so a test can assert `tea.WithMouseCellMotion()` is included at program construction.

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test ./internal/tui -run 'TestInitEnablesMouseCapture|TestMouseCaptureCannotBeDisabled|TestMouseCommandRemovedAndRouterRemoved' -v`

Expected: FAIL because toggles remain reachable and/or startup configuration is not asserted.

- [ ] **Step 3: Configure mouse support only at program startup**

Pass `tea.WithMouseCellMotion()` to the sole interactive `tea.NewProgram` call in `cmd/drogonclaw/main.go`. Remove F8 mouse handling, the `/mouse` command registration, its helper, and mouse-mode help text. Keep `Model.mouseClicks` fixed to true because mouse event routing depends on it.

- [ ] **Step 4: Run focused tests to verify they pass**

Run: `go test ./internal/tui -run 'TestInitEnablesMouseCapture|TestMouseCaptureCannotBeDisabled|TestMouseCommandRemovedAndRouterRemoved' -v`

Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add cmd/drogonclaw/main.go internal/tui/model.go internal/tui/commands.go internal/tui/view.go internal/tui/mouse_test.go internal/tui/commands_test.go
git commit -m "fix(tui): make mouse capture mandatory"
```

---

### Task 2: Normalize and Compact Agent Replies

**Files:**
- Modify: `internal/tui/view.go:1068-1114`
- Modify: `internal/tui/model_test.go`
- Create: `internal/tui/response_test.go`

**Interfaces:**
- Consumes: `func (m Model) renderAgentResponseString(content string) string`.
- Produces: `func normalizeAgentResponse(content string) string` used before Markdown rendering; response rendering that preserves message content with compact paragraph spacing and width-aware tool-name handling.

- [ ] **Step 1: Write failing response-rendering tests**

Create tests for `normalizeAgentResponse` and `renderAgentResponseString` that assert:

```go
func TestNormalizeAgentResponseCollapsesExcessBlankLines(t *testing.T) {
    got := normalizeAgentResponse("## Recon\n\n\n\n• nmap\n\n\n• httpx")
    if strings.Contains(got, "\n\n\n") { t.Fatal("excessive blank lines retained") }
}

func TestRenderAgentResponseFormatsToolNamesCompactly(t *testing.T) {
    m := testModelAtWidth(72)
    got := ansi.Strip(m.renderAgentResponseString("• `run_nmap` / `run_nuclei` — discovery"))
    if !strings.Contains(got, "run_nmap") || !strings.Contains(got, "run_nuclei") { t.Fatal("tool names missing") }
}
```

Add a plain-text/malformed Markdown case that verifies fallback output remains readable and never contains more than one consecutive blank display row.

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test ./internal/tui -run 'TestNormalizeAgentResponse|TestRenderAgentResponse' -v`

Expected: FAIL because normalization does not exist and current rendering retains excess vertical spacing.

- [ ] **Step 3: Implement response normalization and compact rendering**

Add `normalizeAgentResponse(content string) string` in `internal/tui/view.go`. It must strip XML using the existing helper, trim leading/trailing whitespace, collapse three-or-more blank lines to one blank line, remove empty list continuation rows, and leave code-fence content unchanged. Call it before Glamour rendering and in the fallback path. Use the viewport’s effective content width rather than the static Glamour width for final line truncation/wrapping. Preserve headings, bullets, code, links, and all visible message text.

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test ./internal/tui -run 'TestNormalizeAgentResponse|TestRenderAgentResponse' -v`

Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/tui/view.go internal/tui/model_test.go internal/tui/response_test.go
git commit -m "fix(tui): compact agent response rendering"
```

---

### Task 3: Remove Reasoning and UI Chatter from the Primary Transcript

**Files:**
- Modify: `internal/tui/events.go:29-40, 263-289`
- Modify: `internal/tui/view.go:219-265, 268-324`
- Modify: `internal/tui/todos_test.go`
- Create: `internal/tui/transcript_test.go`

**Interfaces:**
- Consumes: `agent.EvReasoning`, `Model.thinkingBuf`, `thinkingBlock`.
- Produces: reasoning stored as inspectable detail but not rendered into `Model.lines` during ordinary runs; a visible concise run-state indicator only when execution is active.

- [ ] **Step 1: Write failing transcript-noise tests**

Create tests that feed `EvReasoning`, `EvToolStart`, and `EvDone` through `handleAgentEvent` and assert:

```go
if strings.Contains(ansi.Strip(strings.Join(m.lines, "\n")), "Thought") {
    t.Fatal("primary transcript must not expose model reasoning")
}
```

Add a test that a normal completion has no mouse-mode or UI-control message and retains the final agent response.

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test ./internal/tui -run 'TestTranscript|TestThinking' -v`

Expected: FAIL because `flushThinking` appends the Thought header and body to the main transcript.

- [ ] **Step 3: Retain reasoning as on-demand detail only**

Stop `flushThinking` from appending thinking blocks to `Model.lines`. Retain a bounded sanitized reasoning buffer or detail structure for the existing tool-detail/sidebar inspection surface. Remove transcript-facing Thought header/toggle affordances and any empty-space rendering they cause. Ensure keyboard/mouse handlers ignore the removed transcript blocks without affecting model picker, subagent view, or text selection.

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test ./internal/tui -run 'TestTranscript|TestThinking' -v`

Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/tui/events.go internal/tui/view.go internal/tui/todos_test.go internal/tui/transcript_test.go
git commit -m "fix(tui): keep reasoning out of operator transcript"
```

---

### Task 4: Render Tool Lifecycles and Findings as Operational Rows

**Files:**
- Modify: `internal/tui/events.go:79-179, 291-330, 360-445`
- Modify: `internal/tui/view.go`
- Modify: `internal/tui/events_test.go`
- Create: `internal/tui/toolrows_test.go`

**Interfaces:**
- Consumes: `agent.EvToolStart`, `agent.EvToolDone`, `agent.EvApproval`, `agent.EvError`, `detectFindings`, `sanitizeToolOutputLines`.
- Produces: one concise start/completion lifecycle block per tool, a collapsed output preview, and structured evidence-first finding rows.

- [ ] **Step 1: Write failing tool lifecycle and finding tests**

Add tests proving that a completed tool produces a single lifecycle summary plus no more than four preview lines, with raw output still retained in `lastToolResult`/detail state. Add a finding test that asserts the display includes severity/type, evidence, and source but does not add duplicate generic badges.

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test ./internal/tui -run 'TestToolLifecycle|TestFindingEvidence|TestSanitizeToolOutputLines' -v`

Expected: FAIL because start, arguments, completion, and many output lines are currently independent transcript rows.

- [ ] **Step 3: Implement compact tool rows and evidence cards**

Replace separate start/argument/completion transcript emissions with a stable tool row updated on completion. Omit tool arguments from the primary transcript; preserve them in tool detail. Reduce successful output preview to meaningful evidence/error lines and a compact “open details/full output” hint. Render each new verified finding as one evidence-first row with type/severity, truncated evidence, source, and validation state. Continue redacting credentials through the existing `redactCredential` flow.

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test ./internal/tui -run 'TestToolLifecycle|TestFindingEvidence|TestSanitizeToolOutputLines' -v`

Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/tui/events.go internal/tui/view.go internal/tui/events_test.go internal/tui/toolrows_test.go
git commit -m "fix(tui): present concise tool and finding rows"
```

---

### Task 5: Replace Capability Dumps and Clarify Live Execution State

**Files:**
- Modify: `internal/agent/prompt.go`
- Modify: `internal/tui/view.go`
- Modify: `internal/tui/commands.go`
- Modify: `internal/tui/model_test.go`
- Create: `internal/tui/capabilities_test.go`

**Interfaces:**
- Consumes: system-prompt capability guidance and TUI phase/step counters.
- Produces: concise task-oriented answer to generic capability requests and a single live status line describing phase, active tool/task count, and elapsed time.

- [ ] **Step 1: Write failing capability and status tests**

Add a test for the capability-response instruction builder that requires generic capability answers to use five operator-oriented categories and point exact tool names to `/tools`/documentation rather than dumping the catalog. Add a view test that active execution renders one status line containing phase and elapsed time without mouse/help text.

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test ./internal/tui ./internal/agent -run 'TestCapability|TestStatusBar' -v`

Expected: FAIL because the generic assistant instructions permit exhaustive tool inventories and the status line lacks the compact contract.

- [ ] **Step 3: Implement concise capability guidance and live state**

Change the system prompt guidance so generic “what can you do” replies use Discovery, Validation, Analysis, Approved execution, and Reporting categories with one-line descriptions, then ask for an authorized target/objective. Keep `/skills` and the documented tool reference as the explicit detailed discovery paths. Update the status/footer rendering to show a single compact execution state rather than transcript notices.

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test ./internal/tui ./internal/agent -run 'TestCapability|TestStatusBar' -v`

Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/agent/prompt.go internal/tui/view.go internal/tui/commands.go internal/tui/model_test.go internal/tui/capabilities_test.go
git commit -m "fix(tui): use concise capability and execution summaries"
```

---

### Task 6: Run Regression, Manual Terminal Verification, and Update Documentation

**Files:**
- Modify: `docs/TUI.md`
- Modify: `README.md` if it documents obsolete F8 or `/mouse` behavior
- Test: all TUI and project packages

**Interfaces:**
- Consumes: completed TUI behavior from Tasks 1–5.
- Produces: accurate keyboard/interaction documentation and a verified build.

- [ ] **Step 1: Update user-facing interaction documentation**

Document mandatory mouse capture, drag-to-select copy behavior, full-output inspection, reasoning visibility policy, and the concise transcript contract. Remove all references to a mouse toggle or F8 mouse behavior.

- [ ] **Step 2: Format modified Go files**

Run: `gofmt -w cmd/drogonclaw/main.go internal/tui/*.go internal/agent/prompt.go`

Expected: source is formatted without semantic changes.

- [ ] **Step 3: Run targeted and full regression suites**

Run:

```bash
go test ./internal/tui/... -v
go test ./... 
```

Expected: PASS.

- [ ] **Step 4: Manually verify terminal behavior**

Run: `make run`

Verify: mouse clicks work immediately on launch; F8 and `/mouse` cannot change mouse state; generic capability output stays compact; a tool run produces a concise lifecycle row; a verified finding is evidence-first; copy remains silent; no Thought or mouse-control rows appear in the transcript.

- [ ] **Step 5: Commit**

```bash
git add docs/TUI.md README.md cmd/drogonclaw/main.go internal/tui internal/agent/prompt.go
git commit -m "docs: document concise TUI interaction model"
```
