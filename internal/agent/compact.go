package agent

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/0xP4X/drogonclaw-go/internal/memory"
	"github.com/openai/openai-go"
)

// AutoCompactor manages conversation history token usage and compresses
// historical tool outputs into a compact executive memory summary when approaching limits.
type AutoCompactor struct {
	provider *Provider
	graph    *memory.Graph
}

// NewAutoCompactor initializes a compactor for managing context length.
func NewAutoCompactor(p *Provider, g *memory.Graph) *AutoCompactor {
	return &AutoCompactor{
		provider: p,
		graph:    g,
	}
}

// ShouldCompact evaluates whether the message history should be pruned or
// summarized. Coding sessions carry source, exploit code, and test output in
// the history, so compacting on a raw message count (the old threshold of 16)
// destroyed the working state before the agent could use it. Compact only when
// the history is genuinely large.
func (c *AutoCompactor) ShouldCompact(history []openai.ChatCompletionMessageParamUnion) bool {
	if len(history) < 30 {
		return false
	}
	if len(history) >= 80 {
		return true
	}
	return historyBytes(history) >= 120_000
}

// historyBytes estimates the prompt size from the JSON-encoded messages.
// It is intentionally generous: losing context is far more expensive than one
// extra summarization call.
func historyBytes(history []openai.ChatCompletionMessageParamUnion) int {
	total := 0
	for _, m := range history {
		b, err := json.Marshal(m)
		if err != nil {
			continue
		}
		total += len(b)
	}
	return total
}

// Compact summarizes intermediate turns and preserves key loot, verified findings, and objectives.
// It preserves all leading system messages (prompt + memory context + mission plan) so the
// agent never loses its identity or target context after compaction.
func (c *AutoCompactor) Compact(ctx context.Context, history []openai.ChatCompletionMessageParamUnion) ([]openai.ChatCompletionMessageParamUnion, string, error) {
	if len(history) <= 6 {
		return history, "", nil
	}

	// Count leading system messages (system prompt, memory context, CTF/plan
	// directive). The openai-go union is inspected by role, not by position
	// assumptions.
	const keepRecent = 8
	leadSystem := countLeadingSystemMessages(history)
	if leadSystem == 0 {
		leadSystem = 1 // safety: never drop the only system message
	}
	// Nothing meaningful to compress if everything is system prefix + tail.
	if len(history) <= leadSystem+keepRecent {
		return history, "", nil
	}

	// Start the preserved tail on a user boundary so an assistant tool_call is
	// never separated from its tool result (providers reject orphaned tool
	// messages when the truncated history is replayed).
	tailStart := len(history) - keepRecent
	for tailStart < len(history) && messageRole(history[tailStart]) != "user" {
		tailStart++
	}
	if tailStart >= len(history) || tailStart <= leadSystem {
		tailStart = len(history) - keepRecent
		for tailStart < len(history) && messageRole(history[tailStart]) == "tool" {
			tailStart++
		}
	}

	summaryPrompt := `You are an offensive security state summarizer. Condense the past reconnaissance, exploitation, and development actions into a clean, factual summary:
1. TARGET ASSETS & IDENTIFIERS OBSERVED: (IPs, domains, endpoints, technologies — quote tool output)
2. PORTS & SERVICES OBSERVED: (Port numbers, service names, banner versions — do not call them "verified" unless a scanner confirmed them)
3. CREDENTIALS & SENSITIVE DATA OBSERVED: (Usernames, tokens, hashes — include the source tool)
4. EXPLOITATION & VULNERABILITY ATTEMPTS: (What was tested, what the tool output actually showed, what failed; preserve CANDIDATE vs OBSERVED vs CONFIRMED)
5. FILES & ARTIFACTS: (Paths created or edited, what each one does, and any build/run command that worked)
6. CURRENT WORKING STATE: (The active hypothesis, the exact payload/command under development, the last real error, and the next concrete action)
7. CURRENT MISSION OBJECTIVE: (What the operator asked to do next)

Rules:
- Never upgrade an unconfirmed candidate into a confirmed finding.
- If an attempt produced no evidence, say "no evidence" instead of implying success.
- Keep all verbatim values (ports, versions, paths, hashes, flags, code snippets) exactly as the tools returned them.
- Preserve the last known-good command and the current failing command; the next turn depends on them.

Be dense, precise, and omit conversational pleasantries.`

	msgs := []openai.ChatCompletionMessageParamUnion{
		openai.SystemMessage(summaryPrompt),
	}
	// Summarize the compressible middle (after system prefix, before tail).
	// Keep the summary request bounded: a long coding session can contain many
	// large tool outputs, and sending all of them would overflow the context
	// before the summary is produced. Retain the most recent middle messages.
	middleEnd := tailStart
	const maxCompactInputBytes = 160_000
	middleStart := middleEnd
	used := 0
	for middleStart > leadSystem {
		b, err := json.Marshal(history[middleStart-1])
		if err != nil {
			break
		}
		if used+len(b) > maxCompactInputBytes && middleStart < middleEnd {
			break
		}
		used += len(b)
		middleStart--
	}
	if middleStart > leadSystem {
		msgs = append(msgs, openai.UserMessage(fmt.Sprintf("(%d earlier messages were elided to fit the summarization context. Preserve only facts supported by the retained messages below.)", middleStart-leadSystem)))
	}
	msgs = append(msgs, history[middleStart:middleEnd]...)
	msgs = append(msgs, openai.UserMessage("Summarize the above security engagement progress concisely."))

	summary, err := c.provider.CompleteText(ctx, msgs)
	if err != nil {
		return history, "", fmt.Errorf("compact failed: %w", err)
	}

	// Rebuild: [system prefix] + [summary] + [recent messages]
	newHistory := make([]openai.ChatCompletionMessageParamUnion, 0, leadSystem+1+len(history)-middleEnd)
	newHistory = append(newHistory, history[:leadSystem]...)
	newHistory = append(newHistory, openai.SystemMessage(fmt.Sprintf("--- COMPACTED ENGAGEMENT SUMMARY ---\n%s\n--- END SUMMARY ---", summary)))
	newHistory = append(newHistory, history[middleEnd:]...)

	return newHistory, summary, nil
}

func messageRole(m openai.ChatCompletionMessageParamUnion) string {
	b, err := json.Marshal(m)
	if err != nil {
		return ""
	}
	var probe struct {
		Role string `json:"role"`
	}
	if err := json.Unmarshal(b, &probe); err != nil {
		return ""
	}
	return probe.Role
}

// countLeadingSystemMessages returns how many messages at the front of history
// are system-role messages. It uses JSON inspection so it stays correct
// regardless of which openai-go union field names are in play.
func countLeadingSystemMessages(history []openai.ChatCompletionMessageParamUnion) int {
	n := 0
	for _, m := range history {
		if messageRole(m) != "system" {
			break
		}
		n++
	}
	// Fallback: if JSON probe failed for every entry, at least preserve the
	// first message (always the system prompt per BuildMessages).
	if n == 0 && len(history) > 0 {
		n = 1
	}
	return n
}
