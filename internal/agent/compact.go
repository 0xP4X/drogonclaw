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

// ShouldCompact evaluates whether the message history should be pruned or summarized.
func (c *AutoCompactor) ShouldCompact(history []openai.ChatCompletionMessageParamUnion) bool {
	if len(history) < 16 {
		return false
	}
	return true
}

// Compact summarizes intermediate turns and preserves key loot, verified findings, and objectives.
// It preserves all leading system messages (prompt + memory context + mission plan) so the
// agent never loses its identity or target context after compaction.
func (c *AutoCompactor) Compact(ctx context.Context, history []openai.ChatCompletionMessageParamUnion) ([]openai.ChatCompletionMessageParamUnion, string, error) {
	if len(history) <= 6 {
		return history, "", nil
	}

	// Count leading system messages (system prompt, memory context, mission plan).
	// The openai-go union type stores role at .OfSystem / .OfUser etc, but a simple
	// JSON-shape probe via marshaling would be fragile — instead we count by tracking
	// how BuildMessages constructs the prefix: 1 mandatory system prompt + 0-2 optional
	// system messages (memory context, mission plan). We detect them by inspecting raw JSON.
	leadSystem := countLeadingSystemMessages(history)
	if leadSystem == 0 {
		leadSystem = 1 // safety: never drop the only system message
	}
	// Nothing meaningful to compress if everything is system prefix + tail.
	if len(history) <= leadSystem+4 {
		return history, "", nil
	}

	summaryPrompt := `You are an offensive security state summarizer. Condense the past reconnaissance and exploitation actions into a clean, factual summary:
1. TARGET ASSETS & IDENTIFIERS OBSERVED: (IPs, domains, endpoints, technologies — quote tool output)
2. PORTS & SERVICES OBSERVED: (Port numbers, service names, banner versions — do not call them "verified" unless a scanner confirmed them)
3. CREDENTIALS & SENSITIVE DATA OBSERVED: (Usernames, tokens, hashes — include the source tool)
4. EXPLOITATION & VULNERABILITY ATTEMPTS: (What was tested, what the tool output actually showed, what failed; preserve CANDIDATE vs OBSERVED vs CONFIRMED)
5. CURRENT MISSION OBJECTIVE: (What the operator asked to do next)

Rules:
- Never upgrade an unconfirmed candidate into a confirmed finding.
- If an attempt produced no evidence, say "no evidence" instead of implying success.
- Keep all verbatim values (ports, versions, paths, hashes) exactly as the tools returned them.

Be dense, precise, and omit conversational pleasantries.`

	msgs := []openai.ChatCompletionMessageParamUnion{
		openai.SystemMessage(summaryPrompt),
	}
	// Summarize the compressible middle (after system prefix, before tail).
	middleEnd := len(history) - 4
	msgs = append(msgs, history[leadSystem:middleEnd]...)
	msgs = append(msgs, openai.UserMessage("Summarize the above security engagement progress concisely."))

	summary, err := c.provider.CompleteText(ctx, msgs)
	if err != nil {
		return history, "", fmt.Errorf("compact failed: %w", err)
	}

	// Rebuild: [system prefix] + [summary] + [recent 4 messages]
	newHistory := make([]openai.ChatCompletionMessageParamUnion, 0, leadSystem+1+4)
	newHistory = append(newHistory, history[:leadSystem]...)
	newHistory = append(newHistory, openai.SystemMessage(fmt.Sprintf("--- COMPACTED ENGAGEMENT SUMMARY ---\n%s\n--- END SUMMARY ---", summary)))
	newHistory = append(newHistory, history[middleEnd:]...)

	return newHistory, summary, nil
}

// countLeadingSystemMessages returns how many messages at the front of history
// are system-role messages. It uses JSON inspection so it stays correct
// regardless of which openai-go union field names are in play.
func countLeadingSystemMessages(history []openai.ChatCompletionMessageParamUnion) int {
	n := 0
	for _, m := range history {
		b, err := json.Marshal(m)
		if err != nil {
			break
		}
		var probe struct {
			Role string `json:"role"`
		}
		if err := json.Unmarshal(b, &probe); err != nil {
			break
		}
		if probe.Role == "system" {
			n++
		} else {
			break
		}
	}
	// Fallback: if JSON probe failed for every entry, at least preserve the
	// first message (always the system prompt per BuildMessages).
	if n == 0 && len(history) > 0 {
		n = 1
	}
	return n
}
