package agent

import (
	"fmt"
	"strings"

	"github.com/openai/openai-go"
)

// modelToolOutputLimit caps what one tool result contributes to the model
// context. The operator still sees the full output in the TUI; the model gets
// the head and tail, which carry the command echo, the first findings, and the
// summary line. Every later turn re-sends the history, so this cap is the
// single largest lever on input tokens.
const modelToolOutputLimit = 16_000

// keepFullToolResults is how many of the most recent tool results are sent to
// the model verbatim. Older results are reduced to staleToolResultChars.
const keepFullToolResults = 4

// staleToolResultChars is the preview kept for an elided tool result.
const staleToolResultChars = 320

// toolResultMessage builds the tool-role message that answers one tool call.
// openai.ToolMessage takes (content, toolCallID); passing them the other way
// makes every tool loop fail on the provider's tool_call_id check.
func toolResultMessage(toolCallID, content string) openai.ChatCompletionMessageParamUnion {
	return openai.ToolMessage(content, toolCallID)
}

// elideStaleToolResults returns the payload to send to the model. Tool results
// older than the last keepFullToolResults are cut to a short preview with a
// note on how to recover them. The input slice and its messages are not
// modified, so the conversation history keeps the full transcript.
func elideStaleToolResults(msgs []openai.ChatCompletionMessageParamUnion) []openai.ChatCompletionMessageParamUnion {
	var toolIdx []int
	for i := range msgs {
		if msgs[i].OfTool != nil {
			toolIdx = append(toolIdx, i)
		}
	}
	if len(toolIdx) <= keepFullToolResults {
		return msgs
	}

	out := make([]openai.ChatCompletionMessageParamUnion, len(msgs))
	copy(out, msgs)
	for _, i := range toolIdx[:len(toolIdx)-keepFullToolResults] {
		tm := out[i].OfTool
		if !tm.Content.OfString.Valid() {
			continue
		}
		s := tm.Content.OfString.Value
		if len(s) <= staleToolResultChars {
			continue
		}
		note := fmt.Sprintf("\n…[%d chars elided from an earlier result; re-run the command or read the file to see it again]", len(s)-staleToolResultChars)
		out[i] = openai.ToolMessage(cutRunesAt(s, staleToolResultChars)+note, tm.ToolCallID)
	}
	return out
}

// providerSafe removes assistant messages that carry neither text nor tool
// calls. Providers reject them ("Assistant message must have either content,
// tool_calls, or function_call"), and an empty reply can enter history when a
// model returns nothing. Every request passes through here.
func providerSafe(msgs []openai.ChatCompletionMessageParamUnion) []openai.ChatCompletionMessageParamUnion {
	out := make([]openai.ChatCompletionMessageParamUnion, 0, len(msgs))
	for _, m := range msgs {
		if isEmptyAssistant(m) {
			continue
		}
		out = append(out, m)
	}
	return out
}

func isEmptyAssistant(m openai.ChatCompletionMessageParamUnion) bool {
	a := m.OfAssistant
	if a == nil {
		return false
	}
	if len(a.ToolCalls) > 0 || len(a.Content.OfArrayOfContentParts) > 0 {
		return false
	}
	return !a.Content.OfString.Valid() || strings.TrimSpace(a.Content.OfString.Value) == ""
}
