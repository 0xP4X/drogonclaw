package agent

import (
	"fmt"
	"strings"
	"testing"

	"github.com/openai/openai-go"
)

func TestElideStaleToolResultsKeepsRecentAndShrinksOld(t *testing.T) {
	big := strings.Repeat("x", 5000)
	var msgs []openai.ChatCompletionMessageParamUnion
	msgs = append(msgs, openai.SystemMessage("sys"))
	for i := 0; i < 6; i++ {
		msgs = append(msgs, openai.UserMessage("go"))
		msgs = append(msgs, openai.ToolMessage(big, fmt.Sprintf("c%d", i)))
	}

	out := elideStaleToolResults(msgs)

	var toolOut []string
	for _, m := range out {
		if m.OfTool != nil {
			toolOut = append(toolOut, m.OfTool.Content.OfString.Value)
		}
	}
	if len(toolOut) != 6 {
		t.Fatalf("tool message count changed: %d", len(toolOut))
	}
	for i := 0; i < 2; i++ {
		if len(toolOut[i]) > staleToolResultChars+200 || !strings.Contains(toolOut[i], "elided") {
			t.Fatalf("stale result %d not elided: len=%d", i, len(toolOut[i]))
		}
	}
	for i := 2; i < 6; i++ {
		if toolOut[i] != big {
			t.Fatalf("recent result %d was modified", i)
		}
	}

	orig := msgs[2].OfTool.Content.OfString.Value
	if orig != big {
		t.Fatal("elision mutated the source history")
	}
}

func TestElideStaleToolResultsNoopWhenFew(t *testing.T) {
	msgs := []openai.ChatCompletionMessageParamUnion{
		openai.ToolMessage(strings.Repeat("y", 9000), "a"),
	}
	out := elideStaleToolResults(msgs)
	if out[0].OfTool.Content.OfString.Value != msgs[0].OfTool.Content.OfString.Value {
		t.Fatal("short history should pass through unchanged")
	}
}

func TestToolResultMessageCarriesCallIDAndContent(t *testing.T) {
	m := toolResultMessage("call_123", "PORT 22 open")
	if m.OfTool == nil {
		t.Fatal("expected a tool message")
	}
	if m.OfTool.ToolCallID != "call_123" {
		t.Fatalf("tool_call_id = %q, want call_123", m.OfTool.ToolCallID)
	}
	if got := m.OfTool.Content.OfString.Value; got != "PORT 22 open" {
		t.Fatalf("content = %q, want the tool output", got)
	}
}

func TestProviderSafeDropsEmptyAssistantMessages(t *testing.T) {
	withCalls := openai.ChatCompletionMessageParamUnion{OfAssistant: &openai.ChatCompletionAssistantMessageParam{
		ToolCalls: []openai.ChatCompletionMessageToolCallParam{{ID: "c1", Function: openai.ChatCompletionMessageToolCallFunctionParam{Name: "x", Arguments: "{}"}}},
	}}
	msgs := []openai.ChatCompletionMessageParamUnion{
		openai.SystemMessage("sys"),
		openai.UserMessage("hi"),
		openai.AssistantMessage(""),
		openai.AssistantMessage("   "),
		openai.AssistantMessage("hello"),
		withCalls,
		openai.UserMessage("again"),
	}
	out := providerSafe(msgs)
	if len(out) != 5 {
		t.Fatalf("expected 5 messages after filtering, got %d", len(out))
	}
	for _, m := range out {
		if isEmptyAssistant(m) {
			t.Fatal("an empty assistant message survived filtering")
		}
	}
}
