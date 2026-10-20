package agent

import (
	"encoding/json"
	"testing"

	"github.com/openai/openai-go"
)

func TestExtractInlineReasoning(t *testing.T) {
	cleaned, reasoning := extractInlineReasoning("before <thinking>deep thought</thinking> after")
	if reasoning != "deep thought" {
		t.Fatalf("reasoning not extracted: %q", reasoning)
	}
	if cleaned != "before  after" {
		t.Fatalf("thinking tags must be removed from answer text, got %q", cleaned)
	}
	if _, joined := extractInlineReasoning("<thinking>a</thinking> mid <reasoning>b</reasoning>"); joined != "a\n\nb" {
		t.Fatalf("multiple blocks must be joined, got %q", joined)
	}
	if c, r := extractInlineReasoning("no tags here"); c != "no tags here" || r != "" {
		t.Fatalf("plain content altered: %q / %q", c, r)
	}
}

func TestReasoningFromExtraReadsSDKField(t *testing.T) {
	var msg openai.ChatCompletionMessage
	if err := json.Unmarshal([]byte(`{"role":"assistant","content":"hi","reasoning_content":"step by step"}`), &msg); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got := reasoningFromExtra(msg.JSON.ExtraFields); got != "step by step" {
		t.Fatalf("reasoning_content not read, got %q", got)
	}

	var alt openai.ChatCompletionMessage
	if err := json.Unmarshal([]byte(`{"role":"assistant","content":"hi","reasoning":"alt field"}`), &alt); err != nil {
		t.Fatalf("unmarshal alt: %v", err)
	}
	if got := reasoningFromExtra(alt.JSON.ExtraFields); got != "alt field" {
		t.Fatalf("reasoning alias not read, got %q", got)
	}
}

func TestReasoningFromExtraAbsentAndNull(t *testing.T) {
	var msg openai.ChatCompletionMessage
	if err := json.Unmarshal([]byte(`{"role":"assistant","content":"hi"}`), &msg); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got := reasoningFromExtra(msg.JSON.ExtraFields); got != "" {
		t.Fatalf("absent field must yield empty, got %q", got)
	}
	var nul openai.ChatCompletionMessage
	if err := json.Unmarshal([]byte(`{"role":"assistant","content":"hi","reasoning_content":null}`), &nul); err != nil {
		t.Fatalf("unmarshal null: %v", err)
	}
	if got := reasoningFromExtra(nul.JSON.ExtraFields); got != "" {
		t.Fatalf("null field must yield empty, got %q", got)
	}
}

func TestStreamChunkDeltaReasoningField(t *testing.T) {
	var chunk openai.ChatCompletionChunk
	if err := json.Unmarshal([]byte(`{"id":"1","choices":[{"index":0,"delta":{"reasoning_content":"thinking..."}}]}`), &chunk); err != nil {
		t.Fatalf("unmarshal chunk: %v", err)
	}
	if len(chunk.Choices) != 1 {
		t.Fatalf("expected one choice, got %d", len(chunk.Choices))
	}
	if got := reasoningFromExtra(chunk.Choices[0].Delta.JSON.ExtraFields); got != "thinking..." {
		t.Fatalf("stream delta reasoning not read, got %q", got)
	}
}
