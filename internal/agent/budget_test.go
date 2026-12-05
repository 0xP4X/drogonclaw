package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openai/openai-go"
	"github.com/openai/openai-go/option"
)

func TestBudgetExhaustionFinalizesWithReport(t *testing.T) {
	const maxIter = 5
	var mu sync.Mutex
	var sawWarning bool
	var toolsOnFinal = true
	calls := 0

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		defer mu.Unlock()
		calls++
		if strings.Contains(string(body), "iterations used") {
			sawWarning = true
		}
		_, hasTools := req["tools"]
		if strings.Contains(string(body), "iteration budget is spent") {
			toolsOnFinal = hasTools
			fmt.Fprint(w, chatReply(map[string]any{"role": "assistant", "content": "FINAL REPORT"}))
			return
		}
		fmt.Fprint(w, chatReply(map[string]any{
			"role": "assistant",
			"tool_calls": []map[string]any{{
				"id": fmt.Sprintf("call_%d", calls), "type": "function",
				"function": map[string]any{"name": "no_such_tool", "arguments": "{}"},
			}},
		}))
	}))
	defer srv.Close()

	client := openai.NewClient(option.WithBaseURL(srv.URL+"/v1/"), option.WithAPIKey("test"), option.WithMaxRetries(0))
	p := &Provider{client: &client, model: "test-model"}
	o := NewOrchestrator(p, &ToolRegistry{}, "system", "budget-test", nil, maxIter)

	events := make(chan Event, 256)
	go func() { _ = o.Execute(context.Background(), "scan the target", events) }()

	var gotDone string
	var gotErr string
	timeout := time.After(20 * time.Second)
loop:
	for {
		select {
		case ev, ok := <-events:
			if !ok {
				break loop
			}
			switch ev.Type {
			case EvDone:
				gotDone = ev.Content
			case EvError:
				gotErr = ev.Content
			}
		case <-timeout:
			t.Fatal("run did not finish")
		}
	}

	if gotErr != "" {
		t.Fatalf("budget exhaustion must produce a report, got error: %s", gotErr)
	}
	if gotDone != "FINAL REPORT" {
		t.Fatalf("expected the final report as the done event, got %q", gotDone)
	}
	mu.Lock()
	defer mu.Unlock()
	if !sawWarning {
		t.Fatal("agent was never warned that its budget was nearly spent")
	}
	if toolsOnFinal {
		t.Fatal("the finalizing completion must be sent without tools")
	}
}

func chatReply(msg map[string]any) string {
	b, _ := json.Marshal(map[string]any{
		"id": "chatcmpl-test", "object": "chat.completion", "created": 1, "model": "test-model",
		"choices": []map[string]any{{"index": 0, "message": msg, "finish_reason": "stop"}},
		"usage":   map[string]any{"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
	})
	return string(b)
}

func TestLengthLimitedReplyIsContinued(t *testing.T) {
	var mu sync.Mutex
	var sawMaxTokens bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		defer mu.Unlock()
		if strings.Contains(string(body), `"max_tokens"`) {
			sawMaxTokens = true
		}
		if strings.Contains(string(body), "Continue exactly where you stopped") {
			fmt.Fprint(w, chatReplyFinish(map[string]any{"role": "assistant", "content": "PART2"}, "stop"))
			return
		}
		fmt.Fprint(w, chatReplyFinish(map[string]any{"role": "assistant", "content": "PART1"}, "length"))
	}))
	defer srv.Close()

	client := openai.NewClient(option.WithBaseURL(srv.URL+"/v1/"), option.WithAPIKey("test"), option.WithMaxRetries(0))
	p := &Provider{client: &client, model: "test-model"}
	resp, err := p.Complete(context.Background(), []openai.ChatCompletionMessageParamUnion{openai.UserMessage("write the report")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Message.Content != "PART1PART2" {
		t.Fatalf("continued reply = %q, want PART1PART2", resp.Message.Content)
	}
	if resp.FinishReason != "stop" {
		t.Fatalf("finish reason = %q, want stop after continuation", resp.FinishReason)
	}
	mu.Lock()
	defer mu.Unlock()
	if !sawMaxTokens {
		t.Fatal("requests must carry an explicit max_tokens budget")
	}
}

func chatReplyFinish(msg map[string]any, finish string) string {
	b, _ := json.Marshal(map[string]any{
		"id": "chatcmpl-test", "object": "chat.completion", "created": 1, "model": "test-model",
		"choices": []map[string]any{{"index": 0, "message": msg, "finish_reason": finish}},
		"usage":   map[string]any{"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
	})
	return string(b)
}
