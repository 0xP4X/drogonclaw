package agent

import (
	"context"
	"sync"
	"testing"
)

func TestExecuteParallelRunsHigherPriorityFirstWithinWave(t *testing.T) {
	r := NewToolRegistry(nil, nil, nil, nil, nil, nil, nil)
	var mu sync.Mutex
	var order []string
	r.builtins["probe_priority"] = func(_ context.Context, args map[string]any) string {
		mu.Lock()
		defer mu.Unlock()
		order = append(order, args["id"].(string))
		return "ok"
	}
	sm := NewSubagentManager(nil, r, 1)
	tasks := []SubagentTask{
		{ID: "low", Tool: "probe_priority", Args: map[string]any{"id": "low"}, Priority: 1},
		{ID: "high", Tool: "probe_priority", Args: map[string]any{"id": "high"}, Priority: 9},
		{ID: "mid", Tool: "probe_priority", Args: map[string]any{"id": "mid"}, Priority: 5},
	}
	results := sm.ExecuteParallel(context.Background(), tasks, nil)
	want := []string{"high", "mid", "low"}
	for i, id := range want {
		if i >= len(order) || order[i] != id {
			t.Fatalf("execution order = %v, want %v", order, want)
		}
	}
	if results[0].TaskID != "low" || results[1].TaskID != "high" {
		t.Fatalf("results must stay in submission order, got %q %q", results[0].TaskID, results[1].TaskID)
	}
}
