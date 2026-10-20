package agent

import (
	"context"
	"sync"
	"testing"
	"time"
)

func fakeToolRegistry() *ToolRegistry {
	return &ToolRegistry{
		builtins: map[string]BuiltinFn{
			"fake_tool": func(ctx context.Context, args map[string]any) string {
				return "fake output for " + extractTarget(args)
			},
		},
		recentCommands: make(map[string]recentCmd),
	}
}

func TestExecuteParallelEmitsStructuredEvents(t *testing.T) {
	r := fakeToolRegistry()
	sm := NewSubagentManager(nil, r, 2)

	tasks := []SubagentTask{
		{ID: "a", Name: "Port Scan", Tool: "fake_tool", Args: map[string]any{"target": "10.0.0.1"}},
		{ID: "b", Name: "Web Recon", Tool: "fake_tool", Args: map[string]any{"target": "10.0.0.2"}},
	}

	var mu sync.Mutex
	var events []Event
	emit := func(ev Event) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		sm.ExecuteParallel(context.Background(), tasks, emit)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("ExecuteParallel hung — this is the nil-channel deadlock regression")
	}

	mu.Lock()
	defer mu.Unlock()

	perTask := map[string]map[EventType]int{}
	for _, ev := range events {
		if perTask[ev.TaskID] == nil {
			perTask[ev.TaskID] = map[EventType]int{}
		}
		perTask[ev.TaskID][ev.Type]++
	}
	for _, id := range []string{"a", "b"} {
		counts := perTask[id]
		if counts[EvSubagentStart] != 1 {
			t.Errorf("task %s: expected 1 start event, got %d", id, counts[EvSubagentStart])
		}
		if counts[EvToolStart] != 1 || counts[EvToolDone] != 1 {
			t.Errorf("task %s: expected tool start/done, got %v", id, counts)
		}
		if counts[EvSubagentDone] != 1 {
			t.Errorf("task %s: expected 1 done event, got %d", id, counts[EvSubagentDone])
		}
	}
}

func TestExecuteParallelNilEmitDoesNotBlock(t *testing.T) {
	r := fakeToolRegistry()
	sm := NewSubagentManager(nil, r, 1)

	tasks := []SubagentTask{
		{ID: "x", Name: "Solo", Tool: "fake_tool", Args: map[string]any{"target": "t"}},
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		sm.ExecuteParallel(context.Background(), tasks, nil)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("ExecuteParallel with nil emit must not hang")
	}
}

func TestSpawnSubagentEmitsLifecycle(t *testing.T) {
	r := fakeToolRegistry()
	sm := NewSubagentManager(nil, r, 1)

	var mu sync.Mutex
	var events []Event
	emit := func(ev Event) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	}

	res := sm.SpawnSubagent(context.Background(), SubagentTask{
		ID: "one", Name: "Solo", Tool: "fake_tool", Args: map[string]any{"target": "10.0.0.9"},
	}, emit)

	if res.Error != nil {
		t.Fatalf("unexpected error: %v", res.Error)
	}

	mu.Lock()
	defer mu.Unlock()
	var types []EventType
	for _, ev := range events {
		types = append(types, ev.Type)
	}
	want := []EventType{EvSubagentStart, EvToolStart, EvToolDone, EvSubagentDone}
	if len(types) != len(want) {
		t.Fatalf("expected %v, got %v", want, types)
	}
	for i, w := range want {
		if types[i] != w {
			t.Fatalf("event %d: expected %v, got %v", i, w, types[i])
		}
	}
	for _, ev := range events {
		if ev.TaskID != "one" {
			t.Fatalf("event %v missing TaskID", ev.Type)
		}
	}
}

func TestToolRegistryEmitRouting(t *testing.T) {
	r := fakeToolRegistry()

	var got []Event
	r.SetEventSink(func(ev Event) { got = append(got, ev) })
	r.Emit(Event{Type: EvSubagentStart, TaskID: "z"})
	if len(got) != 1 || got[0].TaskID != "z" {
		t.Fatalf("sink not invoked: %+v", got)
	}

	r.SetEventSink(nil)
	r.Emit(Event{Type: EvSubagentStart, TaskID: "dropped"})
	if len(got) != 1 {
		t.Fatalf("detached sink must be a no-op, got %+v", got)
	}
}
