package agent

import (
	"strings"
	"testing"
)

func TestParseTodoArgsValid(t *testing.T) {
	todos, err := parseTodoArgs([]any{
		map[string]any{"content": "Enumerate subdomains", "status": "completed"},
		map[string]any{"content": "Scan ports", "status": "in_progress", "active_form": "Scanning TCP ports"},
		map[string]any{"content": "Fingerprint services", "status": "pending"},
	})
	if err != nil {
		t.Fatalf("valid list rejected: %v", err)
	}
	if len(todos) != 3 {
		t.Fatalf("expected 3 todos, got %d", len(todos))
	}
	if todos[1].Status != TodoInProgress || todos[1].ActiveForm != "Scanning TCP ports" {
		t.Fatalf("active item parsed wrong: %+v", todos[1])
	}
	if todos[0].Status != TodoCompleted || todos[2].Status != TodoPending {
		t.Fatalf("statuses parsed wrong: %+v", todos)
	}
}

func TestParseTodoArgsRejects(t *testing.T) {
	cases := []struct {
		name string
		raw  any
		want string
	}{
		{"missing", nil, "todos array is required"},
		{"wrong type", "nope", "must be an array"},
		{"bad status", []any{map[string]any{"content": "x", "status": "done"}}, "invalid status"},
		{"empty content", []any{map[string]any{"status": "pending"}}, "content is required"},
		{"bad item", []any{"x"}, "must be an object"},
	}
	for _, tc := range cases {
		if _, err := parseTodoArgs(tc.raw); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want error containing %q, got %v", tc.name, tc.want, err)
		}
	}
}

func TestTodoStoreSetSnapshotCounts(t *testing.T) {
	s := NewTodoStore()
	if got := s.Snapshot(); len(got) != 0 {
		t.Fatalf("fresh store must be empty, got %+v", got)
	}
	s.Set([]Todo{
		{Content: "a", Status: TodoCompleted},
		{Content: "b", Status: TodoInProgress},
		{Content: "c", Status: TodoPending},
		{Content: "d", Status: TodoPending},
	})
	done, inProgress, pending := s.Counts()
	if done != 1 || inProgress != 1 || pending != 2 {
		t.Fatalf("counts wrong: done=%d inProgress=%d pending=%d", done, inProgress, pending)
	}
	snap := s.Snapshot()
	snap[0].Content = "mutated"
	if s.Snapshot()[0].Content != "a" {
		t.Fatal("Snapshot must be a copy")
	}
	s.Set(nil)
	if done, inProgress, pending := s.Counts(); done+inProgress+pending != 0 {
		t.Fatal("Set(nil) must clear the list")
	}
}

func TestFormatTodoResult(t *testing.T) {
	out := formatTodoResult([]Todo{
		{Content: "Enumerate", Status: TodoCompleted},
		{Content: "Scan", Status: TodoInProgress, ActiveForm: "Scanning"},
	})
	for _, want := range []string{"1/2 completed", "1 in progress", "0 pending", "[completed] 1. Enumerate", "[in_progress] 2. Scan (active: Scanning)"} {
		if !strings.Contains(out, want) {
			t.Fatalf("result missing %q:\n%s", want, out)
		}
	}
	if got := formatTodoResult(nil); got != "Task list cleared." {
		t.Fatalf("empty list message wrong: %q", got)
	}
}
