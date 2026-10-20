package agent

import (
	"fmt"
	"strings"
	"sync"
)

// TodoStatus is the lifecycle state of one task-list entry, mirroring the
// opencode/Crush todowrite contract.
type TodoStatus string

const (
	TodoPending    TodoStatus = "pending"
	TodoInProgress TodoStatus = "in_progress"
	TodoCompleted  TodoStatus = "completed"
)

// Todo is a single task-list item.
type Todo struct {
	Content    string     `json:"content"`
	Status     TodoStatus `json:"status"`
	ActiveForm string     `json:"active_form,omitempty"`
}

func validTodoStatus(s TodoStatus) bool {
	switch s {
	case TodoPending, TodoInProgress, TodoCompleted:
		return true
	}
	return false
}

// TodoStore holds the session's live task list. The model replaces the whole
// list on every todo_write call (opencode semantics); the TUI mirrors it live.
type TodoStore struct {
	mu    sync.RWMutex
	todos []Todo
}

// NewTodoStore creates an empty task list.
func NewTodoStore() *TodoStore { return &TodoStore{} }

// Set replaces the full list.
func (s *TodoStore) Set(todos []Todo) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.todos = append([]Todo(nil), todos...)
}

// Snapshot returns a copy of the current list.
func (s *TodoStore) Snapshot() []Todo {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]Todo(nil), s.todos...)
}

// Counts returns completed, in-progress and pending totals.
func (s *TodoStore) Counts() (done, inProgress, pending int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, t := range s.todos {
		switch t.Status {
		case TodoCompleted:
			done++
		case TodoInProgress:
			inProgress++
		default:
			pending++
		}
	}
	return done, inProgress, pending
}

// parseTodoArgs converts the raw JSON-decoded "todos" argument into a
// validated list. Missing/blank content and unknown statuses are rejected with
// actionable messages so the model can self-correct.
func parseTodoArgs(raw any) ([]Todo, error) {
	if raw == nil {
		return nil, fmt.Errorf("todos array is required")
	}
	items, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("todos must be an array of {content, status} objects")
	}
	todos := make([]Todo, 0, len(items))
	for i, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("todos[%d] must be an object with content and status", i)
		}
		content := strings.TrimSpace(coerceStringArg(m, "content"))
		if content == "" {
			return nil, fmt.Errorf("todos[%d]: content is required", i)
		}
		status := TodoStatus(strings.ToLower(strings.TrimSpace(coerceStringArg(m, "status"))))
		if !validTodoStatus(status) {
			return nil, fmt.Errorf("todos[%d]: invalid status %q for %q (valid: pending, in_progress, completed)", i, status, content)
		}
		todos = append(todos, Todo{
			Content:    content,
			Status:     status,
			ActiveForm: strings.TrimSpace(coerceStringArg(m, "active_form")),
		})
	}
	return todos, nil
}

// formatTodoResult renders the tool result the model and transcript see: a
// one-line summary plus the full checklist so the list stays in context.
func formatTodoResult(todos []Todo) string {
	if len(todos) == 0 {
		return "Task list cleared."
	}
	done, inProgress, pending := 0, 0, 0
	for _, t := range todos {
		switch t.Status {
		case TodoCompleted:
			done++
		case TodoInProgress:
			inProgress++
		default:
			pending++
		}
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "Task list updated: %d/%d completed, %d in progress, %d pending.\n", done, len(todos), inProgress, pending)
	for i, t := range todos {
		label := t.Content
		if t.Status == TodoInProgress && t.ActiveForm != "" {
			label += " (active: " + t.ActiveForm + ")"
		}
		fmt.Fprintf(&sb, "[%s] %d. %s\n", t.Status, i+1, label)
	}
	return strings.TrimRight(sb.String(), "\n")
}
