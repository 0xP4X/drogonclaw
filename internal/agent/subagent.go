package agent

// SubagentManager enables parallel execution of independent recon/exploitation
// tasks. Inspired by Hermes Agent's subagent delegation which "spawns isolated
// subagents for parallel workstreams" with "zero context-cost turns."
//
// Instead of running nmap → subdomain_enum → web_recon sequentially (taking
// 10+ minutes), the subagent manager runs them in parallel (taking 3-4 minutes).
//
// Usage:
//
//	sm := NewSubagentManager(provider, tools, maxConcurrent)
//	results := sm.ExecuteParallel(ctx, tasks, emit) // emit func(Event), nil-safe
//	for _, r := range results {
//	    // Merge results into main context
//	}

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/0xP4X/drogonclaw-go/internal/agent/multiorch"
	"github.com/openai/openai-go"
)

// SubagentTask represents a single unit of work to be executed by a subagent.
type SubagentTask struct {
	ID        string         // Unique identifier for this task
	Name      string         // Human-readable name (e.g., "Port Scan")
	Tool      string         // Tool to execute (e.g., "run_nmap")
	Args      map[string]any // Tool arguments
	Context   string         // Additional context for the subagent
	Priority  int            // Higher = runs first (default: 0)
	DependsOn []string       // IDs of tasks that must complete first
}

// SubagentResult holds the outcome of a subagent execution.
type SubagentResult struct {
	TaskID   string
	Tool     string
	Output   string
	Duration time.Duration
	Error    error
}

// SubagentManager orchestrates parallel tool execution.
type SubagentManager struct {
	provider *Provider
	tools    *ToolRegistry
	maxConc  int
}

// NewSubagentManager creates a manager with a concurrency limit.
func NewSubagentManager(provider *Provider, tools *ToolRegistry, maxConcurrent int) *SubagentManager {
	if maxConcurrent <= 0 {
		maxConcurrent = 5
	}
	return &SubagentManager{
		provider: provider,
		tools:    tools,
		maxConc:  maxConcurrent,
	}
}

// EmitFunc receives structured progress events from subagent workers. It is
// always non-blocking on the receiving side; nil emitters are no-ops.
type EmitFunc func(Event)

func callEmit(fn EmitFunc, ev Event) {
	if fn == nil {
		return
	}
	fn(ev)
}

// SpawnSubagent executes a single dedicated subagent task. If emit is nil,
// progress events are discarded.
func (sm *SubagentManager) SpawnSubagent(ctx context.Context, task SubagentTask, emit EmitFunc) SubagentResult {
	start := time.Now()
	argsJSON := marshalArgs(task.Args)
	callEmit(emit, Event{
		Type:     EvSubagentStart,
		TaskID:   task.ID,
		TaskName: task.Name,
		Tool:     task.Tool,
		Args:     argsJSON,
		Content:  fmt.Sprintf("[SUBAGENT:%s] Spawning subagent: %s...", task.ID, task.Name),
	})

	var output string
	var err error

	if task.Tool != "" {
		callEmit(emit, Event{
			Type:     EvToolStart,
			TaskID:   task.ID,
			TaskName: task.Name,
			Tool:     task.Tool,
			Args:     argsJSON,
		})
		output = sm.tools.Execute(ctx, task.Tool, argsJSON)
		err = subagentTaskError(output)
		callEmit(emit, Event{
			Type:     EvToolDone,
			TaskID:   task.ID,
			TaskName: task.Name,
			Tool:     task.Tool,
			Result:   output,
			Duration: time.Since(start),
		})
	} else if task.Context != "" && sm.provider != nil {
		callEmit(emit, Event{
			Type:     EvSubagentProgress,
			TaskID:   task.ID,
			TaskName: task.Name,
			Content:  fmt.Sprintf("Subagent %s is reasoning over the objective...", task.Name),
		})
		subPrompt := fmt.Sprintf("You are a specialized pentesting subagent (%s).\nObjective: %s\nTarget context: %s\nAnalyze thoroughly and return your concise technical findings.", task.Name, task.Context, argsJSON)
		messages := []openai.ChatCompletionMessageParamUnion{
			openai.UserMessage(subPrompt),
		}
		resp, completeErr := sm.provider.CompleteFast(ctx, messages, nil)
		if completeErr != nil {
			resp, completeErr = sm.provider.Complete(ctx, messages, nil)
		}
		if completeErr != nil {
			output = fmt.Sprintf("[Subagent Error] %v", completeErr)
			err = completeErr
		} else {
			output = resp.Message.Content
		}
	} else {
		output = fmt.Sprintf("[Subagent %s] No tool or prompt specified", task.ID)
		err = fmt.Errorf("no tool or prompt specified")
	}

	duration := time.Since(start)
	callEmit(emit, Event{
		Type:     EvSubagentDone,
		TaskID:   task.ID,
		TaskName: task.Name,
		Tool:     task.Tool,
		Result:   output,
		Duration: duration,
		Content:  fmt.Sprintf("[SUBAGENT:%s] Completed %s in %s", task.ID, task.Name, duration.Round(time.Second)),
	})

	return SubagentResult{
		TaskID:   task.ID,
		Tool:     task.Tool,
		Output:   output,
		Duration: duration,
		Error:    err,
	}
}

// ExecuteParallel runs independent tasks concurrently, respecting dependencies.
// Returns results in the order they were submitted. emit may be nil.
func (sm *SubagentManager) ExecuteParallel(ctx context.Context, tasks []SubagentTask, emit EmitFunc) []SubagentResult {
	if len(tasks) == 0 {
		return nil
	}

	// Build dependency graph
	ready := make([]SubagentTask, 0)
	waiting := make([]SubagentTask, 0)
	for _, t := range tasks {
		if len(t.DependsOn) == 0 {
			ready = append(ready, t)
		} else {
			waiting = append(waiting, t)
		}
	}

	results := make([]SubagentResult, len(tasks))
	resultIndex := make(map[string]int)
	for i, t := range tasks {
		resultIndex[t.ID] = i
	}

	// Execute in waves: first the independent tasks, then tasks whose deps are done
	completed := make(map[string]bool)
	var mu sync.Mutex

	for len(waiting) > 0 || len(ready) > 0 {
		if len(ready) == 0 {
			// No ready tasks but waiting tasks exist — this means circular dependency
			// Break the cycle by taking the first waiting task
			if len(waiting) > 0 {
				ready = append(ready, waiting[0])
				waiting = waiting[1:]
			}
		}

		// Run ready tasks with concurrency limit — acquire inside the
		// goroutine so the dispatch loop never blocks when len(ready) > maxConc.
		var wg sync.WaitGroup
		sem := make(chan struct{}, sm.maxConc)

		for _, task := range ready {
			wg.Add(1)
			go func(t SubagentTask) {
				sem <- struct{}{}
				defer func() { <-sem }()
				defer wg.Done()

				start := time.Now()
				argsJSON := marshalArgs(t.Args)

				callEmit(emit, Event{
					Type:     EvSubagentStart,
					TaskID:   t.ID,
					TaskName: t.Name,
					Tool:     t.Tool,
					Args:     argsJSON,
					Content:  fmt.Sprintf("[PARALLEL] Starting %s...", t.Name),
				})
				callEmit(emit, Event{
					Type:     EvToolStart,
					TaskID:   t.ID,
					TaskName: t.Name,
					Tool:     t.Tool,
					Args:     argsJSON,
				})

				output := sm.tools.Execute(ctx, t.Tool, argsJSON)
				taskErr := subagentTaskError(output)
				duration := time.Since(start)

				callEmit(emit, Event{
					Type:     EvToolDone,
					TaskID:   t.ID,
					TaskName: t.Name,
					Tool:     t.Tool,
					Result:   output,
					Duration: duration,
				})

				mu.Lock()
				completed[t.ID] = true
				results[resultIndex[t.ID]] = SubagentResult{
					TaskID:   t.ID,
					Tool:     t.Tool,
					Output:   output,
					Duration: duration,
					Error:    taskErr,
				}
				mu.Unlock()

				callEmit(emit, Event{
					Type:     EvSubagentDone,
					TaskID:   t.ID,
					TaskName: t.Name,
					Tool:     t.Tool,
					Result:   output,
					Duration: duration,
					Content:  fmt.Sprintf("[PARALLEL] Completed %s in %s", t.Name, duration.Round(time.Second)),
				})
			}(task)
		}

		wg.Wait()

		// Find newly ready tasks
		ready = ready[:0]
		remaining := make([]SubagentTask, 0, len(waiting))
		for _, t := range waiting {
			allDepsDone := true
			for _, dep := range t.DependsOn {
				if !completed[dep] {
					allDepsDone = false
					break
				}
			}
			if allDepsDone {
				ready = append(ready, t)
			} else {
				remaining = append(remaining, t)
			}
		}
		waiting = remaining
	}

	return results
}

// ExecuteParallelMultiorch implements multiorch.SubagentRunner interface.
// This allows SubagentManager to be used by the MultiOrchestrator.
func (sm *SubagentManager) ExecuteParallelMultiorch(ctx context.Context, tasks []multiorch.SubagentTask, emit multiorch.EmitFunc) []multiorch.SubagentResult {
	// Convert multiorch tasks to agent tasks
	agentTasks := make([]SubagentTask, len(tasks))
	for i, t := range tasks {
		agentTasks[i] = SubagentTask{
			ID:        t.ID,
			Name:      t.Name,
			Tool:      t.Tool,
			Args:      t.Args,
			DependsOn: t.DependsOn,
		}
	}

	// Convert emit function
	var agentEmit EmitFunc
	if emit != nil {
		agentEmit = func(ev Event) {
			// Convert agent.Event to multiorch.Event
			var evType string
			if ev.Type != "" {
				evType = string(ev.Type)
			}
			emit(multiorch.Event{
				Type:      evType,
				Agent:     ev.Tool,
				Phase:     ev.TaskName,
				Content:   ev.Content,
				Data:      ev.Data,
				Timestamp: ev.Timestamp,
			})
		}
	}

	// Execute using the existing implementation
	agentResults := sm.ExecuteParallel(ctx, agentTasks, agentEmit)

	// Convert results back
	results := make([]multiorch.SubagentResult, len(agentResults))
	for i, r := range agentResults {
		results[i] = multiorch.SubagentResult{
			TaskID:   r.TaskID,
			Tool:     r.Tool,
			Output:   r.Output,
			Duration: r.Duration,
			Error:    r.Error,
		}
	}

	return results
}

// MultiorchRunner is a wrapper that implements multiorch.SubagentRunner interface
type MultiorchRunner struct {
	*SubagentManager
}

// ExecuteParallel implements multiorch.SubagentRunner interface
func (m *MultiorchRunner) ExecuteParallel(ctx context.Context, tasks []multiorch.SubagentTask, emit multiorch.EmitFunc) []multiorch.SubagentResult {
	return m.SubagentManager.ExecuteParallelMultiorch(ctx, tasks, emit)
}

// NewMultiorchRunner creates a new wrapper for multiorch.SubagentRunner
func NewMultiorchRunner(sm *SubagentManager) *MultiorchRunner {
	return &MultiorchRunner{SubagentManager: sm}
}

// FormatResultsForLLM formats parallel results into a summary for the main LLM context.
func FormatResultsForLLM(results []SubagentResult) string {
	if len(results) == 0 {
		return ""
	}

	succeeded := 0
	for _, r := range results {
		if r.Error == nil && strings.TrimSpace(r.Output) != "" {
			succeeded++
		}
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("PARALLEL EXECUTION RESULTS (%d/%d tasks succeeded):\n\n", succeeded, len(results)))

	failedIDs := make([]string, 0)
	for _, r := range results {
		status := "SUCCESS"
		switch {
		case r.Error != nil:
			status = "FAILED"
			failedIDs = append(failedIDs, r.TaskID)
		case strings.TrimSpace(r.Output) == "":
			status = "EMPTY"
			failedIDs = append(failedIDs, r.TaskID)
		}
		sb.WriteString(fmt.Sprintf("─── %s [%s] (%s) ───\n", r.TaskID, status, r.Duration.Round(time.Second)))
		sb.WriteString(r.Output)
		if r.Error != nil {
			sb.WriteString(fmt.Sprintf("\nError: %v", r.Error))
		}
		sb.WriteString("\n\n")
	}

	if succeeded > 0 && succeeded < len(results) {
		sb.WriteString(fmt.Sprintf("[SYSTEM HINT] Partial success — reuse the successful outputs above. Re-run ONLY the failed tasks (%s); never re-dispatch the full batch.\n", strings.Join(failedIDs, ", ")))
	} else if succeeded == 0 {
		sb.WriteString("[SYSTEM HINT] All tasks failed — change approach instead of repeating the same batch.\n")
	}

	return sb.String()
}

// MergeResults extracts findings from parallel results and merges them into
// a single context block for the main agent.
func MergeResults(results []SubagentResult) string {
	var findings []string
	for _, r := range results {
		// Extract port findings
		if strings.Contains(r.Output, "open") {
			findings = append(findings, extractPortFindings(r.Output)...)
		}
		// Extract service findings
		if strings.Contains(r.Output, "http") || strings.Contains(r.Output, "Service") {
			findings = append(findings, extractServiceFindings(r.Output)...)
		}
	}

	if len(findings) == 0 {
		return ""
	}

	return fmt.Sprintf("MERGED FINDINGS from parallel execution:\n%s",
		strings.Join(findings, "\n"))
}

func extractPortFindings(output string) []string {
	var findings []string
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		if strings.Contains(line, "open") || strings.Contains(line, "filtered") {
			findings = append(findings, "PORT: "+strings.TrimSpace(line))
		}
	}
	return findings
}

func extractServiceFindings(output string) []string {
	var findings []string
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		if strings.Contains(line, "Service:") || strings.Contains(line, "http/") {
			findings = append(findings, "SERVICE: "+strings.TrimSpace(line))
		}
	}
	return findings
}

// subagentTaskError converts tool-level failure strings into a real error so
// parallel results are not reported as SUCCESS when the tool failed.
func subagentTaskError(output string) error {
	if isErrorResult(output) {
		return fmt.Errorf("%s", strings.TrimSpace(firstNonEmptyLine(output)))
	}
	return nil
}

func firstNonEmptyLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		if strings.TrimSpace(line) != "" {
			return line
		}
	}
	return s
}

// domainFromTarget strips scheme, port, path, and wildcard prefixes so
// subdomain enumeration receives a bare root domain.
func domainFromTarget(target string) string {
	t := strings.TrimSpace(target)
	if i := strings.Index(t, "://"); i != -1 {
		t = t[i+3:]
	}
	if i := strings.IndexAny(t, "/?#"); i != -1 {
		t = t[:i]
	}
	if i := strings.Index(t, "@"); i != -1 {
		t = t[i+1:]
	}
	if i := strings.Index(t, ":"); i != -1 {
		t = t[:i]
	}
	t = strings.TrimPrefix(t, "*.")
	return t
}

func marshalArgs(args map[string]any) string {
	if args == nil {
		return "{}"
	}
	b, err := json.Marshal(args)
	if err != nil {
		return "{}"
	}
	return string(b)
}

// ── Parallel Recon Preset ────────────────────────────────────────────────────

// StandardReconTasks returns a preset of parallel recon tasks for a target.
// This is the most common parallel pattern: port scan + subdomain enum + web recon.
func StandardReconTasks(target string) []SubagentTask {
	return []SubagentTask{
		{
			ID:       "port_scan",
			Name:     "Port Scan",
			Tool:     "run_nmap",
			Args:     map[string]any{"target": target, "mode": "quick"},
			Priority: 10,
		},
		{
			ID:       "subdomain_enum",
			Name:     "Subdomain Enumeration",
			Tool:     "run_subfinder",
			Args:     map[string]any{"domain": domainFromTarget(target)},
			Priority: 10,
		},
		{
			ID:       "web_recon",
			Name:     "Web Reconnaissance",
			Tool:     "run_httpx",
			Args:     map[string]any{"target": target},
			Priority: 5,
		},
	}
}

// FullWebReconTasks returns parallel tasks for comprehensive web app testing.
func FullWebReconTasks(target string) []SubagentTask {
	return []SubagentTask{
		{
			ID:       "port_scan",
			Name:     "Port Scan",
			Tool:     "run_nmap",
			Args:     map[string]any{"target": target, "mode": "full"},
			Priority: 10,
		},
		{
			ID:       "subdomain_enum",
			Name:     "Subdomain Enumeration",
			Tool:     "run_subfinder",
			Args:     map[string]any{"domain": domainFromTarget(target)},
			Priority: 10,
		},
		{
			ID:        "web_probe",
			Name:      "Web Probing",
			Tool:      "run_httpx",
			Args:      map[string]any{"target": target},
			Priority:  5,
			DependsOn: []string{"subdomain_enum"},
		},
		{
			ID:        "dir_bruteforce",
			Name:      "Directory Bruteforce",
			Tool:      "run_gobuster",
			Args:      map[string]any{"target": target, "mode": "dir"},
			Priority:  5,
			DependsOn: []string{"port_scan"},
		},
		{
			ID:        "vuln_scan",
			Name:      "Vulnerability Scan",
			Tool:      "run_nuclei",
			Args:      map[string]any{"target": target, "severity": "critical,high"},
			Priority:  5,
			DependsOn: []string{"port_scan"},
		},
	}
}

// CloudTasks returns parallel tasks for cloud infrastructure testing.
func CloudTasks(target string) []SubagentTask {
	return []SubagentTask{
		{
			ID:       "cert_transparency",
			Name:     "Certificate Transparency",
			Tool:     "osint_certs",
			Args:     map[string]any{"target": target},
			Priority: 10,
		},
		{
			ID:       "dns_enumeration",
			Name:     "DNS Enumeration",
			Tool:     "run_subfinder",
			Args:     map[string]any{"domain": domainFromTarget(target)},
			Priority: 10,
		},
		{
			ID:       "port_scan",
			Name:     "Port Scan",
			Tool:     "run_nmap",
			Args:     map[string]any{"target": target, "mode": "quick"},
			Priority: 5,
		},
	}
}
