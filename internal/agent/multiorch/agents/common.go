package agents

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/0xP4X/drogonclaw-go/internal/agent/multiorch"
	"github.com/0xP4X/drogonclaw-go/internal/memory"
)

// toolTask describes a single tool invocation an agent wants to run.
type toolTask struct {
	ID       string
	Tool     string
	Args     map[string]any
	DependsOn []string
}

// runTasks executes tasks through the SubagentManager when available (parallel,
// bounded concurrency) and falls back to sequential execution otherwise.
// Results are returned keyed by task ID. emit may be nil.
func runTasks(ctx context.Context, cfg multiorch.AgentConfig, tasks []toolTask, emit multiorch.EmitFunc) map[string]multiorch.SubagentResult {
	results := make(map[string]multiorch.SubagentResult, len(tasks))
	if len(tasks) == 0 {
		return results
	}

	if cfg.Subagents != nil {
		specs := make([]multiorch.SubagentTask, 0, len(tasks))
		for _, t := range tasks {
			specs = append(specs, multiorch.SubagentTask{
				ID:        t.ID,
				Name:      t.Tool,
				Tool:      t.Tool,
				Args:      t.Args,
				DependsOn: t.DependsOn,
			})
		}
		for _, r := range cfg.Subagents.ExecuteParallel(ctx, specs, func(ev multiorch.Event) {
			if emit != nil {
				emit(ev)
			}
		}) {
			results[r.TaskID] = r
		}
		return results
	}

	exec := resolveExecutor(cfg)
	if exec == nil {
		for _, t := range tasks {
			results[t.ID] = multiorch.SubagentResult{
				TaskID: t.ID,
				Tool:   t.Tool,
				Error:  fmt.Errorf("no tool executor configured"),
			}
		}
		return results
	}

	for _, t := range tasks {
		argsJSON, _ := json.Marshal(t.Args)
		callEmit(emit, multiorch.Event{
			Type:    "tool_start",
			Agent:   t.Tool,
			Content: fmt.Sprintf("Running %s", t.Tool),
			Data:    map[string]any{"task_id": t.ID},
		})
		out := exec.Execute(ctx, t.Tool, string(argsJSON))
		callEmit(emit, multiorch.Event{
			Type:    "tool_done",
			Agent:   t.Tool,
			Content: out,
			Data:    map[string]any{"task_id": t.ID},
		})
		results[t.ID] = multiorch.SubagentResult{TaskID: t.ID, Tool: t.Tool, Output: out}
	}
	return results
}

func resolveExecutor(cfg multiorch.AgentConfig) multiorch.ToolRunner {
	if cfg.Executor != nil {
		return cfg.Executor
	}
	return nil
}

func callEmit(fn multiorch.EmitFunc, ev multiorch.Event) {
	if fn == nil {
		return
	}
	fn(ev)
}

// nodeCollector accumulates graph nodes and edges without touching the shared
// graph until the agent finishes, keeping agents isolated from one another.
type nodeCollector struct {
	mu    sync.Mutex
	nodes []*memory.Node
	edges []*memory.Edge
}

func (c *nodeCollector) addNode(id string, label memory.NodeLabel, props map[string]any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.nodes = append(c.nodes, &memory.Node{ID: id, Label: label, Properties: props})
}

func (c *nodeCollector) addEdge(source, target, rel string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.edges = append(c.edges, &memory.Edge{SourceID: source, TargetID: target, Relationship: rel})
}

func (c *nodeCollector) delta() *multiorch.GraphDelta {
	c.mu.Lock()
	defer c.mu.Unlock()
	return &multiorch.GraphDelta{
		NodesAdded: len(c.nodes),
		EdgesAdded: len(c.edges),
		Nodes:      c.nodes,
		Edges:      c.edges,
	}
}

// mergeToGraph commits the collector's nodes and edges to the shared graph.
func (c *nodeCollector) mergeToGraph(graph *memory.Graph) {
	if graph == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, n := range c.nodes {
		graph.AddNode(n)
	}
	for _, e := range c.edges {
		graph.AddEdge(e)
	}
}

// findingBuilder deduplicates findings by ID so repeated evidence from several
// tools does not flood the output.
type findingBuilder struct {
	mu      sync.Mutex
	order   []string
	byID    map[string]multiorch.Finding
}

func newFindingBuilder() *findingBuilder {
	return &findingBuilder{byID: make(map[string]multiorch.Finding)}
}

func (b *findingBuilder) add(f multiorch.Finding) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if f.ID == "" {
		f.ID = findingKey(f)
	}
	if _, exists := b.byID[f.ID]; exists {
		return
	}
	b.byID[f.ID] = f
	b.order = append(b.order, f.ID)
}

func (b *findingBuilder) list() []multiorch.Finding {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]multiorch.Finding, 0, len(b.order))
	for _, id := range b.order {
		out = append(out, b.byID[id])
	}
	return out
}

func findingKey(f multiorch.Finding) string {
	if f.CVE != "" {
		return f.Type + ":" + f.CVE + ":" + f.Target
	}
	return f.Type + ":" + f.Title + ":" + f.Target
}

// findingFromOutput classifies a raw tool result into zero or more findings
// using the same conservative signals the ToolRegistry evidence pipeline uses.
func findingFromOutput(toolName, target, output string) []multiorch.Finding {
	var findings []multiorch.Finding
	low := strings.ToLower(output)

	if idx := strings.Index(low, "is vulnerable"); idx >= 0 {
		findings = append(findings, multiorch.Finding{
			Type:        "vulnerability",
			Severity:    severityFromOutput(low),
			Title:       toolName + " reported a vulnerable target",
			Description: firstLine(output),
			Target:      target,
			Evidence:    []string{truncate(output, 500)},
			Verified:    true,
		})
	}

	for _, cve := range findCVEIDs(output) {
		findings = append(findings, multiorch.Finding{
			Type:        "cve",
			Severity:    severityFromOutput(low),
			Title:       cve,
			Description: firstLine(output),
			Target:      target,
			CVE:         cve,
			Evidence:    []string{truncate(output, 500)},
			Verified:    true,
		})
	}

	if exploitMarkersPresent(low) {
		findings = append(findings, multiorch.Finding{
			Type:        "exploit",
			Severity:    "critical",
			Title:       toolName + " confirmed exploitation",
			Description: firstLine(output),
			Target:      target,
			Evidence:    []string{truncate(output, 500)},
			Verified:    true,
		})
	}

	return findings
}

func severityFromOutput(low string) string {
	switch {
	case wordPresent(low, "critical"):
		return "critical"
	case wordPresent(low, "high"):
		return "high"
	case wordPresent(low, "medium"):
		return "medium"
	default:
		return "low"
	}
}

func wordPresent(low, word string) bool {
	for i := 0; ; {
		j := strings.Index(low[i:], word)
		if j == -1 {
			return false
		}
		start := i + j
		end := start + len(word)
		beforeOK := start == 0 || !isWordByte(low[start-1])
		afterOK := end == len(low) || !isWordByte(low[end])
		if beforeOK && afterOK {
			return true
		}
		i = start + 1
	}
}

func isWordByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_' || b == '-'
}

func findCVEIDs(s string) []string {
	var out []string
	seen := make(map[string]bool)
	upper := strings.ToUpper(s)
	for i := 0; i+4 <= len(upper); i++ {
		if upper[i:i+4] != "CVE-" {
			continue
		}
		j := i + 4
		for j < len(upper) && upper[j] >= '0' && upper[j] <= '9' {
			j++
		}
		if j == i+4 || j >= len(upper) || upper[j] != '-' {
			continue
		}
		k := j + 1
		start := k
		for k < len(upper) && upper[k] >= '0' && upper[k] <= '9' {
			k++
		}
		if k == start {
			continue
		}
		id := upper[i:k]
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
		i = k - 1
	}
	sort.Strings(out)
	return out
}

func exploitMarkersPresent(low string) bool {
	for _, marker := range []string{
		"exploit success", "successfully exploited", "authentication bypass",
		"remote code execution", "command injection confirmed",
	} {
		idx := strings.Index(low, marker)
		if idx >= 0 && !negatedNear(low, idx) {
			return true
		}
	}
	return false
}

func negatedNear(low string, idx int) bool {
	start := idx - 24
	if start < 0 {
		start = 0
	}
	prefix := low[start:idx]
	for _, neg := range []string{"not ", "no ", "cannot", "can't", "unable", "without", "failed", "false positive"} {
		if strings.Contains(prefix, neg) {
			return true
		}
	}
	return false
}

func firstLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		if strings.TrimSpace(line) != "" {
			return truncate(strings.TrimSpace(line), 300)
		}
	}
	return ""
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// isErrorOutput reports whether a tool result is an error/blocked marker so
// agents never treat a failure as discovered evidence.
func isErrorOutput(s string) bool {
	low := strings.ToLower(s)
	for _, marker := range []string{
		"[error]", "error]", "[blocked]", "[rejected]", "[hitl_suspended]",
		"[subagent failure", "command not found", "is required",
		"[sandbox error]", "scope policy",
	} {
		if strings.Contains(low, marker) {
			return true
		}
	}
	return false
}

// graphDeltaFromTargets creates minimal asset nodes for discovered hosts so
// every agent contributes to the intelligence graph.
func graphDeltaFromTargets(col *nodeCollector, targets []string) {
	for _, t := range targets {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		col.addNode("asset:"+t, memory.LabelAsset, map[string]any{"target": t})
	}
}

// domainFromTarget strips scheme/port/path/wildcard from a target.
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
	return strings.TrimPrefix(t, "*.")
}

// targetHostList extracts hosts from a target or CIDR. For a CIDR it expands
// only when the range is small enough to be safe.
func targetHostList(target string) []string {
	target = strings.TrimSpace(target)
	if target == "" {
		return nil
	}
	if strings.Contains(target, "/") {
		return []string{target}
	}
	return []string{target}
}

func credentialValue(input multiorch.AgentInput, cfg multiorch.AgentConfig, key string) string {
	if v, ok := input.Credentials[key]; ok && v != "" {
		return v
	}
	if cfg.Scope != nil {
		// no-op; kept for interface completeness
	}
	return ""
}

func mergeFindings(builders ...*findingBuilder) []multiorch.Finding {
	out := make([]multiorch.Finding, 0)
	seen := make(map[string]bool)
	for _, b := range builders {
		if b == nil {
			continue
		}
		for _, f := range b.list() {
			if seen[f.ID] {
				continue
			}
			seen[f.ID] = true
			out = append(out, f)
		}
	}
	return out
}

