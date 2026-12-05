package multiorch

import (
	"context"
	"sync"
	"time"

	"github.com/0xP4X/drogonclaw-go/internal/memory"
)

// ToolRunner is the minimal tool execution surface an agent needs.
type ToolRunner interface {
	Execute(ctx context.Context, name string, argsJSON string) string
}

// SubagentTask represents a task for parallel execution.
type SubagentTask struct {
	ID        string
	Name      string
	Tool      string
	Args      map[string]any
	DependsOn []string
}

// SubagentResult represents the result of a subagent task.
type SubagentResult struct {
	TaskID   string
	Tool     string
	Output   string
	Error    error
	Duration time.Duration
}

// SubagentRunner is the interface for parallel task execution.
type SubagentRunner interface {
	ExecuteParallel(ctx context.Context, tasks []SubagentTask, emit EmitFunc) []SubagentResult
}

type AgentFactory func(ctx context.Context, cfg AgentConfig) Agent

type Agent interface {
	Name() string
	Execute(ctx context.Context, input AgentInput, emit EmitFunc) (AgentOutput, error)
	CanHandle(phase string) bool
}

type AgentConfig struct {
	Executor  ToolRunner
	Tools     ToolRunner // Alias for Executor, for backward compatibility
	Subagents SubagentRunner
	Graph     *memory.Graph
	Provider  interface{} // *agent.Provider but avoiding import cycle
	Scope     *ScopeConfig
}

type ScopeConfig struct {
	Allowed     []string
	Blocked     []string
	RequireAuth bool
}

type AgentInput struct {
	Target         string
	Phase          string
	Credentials    map[string]string
	Context        map[string]any
	PreviousOutput *AgentOutput
	GraphSnapshot  string
}

type AgentOutput struct {
	Findings   []Finding
	GraphDelta *GraphDelta
	NextPhases []string
	Artifacts  []string
	Errors     []error
	Duration   time.Duration
}

type Finding struct {
	ID          string
	Type        string
	Severity    string
	Title       string
	Description string
	Evidence    []string
	References  []string
	Verified    bool
	Target      string
	Port        int
	Service     string
	CVE         string
}

type GraphDelta struct {
	NodesAdded int
	EdgesAdded int
	Nodes      []*memory.Node
	Edges      []*memory.Edge
}

type MissionSpec struct {
	Objective   string
	Scope       []string
	Phases      []string
	Credentials map[string]string
	Config      map[string]any
	Priority    int
	Timeout     time.Duration
}

type MissionState struct {
	mu           sync.Mutex
	Spec         MissionSpec
	PhaseOutputs map[string]*AgentOutput
	CurrentPhase int
	StartTime    time.Time
	Findings     []Finding
	Graph        *memory.Graph
}

func NewMissionState(spec MissionSpec) *MissionState {
	return &MissionState{
		Spec:         spec,
		PhaseOutputs: make(map[string]*AgentOutput),
		CurrentPhase: 0,
		StartTime:    time.Now(),
		Findings:     make([]Finding, 0),
	}
}

func (ms *MissionState) RecordPhaseOutput(phase string, output *AgentOutput) {
	ms.mu.Lock()
	defer ms.mu.Unlock()
	ms.PhaseOutputs[phase] = output
	if output != nil {
		ms.Findings = append(ms.Findings, output.Findings...)
	}
	ms.CurrentPhase++
}

func (ms *MissionState) GetPhaseOutput(phase string) *AgentOutput {
	ms.mu.Lock()
	defer ms.mu.Unlock()
	return ms.PhaseOutputs[phase]
}

func (ms *MissionState) GetAllFindings() []Finding {
	ms.mu.Lock()
	defer ms.mu.Unlock()
	return ms.Findings
}

func (ms *MissionState) BuildGraphSnapshot() string {
	if ms.Graph == nil {
		return ""
	}
	return ms.Graph.Snapshot()
}

type EmitFunc func(Event)

type Event struct {
	Type      string
	Agent     string
	Phase     string
	Content   string
	Data      map[string]any
	Timestamp time.Time
}