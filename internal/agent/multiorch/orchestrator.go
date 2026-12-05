package multiorch

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/0xP4X/drogonclaw-go/internal/memory"
)

type AgentRegistration struct {
	Name    string
	Factory AgentFactory
}

type MultiOrchestrator struct {
	provider      interface{} // *agent.Provider
	executor      ToolRunner
	subagents     SubagentRunner
	graph         *memory.Graph
	registrations []AgentRegistration
	agentTypes    map[string]Agent
	stateMu       sync.Mutex
	state         *MissionState
}

func NewMultiOrchestrator(provider interface{}, executor ToolRunner, subagents SubagentRunner, graph *memory.Graph) *MultiOrchestrator {
	return &MultiOrchestrator{
		provider:   provider,
		executor:   executor,
		subagents:  subagents,
		graph:      graph,
		agentTypes: make(map[string]Agent),
	}
}

func (m *MultiOrchestrator) RegisterAgentType(name string, factory AgentFactory) {
	m.registrations = append(m.registrations, AgentRegistration{Name: name, Factory: factory})
}

func (m *MultiOrchestrator) getOrCreateAgent(ctx context.Context, name string) (Agent, error) {
	if a, ok := m.agentTypes[name]; ok {
		return a, nil
	}
	var factory AgentFactory
	for _, reg := range m.registrations {
		if reg.Name == name {
			factory = reg.Factory
			break
		}
	}
	if factory == nil {
		return nil, fmt.Errorf("unknown agent type: %s", name)
	}
	cfg := AgentConfig{
		Executor:  m.executor,
		Subagents: m.subagents,
		Graph:     m.graph,
		Provider:  m.provider,
	}
	a := factory(ctx, cfg)
	m.agentTypes[name] = a
	return a, nil
}

func (m *MultiOrchestrator) ExecuteMission(ctx context.Context, spec MissionSpec, events chan<- Event) error {
	m.state = NewMissionState(spec)
	m.state.Graph = m.graph

	emit := func(e Event) {
		events <- e
	}

	emit(Event{Type: "mission_start", Agent: "orchestrator", Content: fmt.Sprintf("Starting mission: %s", spec.Objective), Timestamp: time.Now()})

	for i, phase := range spec.Phases {
		m.state.CurrentPhase = i
		emit(Event{Type: "phase_start", Agent: "orchestrator", Phase: phase, Content: fmt.Sprintf("Starting phase %d/%d: %s", i+1, len(spec.Phases), phase), Timestamp: time.Now()})

		agentInstance, err := m.selectAgentForPhase(ctx, phase)
		if err != nil {
			emit(Event{Type: "phase_error", Agent: "orchestrator", Phase: phase, Content: fmt.Sprintf("Failed to get agent for phase %s: %v", phase, err), Timestamp: time.Now()})
			return err
		}

		input := m.buildAgentInput(phase)
		output, err := agentInstance.Execute(ctx, input, emit)
		if err != nil {
			emit(Event{Type: "phase_error", Agent: agentInstance.Name(), Phase: phase, Content: fmt.Sprintf("Phase %s failed: %v", phase, err), Timestamp: time.Now()})
			return err
		}

		m.state.RecordPhaseOutput(phase, &output)
		if output.GraphDelta != nil {
			for _, node := range output.GraphDelta.Nodes {
				m.graph.AddNode(node)
			}
			for _, edge := range output.GraphDelta.Edges {
				m.graph.AddEdge(edge)
			}
		}

		emit(Event{Type: "phase_complete", Agent: agentInstance.Name(), Phase: phase, Content: fmt.Sprintf("Phase %s completed with %d findings", phase, len(output.Findings)), Timestamp: time.Now()})
	}

	emit(Event{Type: "mission_complete", Agent: "orchestrator", Content: fmt.Sprintf("Mission completed with %d total findings", len(m.state.GetAllFindings())), Timestamp: time.Now()})
	return nil
}

func (m *MultiOrchestrator) selectAgentForPhase(ctx context.Context, phase string) (Agent, error) {
	phaseLower := strings.ToLower(phase)
	switch {
	case strings.Contains(phaseLower, "recon"):
		return m.getOrCreateAgent(ctx, "recon")
	case strings.Contains(phaseLower, "exploit"):
		return m.getOrCreateAgent(ctx, "exploit")
	case strings.Contains(phaseLower, "post") && strings.Contains(phaseLower, "exploit"):
		return m.getOrCreateAgent(ctx, "postexploit")
	case strings.Contains(phaseLower, "ad") || strings.Contains(phaseLower, "active") && strings.Contains(phaseLower, "directory"):
		return m.getOrCreateAgent(ctx, "ad")
	case strings.Contains(phaseLower, "cloud") || strings.Contains(phaseLower, "aws") || strings.Contains(phaseLower, "azure") || strings.Contains(phaseLower, "gcp"):
		return m.getOrCreateAgent(ctx, "cloud")
	case strings.Contains(phaseLower, "k8s") || strings.Contains(phaseLower, "kubernetes"):
		return m.getOrCreateAgent(ctx, "k8s")
	default:
		return m.getOrCreateAgent(ctx, "recon")
	}
}

func (m *MultiOrchestrator) buildAgentInput(phase string) AgentInput {
	snapshot := m.state.BuildGraphSnapshot()
	var prevOutput *AgentOutput
	if m.state.CurrentPhase > 0 && len(m.state.Spec.Phases) > m.state.CurrentPhase-1 {
		prevPhase := m.state.Spec.Phases[m.state.CurrentPhase-1]
		prevOutput = m.state.GetPhaseOutput(prevPhase)
	}

	return AgentInput{
		Target:         strings.Join(m.state.Spec.Scope, ","),
		Phase:          phase,
		Credentials:    m.state.Spec.Credentials,
		Context:        m.state.Spec.Config,
		PreviousOutput: prevOutput,
		GraphSnapshot:  snapshot,
	}
}

func (m *MultiOrchestrator) GetState() *MissionState {
	return m.state
}