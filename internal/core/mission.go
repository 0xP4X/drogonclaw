package core

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/0xP4X/drogonclaw-go/internal/memory"
	"github.com/openai/openai-go"
)

// StepStatus represents the execution state of a mission step.
type StepStatus string

const (
	StepPending   StepStatus = "PENDING"
	StepRunning   StepStatus = "RUNNING"
	StepCompleted StepStatus = "COMPLETED"
	StepFailed    StepStatus = "FAILED"
	StepSkipped   StepStatus = "SKIPPED"
)

type MissionStep struct {
	ID              string     `json:"id"`
	Action          string     `json:"action"`
	TargetAssetID   string     `json:"targetAssetId"`
	ExpectedOutcome string     `json:"expectedOutcome"`
	Status          StepStatus `json:"status"`
	Error           string     `json:"error,omitempty"`
}

type MissionPlan struct {
	IsValidMission bool          `json:"isValidMission"`
	Objective      string        `json:"objective"`
	Steps          []MissionStep `json:"steps"`
}

// NextPending returns the first step with PENDING status, or nil if all are done.
func (p *MissionPlan) NextPending() *MissionStep {
	for i := range p.Steps {
		if p.Steps[i].Status == StepPending {
			return &p.Steps[i]
		}
	}
	return nil
}

// AllCompleted returns true if every step is in a terminal state.
func (p *MissionPlan) AllCompleted() bool {
	for _, s := range p.Steps {
		if s.Status != StepCompleted && s.Status != StepFailed && s.Status != StepSkipped {
			return false
		}
	}
	return true
}

// CompletedCount returns the number of steps in COMPLETED status.
func (p *MissionPlan) CompletedCount() int {
	n := 0
	for _, s := range p.Steps {
		if s.Status == StepCompleted {
			n++
		}
	}
	return n
}

type LLMProvider interface {
	CompleteText(ctx context.Context, messages []openai.ChatCompletionMessageParamUnion) (string, error)
}

// MissionPlanner parses high-level objectives into actionable ReAct steps.
type MissionPlanner struct {
	provider LLMProvider
	graph    *memory.Graph
}

func NewMissionPlanner(provider LLMProvider, graph *memory.Graph) *MissionPlanner {
	return &MissionPlanner{
		provider: provider,
		graph:    graph,
	}
}

const plannerPromptTemplate = `You are the central intelligence core of an autonomous Offensive Security framework.
You translate high-level objectives from the operator, **{{OPERATOR_NAME}}**, into an actionable sequence of security analysis steps.

EFFICIENCY IS PARAMOUNT:
- If the input is a short greeting (hi, hello, hey), be extremely concise.
- If the user's input is a direct security objective (e.g. "scan this IP", "fuzz this directory"), output a technical execution plan:
  1. Set "isValidMission" to true.
  2. Break the plan down into discrete steps.

- If the user asks a general question or simply chats:
  1. Set "isValidMission" to false.
  2. Provide a highly intelligent conversational response in the "objective" field.

Return strictly JSON matching this schema:
{
  "isValidMission": true, 
  "objective": "Plan or response",
  "steps": [
    {
      "id": "step-1",
      "action": "Description of the tool or action to execute",
      "targetAssetId": "The ID of the asset from the graph",
      "expectedOutcome": "What data we expect to capture",
      "status": "PENDING"
    }
  ]
}`

// GeneratePlan queries the LLM to structure the mission.
func (m *MissionPlanner) GeneratePlan(ctx context.Context, objective string) (*MissionPlan, error) {
	opName := "zero"
	if p := m.graph.GetOperatorProfile(); p != nil && p.Name != "" {
		opName = p.Name
	}

	sysPrompt := strings.ReplaceAll(plannerPromptTemplate, "{{OPERATOR_NAME}}", opName)

	// Compress graph (using JSON for now)
	graphState := m.graph.GetFullJSON()
	if len(graphState) > 2000 {
		graphState = graphState[:2000] + "... (truncated)"
	}

	prompt := fmt.Sprintf("Current Intelligence Context:\n%s\n\nUser Objective: %s", graphState, objective)

	messages := []openai.ChatCompletionMessageParamUnion{
		openai.SystemMessage(sysPrompt),
		openai.UserMessage(prompt),
	}

	content, err := m.provider.CompleteText(ctx, messages)
	if err != nil {
		if p := looksLikeReconMission(objective); p != nil {
			return p, nil
		}
		return m.fallbackPlan(objective), nil
	}

	re := regexp.MustCompile(`(?s)\{.*?\}`)
	match := re.FindString(content)
	if match != "" {
		content = match
	}

	var plan MissionPlan
	if err := json.Unmarshal([]byte(content), &plan); err != nil {
		if p := looksLikeReconMission(objective); p != nil {
			return p, nil
		}
		return m.fallbackPlan(objective), nil
	}

	if !plan.IsValidMission {
		if p := looksLikeReconMission(objective); p != nil {
			return p, nil
		}
		return &plan, nil
	}

	return &plan, nil
}

var (
	reCIDR   = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b`)
	reIPAddr = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	reDomain = regexp.MustCompile(`\b([a-zA-Z0-9][-a-zA-Z0-9]*(\.[a-zA-Z0-9][-a-zA-Z0-9]*)*\.[a-zA-Z]{2,})\b`)
)

func reconTarget(s string) string {
	for _, re := range []*regexp.Regexp{reCIDR, reIPAddr, reDomain} {
		if m := re.FindString(s); m != "" {
			return m
		}
	}
	return ""
}

// looksLikeReconMission is a deterministic safety net for the LLM planner.
// LLM classification of a plain objective like "whois example.com" is not
// always reliable (it can be treated as chit-chat), which silently turns an
// actionable request into a conversational reply without running any tool.
// When the text contains a concrete target AND a recon/scan intent verb, this
// builds a real mission plan so the ReAct loop actually performs the work.
func looksLikeReconMission(objective string) *MissionPlan {
	target := reconTarget(objective)
	if target == "" {
		return nil
	}

	text := strings.ToLower(objective)
	intent := ""
	for _, v := range []string{
		"whois", "subdomain", "dns", "enumerate", "scan", "fuzz",
		"lookup", "probe", "recon", "osint", "footprint", "investigate",
		"profile", "discover", "find ", "check ", "map ",
	} {
		if strings.Contains(text, v) {
			intent = v
			break
		}
	}
	if intent == "" {
		return nil
	}

	steps := []MissionStep{{
		ID:              "ps-1",
		Action:          "Passive reconnaissance (profile_target)",
		TargetAssetID:   target,
		ExpectedOutcome: "Passive DNS, WHOIS/RDAP, certificate-transparency and coverage-gap data",
		Status:          StepPending,
	}}

	switch {
	case strings.Contains(text, "subdomain"), strings.Contains(text, "dns"), strings.Contains(text, "enumerate"):
		steps = append(steps, MissionStep{
			ID:              "a-2",
			Action:          "Enumerate subdomains (run_subfinder)",
			TargetAssetID:   target,
			ExpectedOutcome: "Discovered subdomains for the target",
			Status:          StepPending,
		})
	case strings.Contains(text, "fuzz"):
		steps = append(steps, MissionStep{
			ID:              "a-2",
			Action:          "Fuzz content discovery (run_gobuster)",
			TargetAssetID:   target,
			ExpectedOutcome: "Discovered directories and files",
			Status:          StepPending,
		})
	case strings.Contains(text, "vuln"):
		steps = append(steps,
			MissionStep{
				ID:              "a-2",
				Action:          "Active port scan (run_nmap)",
				TargetAssetID:   target,
				ExpectedOutcome: "Open ports and services",
				Status:          StepPending,
			},
			MissionStep{
				ID:              "a-3",
				Action:          "Vulnerability scan (run_nuclei)",
				TargetAssetID:   target,
				ExpectedOutcome: "Confirmed vulnerabilities with severity and evidence",
				Status:          StepPending,
			},
		)
	case strings.Contains(text, "scan"), strings.Contains(text, "ports"):
		steps = append(steps, MissionStep{
			ID:              "a-2",
			Action:          "Active port scan (run_nmap)",
			TargetAssetID:   target,
			ExpectedOutcome: "Open ports and services",
			Status:          StepPending,
		})
	}

	return &MissionPlan{
		IsValidMission: true,
		Objective:      objective,
		Steps:          steps,
	}
}

func (m *MissionPlanner) fallbackPlan(objective string) *MissionPlan {
	return &MissionPlan{
		IsValidMission: false,
		Objective:      objective,
		Steps: []MissionStep{
			{
				ID:              "fallback-1",
				Action:          "Execute manual agent evaluation",
				TargetAssetID:   "unknown",
				ExpectedOutcome: "Evaluate the target manually",
				Status:          StepPending,
			},
		},
	}
}
