package agent

import (
	"testing"

	"github.com/0xP4X/drogonclaw-go/internal/core"
)

func TestPlanToolMatches(t *testing.T) {
	cases := []struct {
		action string
		tool   string
		want   bool
	}{
		{"Enumerate subdomains (run_subfinder)", "run_subfinder", true},
		{"Active port scan (run_nmap)", "run_nmap", true},
		{"Run nmap service scan", "run_nmap", true},
		{"Fuzz content discovery (run_gobuster)", "run_ffuf", false},
		{"Web vulnerability scan with nuclei", "run_nuclei", true},
		{"Passive reconnaissance (profile_target)", "profile_target", true},
		{"", "run_nmap", false},
	}
	for _, tc := range cases {
		if got := planToolMatches(tc.action, tc.tool); got != tc.want {
			t.Errorf("planToolMatches(%q, %q) = %v, want %v", tc.action, tc.tool, got, tc.want)
		}
	}
}

func TestPlanStepForToolPrefersRunning(t *testing.T) {
	plan := &core.MissionPlan{Steps: []core.MissionStep{
		{ID: "1", Action: "Recon (run_subfinder)", Status: core.StepPending},
		{ID: "2", Action: "Port scan (run_nmap)", Status: core.StepRunning},
		{ID: "3", Action: "Repeat scan (run_nmap)", Status: core.StepPending},
	}}
	step := planStepForTool(plan, "run_nmap")
	if step == nil || step.ID != "2" {
		t.Fatalf("expected the running nmap step, got %+v", step)
	}
	done := planStepForTool(&core.MissionPlan{Steps: []core.MissionStep{{Action: "x (run_nmap)", Status: core.StepCompleted}}}, "run_nmap")
	if done != nil {
		t.Fatalf("completed steps must not match, got %+v", done)
	}
}

func TestNextPlanStepSkipsTerminal(t *testing.T) {
	plan := &core.MissionPlan{Steps: []core.MissionStep{
		{ID: "1", Status: core.StepCompleted},
		{ID: "2", Status: core.StepFailed},
		{ID: "3", Status: core.StepRunning},
		{ID: "4", Status: core.StepPending},
	}}
	if got := nextPlanStep(plan); got == nil || got.ID != "3" {
		t.Fatalf("running step must win, got %+v", got)
	}
	plan.Steps[2].Status = core.StepSkipped
	if got := nextPlanStep(plan); got == nil || got.ID != "4" {
		t.Fatalf("next pending step expected, got %+v", got)
	}
}

func TestTerminalPlanSteps(t *testing.T) {
	plan := &core.MissionPlan{Steps: []core.MissionStep{
		{Status: core.StepCompleted},
		{Status: core.StepSkipped},
		{Status: core.StepFailed},
		{Status: core.StepPending},
		{Status: core.StepRunning},
	}}
	if got := terminalPlanSteps(plan); got != 3 {
		t.Fatalf("terminalPlanSteps = %d, want 3", got)
	}
}
