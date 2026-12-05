package agents

import (
	"context"
	"strings"
	"time"

	"github.com/0xP4X/drogonclaw-go/internal/agent/multiorch"
	"github.com/0xP4X/drogonclaw-go/internal/memory"
)

type K8sAgent struct {
	cfg multiorch.AgentConfig
	col *nodeCollector
	fb  *findingBuilder
}

func NewK8sAgent(cfg multiorch.AgentConfig) multiorch.Agent {
	return &K8sAgent{cfg: cfg}
}

func (a *K8sAgent) Name() string          { return "k8s" }
func (a *K8sAgent) CanHandle(p string) bool { return p == "k8s" }

func (a *K8sAgent) Execute(ctx context.Context, input multiorch.AgentInput, emit multiorch.EmitFunc) (multiorch.AgentOutput, error) {
	start := time.Now()
	a.col = &nodeCollector{}
	a.fb = newFindingBuilder()

	target := input.Target
	if target == "" {
		target = "kubernetes-cluster"
	}

	callEmit(emit, multiorch.Event{Type: "agent_start", Agent: "k8s", Phase: "k8s", Content: "Starting Kubernetes attack phase"})

	tasks := a.k8sTasks(target)
	results := runTasks(ctx, a.cfg, tasks, emit)

	for id, r := range results {
		if isErrorOutput(r.Output) {
			continue
		}
		for _, f := range findingFromOutput(r.Tool, target, r.Output) {
			a.fb.add(f)
		}
		a.recordK8sNodes(id, target, r.Output)
	}

	callEmit(emit, multiorch.Event{
		Type:    "agent_done",
		Agent:   "k8s",
		Phase:   "k8s",
		Content: "Kubernetes attack phase complete",
		Data:    map[string]any{"findings": len(a.fb.list())},
	})

	return multiorch.AgentOutput{
		Findings:   a.fb.list(),
		GraphDelta: a.col.delta(),
		Duration:   time.Since(start),
	}, nil
}

func (a *K8sAgent) k8sTasks(target string) []toolTask {
	return []toolTask{
		{
			ID:   "kubectl_enumerate",
			Tool: "run_nmap",
			Args: map[string]any{"target": target, "mode": "quick", "ports": "6443,2379,2380,10250,10251,10252"},
		},
		{
			ID:   "kubectl_rbac",
			Tool: "run_httpx",
			Args: map[string]any{"target": target},
		},
		{
			ID:   "container_escape",
			Tool: "fuzz_endpoint",
			Args: map[string]any{
				"command": "ffuf -u http://" + target + "/FUZZ -w /usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
				"reason":  "enumerate exposed kubelet/api endpoints that may allow container escape",
			},
		},
	}
}

func (a *K8sAgent) recordK8sNodes(taskID, target, output string) {
	low := strings.ToLower(output)
	switch taskID {
	case "kubectl_enumerate":
		if strings.Contains(low, "open") {
			a.col.addNode("k8s:cluster:"+target, memory.LabelAsset, map[string]any{
				"type":   "kubernetes_cluster",
				"target": target,
			})
			a.col.addEdge("asset:"+target, "k8s:cluster:"+target, "RUNS_KUBERNETES")
		}
	case "kubectl_rbac":
		if strings.Contains(low, "forbidden") || strings.Contains(low, "rbac") {
			a.col.addNode("k8s:rbac:"+target, memory.LabelVulnerability, map[string]any{
				"type":   "rbac_misconfiguration",
				"target": target,
			})
			a.fb.add(multiorch.Finding{
				ID:          "k8s:rbac:" + target,
				Type:        "vulnerability",
				Severity:    "high",
				Title:       "Kubernetes RBAC misconfiguration discovered",
				Description: "API server exposes endpoints that reveal RBAC weaknesses",
				Target:      target,
				Evidence:    []string{truncate(output, 300)},
				Verified:    true,
			})
		}
	case "container_escape":
		if strings.Contains(low, "escape") || strings.Contains(low, "privileged") {
			a.col.addNode("k8s:escape:"+target, memory.LabelVulnerability, map[string]any{
				"type":   "container_escape",
				"target": target,
			})
			a.fb.add(multiorch.Finding{
				ID:          "k8s:escape:" + target,
				Type:        "vulnerability",
				Severity:    "critical",
				Title:       "Container escape vector discovered",
				Description: "Privileged or exposed kubelet endpoint may allow host escape",
				Target:      target,
				Evidence:    []string{truncate(output, 300)},
				Verified:    true,
			})
		}
	}
}