package agents

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/0xP4X/drogonclaw-go/internal/agent/multiorch"
	"github.com/0xP4X/drogonclaw-go/internal/memory"
)

type ReconAgent struct {
	cfg    multiorch.AgentConfig
	col    *nodeCollector
	fb     *findingBuilder
}

func NewReconAgent(cfg multiorch.AgentConfig) multiorch.Agent {
	return &ReconAgent{cfg: cfg}
}

func (a *ReconAgent) Name() string        { return "recon" }
func (a *ReconAgent) CanHandle(p string) bool { return p == "recon" }

func (a *ReconAgent) Execute(ctx context.Context, input multiorch.AgentInput, emit multiorch.EmitFunc) (multiorch.AgentOutput, error) {
	start := time.Now()
	a.col = &nodeCollector{}
	a.fb = newFindingBuilder()

	target := input.Target
	if target == "" {
		return multiorch.AgentOutput{Duration: time.Since(start), Errors: []error{fmt.Errorf("recon: target is required")}}, nil
	}

	callEmit(emit, multiorch.Event{Type: "agent_start", Agent: "recon", Phase: "recon", Content: "Starting reconnaissance phase"})

	tasks := a.reconTasks(target)
	results := runTasks(ctx, a.cfg, tasks, emit)

	for _, r := range results {
		if isErrorOutput(r.Output) {
			continue
		}
		findings := findingFromOutput(r.Tool, target, r.Output)
		for _, f := range findings {
			a.fb.add(f)
		}
		a.extractGraphNodes(r.Tool, target, r.Output)
	}

	a.buildGraphLinks(target)

	callEmit(emit, multiorch.Event{Type: "agent_done", Agent: "recon", Phase: "recon", Content: "Reconnaissance complete", Data: map[string]any{"findings": len(a.fb.list())}})

	return multiorch.AgentOutput{
		Findings:    a.fb.list(),
		GraphDelta:  a.col.delta(),
		NextPhases:  []string{"exploit", "ad", "cloud", "k8s"},
		Duration:    time.Since(start),
	}, nil
}

func (a *ReconAgent) reconTasks(target string) []toolTask {
	domain := domainFromTarget(target)
	hosts := targetHostList(target)

	var tasks []toolTask
	tasks = append(tasks, toolTask{
		ID:    "nmap_quick",
		Tool:  "run_nmap",
		Args:  map[string]any{"target": target, "mode": "quick"},
	})
	if domain != target && domain != "" {
		tasks = append(tasks, toolTask{
			ID:    "subfinder",
			Tool:  "run_subfinder",
			Args:  map[string]any{"domain": domain, "all_sources": true},
		})
	}
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" || h == target {
			continue
		}
		tasks = append(tasks, toolTask{
			ID:    "httpx_" + strings.ReplaceAll(h, ".", "_"),
			Tool:  "run_httpx",
			Args:  map[string]any{"target": h},
		})
	}
	tasks = append(tasks, toolTask{
		ID:    "profile_target",
		Tool:  "profile_target",
		Args:  map[string]any{"target": target},
	})
	tasks = append(tasks, toolTask{
		ID:    "osint_certs",
		Tool:  "osint_certs",
		Args:  map[string]any{"domain": domain},
	})
	tasks = append(tasks, toolTask{
		ID:    "osint_dns",
		Tool:  "osint_dns",
		Args:  map[string]any{"domain": domain},
	})
	tasks = append(tasks, toolTask{
		ID:    "osint_whois",
		Tool:  "osint_whois",
		Args:  map[string]any{"target": target},
	})
	tasks = append(tasks, toolTask{
		ID:    "osint_shodan",
		Tool:  "osint_shodan",
		Args:  map[string]any{"target": target},
	})

	return tasks
}

func (a *ReconAgent) extractGraphNodes(toolName, target, output string) {
	if toolName == "run_nmap" {
		for _, line := range strings.Split(output, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || !strings.Contains(line, "open") {
				continue
			}
			parts := strings.Fields(line)
			if len(parts) >= 2 && strings.Contains(parts[0], "/") {
				portProto := parts[0]
				port := strings.Split(portProto, "/")[0]
				proto := strings.Split(portProto, "/")[1]
				service := "unknown"
				if len(parts) >= 3 {
					service = parts[2]
				}
				nodeID := "port:" + target + ":" + port + ":" + proto
				a.col.addNode(nodeID, memory.LabelPort, map[string]any{
					"target":  target,
					"port":    port,
					"proto":   proto,
					"service": service,
					"state":   "open",
				})
				a.col.addEdge("asset:"+target, nodeID, "HAS_PORT")
				a.col.addNode("svc:"+nodeID, memory.LabelService, map[string]any{
					"name":   service,
					"port":   port,
					"proto":  proto,
				})
				a.col.addEdge(nodeID, "svc:"+nodeID, "RUNS_SERVICE")
			}
		}
	}

	if toolName == "run_subfinder" || toolName == "osint_certs" {
		for _, line := range strings.Split(output, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.Contains(line, "Found") || strings.Contains(line, "subdomain") {
				continue
			}
			if strings.Contains(line, ".") && !strings.Contains(line, " ") {
				sub := strings.TrimSpace(line)
				if sub != "" {
					a.col.addNode("asset:"+sub, memory.LabelAsset, map[string]any{"target": sub})
					a.col.addEdge("asset:"+target, "asset:"+sub, "SUBDOMAIN_OF")
				}
			}
		}
	}

	if toolName == "run_httpx" {
		for _, line := range strings.Split(output, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			if strings.Contains(line, "http") && strings.Contains(line, "[") {
				parts := strings.Fields(line)
				if len(parts) > 0 {
					url := parts[0]
					a.col.addNode("web:"+url, memory.LabelService, map[string]any{
						"url":    url,
						"target": target,
					})
					a.col.addEdge("asset:"+target, "web:"+url, "HOSTS_WEB")
				}
			}
		}
	}

	if toolName == "profile_target" || toolName == "osint_dns" || toolName == "osint_whois" || toolName == "osint_shodan" {
		a.col.addNode("asset:"+target, memory.LabelAsset, map[string]any{"target": target})
	}
}

func (a *ReconAgent) buildGraphLinks(target string) {
	graphDeltaFromTargets(a.col, targetHostList(target))
}