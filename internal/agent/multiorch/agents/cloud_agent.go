package agents

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/0xP4X/drogonclaw-go/internal/agent/multiorch"
	"github.com/0xP4X/drogonclaw-go/internal/memory"
)

type CloudAgent struct {
	cfg multiorch.AgentConfig
	col *nodeCollector
	fb  *findingBuilder
}

func NewCloudAgent(cfg multiorch.AgentConfig) multiorch.Agent {
	return &CloudAgent{cfg: cfg}
}

func (a *CloudAgent) Name() string          { return "cloud" }
func (a *CloudAgent) CanHandle(p string) bool { return p == "cloud" }

func (a *CloudAgent) Execute(ctx context.Context, input multiorch.AgentInput, emit multiorch.EmitFunc) (multiorch.AgentOutput, error) {
	start := time.Now()
	a.col = &nodeCollector{}
	a.fb = newFindingBuilder()

	accessKey := credentialValue(input, a.cfg, "access_key")
	if accessKey == "" {
		accessKey = credentialValue(input, a.cfg, "aws_access_key_id")
	}
	secretKey := credentialValue(input, a.cfg, "secret_key")
	if secretKey == "" {
		secretKey = credentialValue(input, a.cfg, "aws_secret_access_key")
	}

	target := input.Target
	if target == "" {
		if accessKey == "" {
			return multiorch.AgentOutput{Duration: time.Since(start), Errors: []error{fmt.Errorf("cloud: target or aws credentials required")}}, nil
		}
		target = "aws-account-" + truncate(accessKey, 8)
	}

	if accessKey == "" || secretKey == "" {
		return multiorch.AgentOutput{Duration: time.Since(start), Errors: []error{fmt.Errorf("cloud: aws credentials (access_key, secret_key) are required")}}, nil
	}

	callEmit(emit, multiorch.Event{Type: "agent_start", Agent: "cloud", Phase: "cloud", Content: "Starting Cloud attack phase"})

	tasks := a.cloudTasks(target, accessKey, secretKey)
	results := runTasks(ctx, a.cfg, tasks, emit)

	for id, r := range results {
		if isErrorOutput(r.Output) {
			continue
		}
		for _, f := range findingFromOutput(r.Tool, target, r.Output) {
			a.fb.add(f)
		}
		a.recordCloudNodes(id, target, r.Output)
	}

	callEmit(emit, multiorch.Event{
		Type:    "agent_done",
		Agent:   "cloud",
		Phase:   "cloud",
		Content: "Cloud attack phase complete",
		Data:    map[string]any{"findings": len(a.fb.list())},
	})

	return multiorch.AgentOutput{
		Findings:   a.fb.list(),
		GraphDelta: a.col.delta(),
		Duration:   time.Since(start),
	}, nil
}

func (a *CloudAgent) cloudTasks(target, accessKey, secretKey string) []toolTask {
	return []toolTask{
		{
			ID:   "aws_enum_iam",
			Tool: "aws_enum_iam",
			Args: map[string]any{"access_key": accessKey, "secret_key": secretKey},
		},
		{
			ID:   "aws_escalate_privs",
			Tool: "aws_escalate_privs",
			Args: map[string]any{"access_key": accessKey, "secret_key": secretKey},
		},
		{
			ID:   "aws_dump_s3",
			Tool: "aws_dump_s3",
			Args: map[string]any{"access_key": accessKey, "secret_key": secretKey},
		},
	}
}

func (a *CloudAgent) recordCloudNodes(taskID, target, output string) {
	low := strings.ToLower(output)
	switch taskID {
	case "aws_enum_iam":
		if strings.Contains(low, "administratoraccess") || strings.Contains(low, "iam:passrole") {
			a.col.addNode("cloud:iam:"+target, memory.LabelCredential, map[string]any{
				"type":   "high_privilege_iam",
				"target": target,
			})
			a.fb.add(multiorch.Finding{
				ID:          "cloud:iam:" + target,
				Type:        "credential",
				Severity:    "high",
				Title:       "High-privilege AWS IAM permissions discovered",
				Description: "Account possesses permissions that may lead to privilege escalation",
				Target:      target,
				Evidence:    []string{truncate(output, 300)},
				Verified:    true,
			})
		}
	case "aws_escalate_privs":
		if strings.Contains(low, "success") || strings.Contains(low, "escalated") {
			a.col.addNode("cloud:privesc:"+target, memory.LabelVulnerability, map[string]any{
				"type":   "aws_privesc",
				"target": target,
			})
			a.fb.add(multiorch.Finding{
				ID:          "cloud:privesc:" + target,
				Type:        "vulnerability",
				Severity:    "critical",
				Title:       "AWS IAM privilege escalation succeeded",
				Description: "Automated escalation path exploited to gain AdministratorAccess",
				Target:      target,
				Evidence:    []string{truncate(output, 300)},
				Verified:    true,
			})
		}
	case "aws_dump_s3":
		if strings.Contains(low, "downloaded") || strings.Contains(low, "sensitive") {
			a.col.addNode("cloud:s3:"+target, memory.LabelAsset, map[string]any{
				"type":   "sensitive_s3_bucket",
				"target": target,
			})
			a.fb.add(multiorch.Finding{
				ID:          "cloud:s3:" + target,
				Type:        "data_leak",
				Severity:    "high",
				Title:       "Sensitive data dumped from S3",
				Description: "Readable buckets contained secrets or sensitive data",
				Target:      target,
				Evidence:    []string{truncate(output, 300)},
				Verified:    true,
			})
		}
	}
}