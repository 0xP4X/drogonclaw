package chain

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/0xP4X/drogonclaw-go/internal/intel"
	"github.com/0xP4X/drogonclaw-go/internal/memory"
	"github.com/0xP4X/drogonclaw-go/internal/sandbox"
	"github.com/openai/openai-go"
)

type ExploitChainEngine struct {
	cveDB       *intel.CVEDatabase
	graph       *memory.Graph
	tools       ToolRunner
	provider    Provider
	selector    *ExploitSelector
	synthesizer *ZeroDaySynthesizer
	verifier    *ChainVerifier
}

type Provider interface {
	Complete(ctx context.Context, messages []openai.ChatCompletionMessageParamUnion, tools []openai.ChatCompletionToolParam) (*CompletionResponse, error)
}

type CompletionResponse struct {
	Message   openai.ChatCompletionMessage
	ToolCalls []openai.ChatCompletionMessageToolCall
	Reasoning string
}

type ToolRunner interface {
	Execute(ctx context.Context, name string, argsJSON string) string
	EvaluateTool(name, result string) (verified bool, status, reason string)
	RecordVerifiedFinding()
}

type Event struct {
	Type      string
	Agent     string
	Phase     string
	Content   string
	Data      map[string]any
	Timestamp time.Time
}

func NewExploitChainEngine(cveDB *intel.CVEDatabase, graph *memory.Graph, tools ToolRunner, provider Provider) *ExploitChainEngine {
	return &ExploitChainEngine{
		cveDB:       cveDB,
		graph:       graph,
		tools:       tools,
		provider:    provider,
		selector:    NewExploitSelector(),
		synthesizer: NewZeroDaySynthesizer(provider),
		verifier:    NewChainVerifier(tools),
	}
}

type ExploitChain struct {
	Target     string
	Steps      []ChainStep
	CreatedAt  time.Time
	OverallRisk string
}

type ChainStep struct {
	Order       int
	CVE         string
	Exploit     string
	Tool        string
	Target      string
	Prerequisites []string
	Verified    bool
	Blocked     bool
	Reason      string
	Evidence    []string
	Output      string
}

func (e *ExploitChainEngine) BuildChain(ctx context.Context, target string, graphSnapshot string) (*ExploitChain, error) {
	cves := e.cveDB.Search(graphSnapshot)

	exploits := e.selector.Select(cves)

	ordered := e.orderByExploitability(exploits, graphSnapshot)

	chain := &ExploitChain{
		Target:    target,
		Steps:     ordered,
		CreatedAt: time.Now(),
	}

	for i, step := range chain.Steps {
		if i > 0 {
			prevVerified := false
			for _, prereq := range step.Prerequisites {
				for _, prevStep := range chain.Steps[:i] {
					if prevStep.CVE == prereq && prevStep.Verified {
						prevVerified = true
						break
					}
				}
			}
			if !prevVerified && len(step.Prerequisites) > 0 {
				step.Blocked = true
				step.Reason = "prerequisite not verified"
			}
		}
	}

	chain.OverallRisk = e.calculateOverallRisk(chain.Steps)

	return chain, nil
}

func (e *ExploitChainEngine) orderByExploitability(exploits []ExploitCandidate, graphSnapshot string) []ChainStep {
	type scoredExploit struct {
		exploit ExploitCandidate
		score   float64
	}

	var scored []scoredExploit
	for _, exp := range exploits {
		score := e.scoreExploit(exp, graphSnapshot)
		scored = append(scored, scoredExploit{exploit: exp, score: score})
	}

	for i := 0; i < len(scored)-1; i++ {
		for j := i + 1; j < len(scored); j++ {
			if scored[j].score > scored[i].score {
				scored[i], scored[j] = scored[j], scored[i]
			}
		}
	}

	var steps []ChainStep
	for i, se := range scored {
		step := ChainStep{
			Order:         i,
			CVE:           se.exploit.CVE,
			Exploit:       se.exploit.Template,
			Tool:          "run_exploit",
			Target:        se.exploit.Target,
			Prerequisites: se.exploit.Prerequisites,
			Verified:      false,
		}
		steps = append(steps, step)
	}

	return steps
}

func (e *ExploitChainEngine) scoreExploit(exp ExploitCandidate, graphSnapshot string) float64 {
	score := 0.0

	if strings.Contains(strings.ToLower(exp.CVE), "critical") {
		score += 10.0
	} else if strings.Contains(strings.ToLower(exp.CVE), "high") {
		score += 7.0
	} else if strings.Contains(strings.ToLower(exp.CVE), "medium") {
		score += 4.0
	} else {
		score += 1.0
	}

	if exp.HasExploit {
		score += 5.0
	}

	if exp.PrereqsMet(graphSnapshot) {
		score += 3.0
	}

	if exp.RemoteExploit {
		score += 4.0
	}

	return score
}

func (e *ExploitChainEngine) calculateOverallRisk(steps []ChainStep) string {
	critical := 0
	high := 0
	for _, step := range steps {
		if step.Verified {
			if strings.Contains(strings.ToLower(step.CVE), "critical") {
				critical++
			} else {
				high++
			}
		}
	}

	if critical > 0 {
		return "critical"
	}
	if high > 0 {
		return "high"
	}
	return "medium"
}

func (e *ExploitChainEngine) ExecuteChain(ctx context.Context, chain *ExploitChain, emit func(Event)) (*ExploitChain, error) {
	for i := range chain.Steps {
		step := &chain.Steps[i]

		if step.Blocked {
			continue
		}

		emit(Event{
			Type:    "tool_start",
			Agent:   "chain",
			Phase:   "exploit",
			Content: fmt.Sprintf("Executing chain step %d: %s -> %s", step.Order, step.CVE, step.Exploit),
		})

		result := e.tools.Execute(ctx, step.Tool, fmt.Sprintf(`{"template": "%s", "params": {"target": "%s"}}`, step.Exploit, step.Target))

		verified, _, reason := e.tools.EvaluateTool(step.Tool, result)
		step.Verified = verified
		step.Output = result
		step.Evidence = []string{result}

		if verified {
			e.tools.RecordVerifiedFinding()
		}

		emit(Event{
			Type:    "tool_done",
			Agent:   "chain",
			Phase:   "exploit",
			Content: fmt.Sprintf("Chain step %d: %s (verified: %v)", step.Order, step.Exploit, verified),
			Data:    map[string]any{"result": result},
		})

		if !verified {
			step.Blocked = true
			step.Reason = reason
		}
	}

	chain.OverallRisk = e.calculateOverallRisk(chain.Steps)
	return chain, nil
}

type ExploitCandidate struct {
	CVE             string
	Template        string
	Target          string
	HasExploit      bool
	RemoteExploit   bool
	Prerequisites   []string
	CVSSScore       float64
}

func (ec *ExploitCandidate) PrereqsMet(graphSnapshot string) bool {
	for _, prereq := range ec.Prerequisites {
		if !strings.Contains(strings.ToLower(graphSnapshot), strings.ToLower(prereq)) {
			return false
		}
	}
	return true
}

type ExploitSelector struct {
}

func NewExploitSelector() *ExploitSelector {
	return &ExploitSelector{}
}

func (es *ExploitSelector) Select(cves []intel.CVEEntry) []ExploitCandidate {
	var candidates []ExploitCandidate

	exploitTemplates := map[string]ExploitCandidate{
		"CVE-2017-0144": {CVE: "CVE-2017-0144", Template: "eternalblue", HasExploit: true, RemoteExploit: true, Prerequisites: []string{"port 445", "smb"}, CVSSScore: 9.3},
		"CVE-2021-44228": {CVE: "CVE-2021-44228", Template: "log4shell", HasExploit: true, RemoteExploit: true, Prerequisites: []string{"java", "log4j"}, CVSSScore: 10.0},
		"CVE-2019-0708": {CVE: "CVE-2019-0708", Template: "bluekeep", HasExploit: true, RemoteExploit: true, Prerequisites: []string{"port 3389", "rdp"}, CVSSScore: 9.8},
		"CVE-2020-1472": {CVE: "CVE-2020-1472", Template: "zerologon", HasExploit: true, RemoteExploit: true, Prerequisites: []string{"dc", "netlogon"}, CVSSScore: 10.0},
		"CVE-2021-34527": {CVE: "CVE-2021-34527", Template: "printnightmare", HasExploit: true, RemoteExploit: true, Prerequisites: []string{"print spooler"}, CVSSScore: 8.8},
		"CVE-2022-30190": {CVE: "CVE-2022-30190", Template: "follina", HasExploit: true, RemoteExploit: true, Prerequisites: []string{"msdt", "office"}, CVSSScore: 7.8},
	}

	for _, cve := range cves {
		if template, ok := exploitTemplates[cve.ID]; ok {
			template.Target = cve.Description
			candidates = append(candidates, template)
		}
	}

	return candidates
}

type ZeroDaySynthesizer struct {
	provider Provider
	sandbox  *sandbox.Docker
}

func NewZeroDaySynthesizer(provider Provider) *ZeroDaySynthesizer {
	return &ZeroDaySynthesizer{
		provider: provider,
	}
}

type ZeroDayCandidate struct {
	CVE         string
	RootCause   string
	PoC         string
	Language    string
	CompileCheck bool
	TestResult  string
}

func (zds *ZeroDaySynthesizer) Synthesize(ctx context.Context, cveID string, vulnerableCode string) *ZeroDayCandidate {
	prompt := fmt.Sprintf(`You are an elite vulnerability researcher analyzing CVE-%s.
Vulnerable code context:
%s

Write a complete Proof-of-Concept exploit in Python that demonstrates the vulnerability.
Requirements:
1. Connect to target and trigger the vulnerability
2. Output clear success/failure
3. No malicious payload - just proof of concept
4. Handle errors gracefully
5. Return ONLY the Python code, no markdown`, cveID, vulnerableCode)

	messages := []openai.ChatCompletionMessageParamUnion{openai.UserMessage(prompt)}
	resp, err := zds.provider.Complete(ctx, messages, nil)
	if err != nil {
		return &ZeroDayCandidate{CVE: cveID, PoC: fmt.Sprintf("Error generating PoC: %v", err)}
	}

	poc := resp.Message.Content
	poc = regexp.MustCompile(`(?i)^` + "`" + `{3}[a-z]*\n`).ReplaceAllString(poc, "")
	poc = regexp.MustCompile(`(?i)\n` + "`" + `{3}$`).ReplaceAllString(poc, "")

	candidate := &ZeroDayCandidate{
		CVE:      cveID,
		PoC:      poc,
		Language: "python",
	}

	candidate.CompileCheck, candidate.TestResult = zds.testPoC(ctx, poc)

	return candidate
}

func (zds *ZeroDaySynthesizer) testPoC(ctx context.Context, poc string) (bool, string) {
	if zds.sandbox == nil {
		return false, "sandbox unavailable"
	}

	tmpFile := fmt.Sprintf("/tmp/zeroday_poc_%d.py", time.Now().UnixNano())
	if err := zds.sandbox.WriteFile(ctx, tmpFile, poc); err != nil {
		return false, fmt.Sprintf("write failed: %v", err)
	}

	result, err := zds.sandbox.Execute(ctx, fmt.Sprintf("timeout 30 python3 %s", tmpFile))
	if err != nil {
		return false, fmt.Sprintf("execution failed: %v\n%s", err, result)
	}

	return true, result
}

func (zds *ZeroDaySynthesizer) AnalyzePatch(ctx context.Context, repo, commit string) (*ZeroDayCandidate, error) {
	patchResult := fmt.Sprintf("Analyzing patch from %s/%s - this would normally fetch the patch via a tool call", repo, commit)

	prompt := fmt.Sprintf(`Analyze this security patch diff and identify the root cause vulnerability:
%s

Write a Proof-of-Concept exploit for the vulnerable version (before the patch).
Return ONLY the Python code.`, patchResult)

	messages := []openai.ChatCompletionMessageParamUnion{openai.UserMessage(prompt)}
	resp, err := zds.provider.Complete(ctx, messages, nil)
	if err != nil {
		return nil, err
	}

	poc := resp.Message.Content
	poc = regexp.MustCompile(`(?i)^` + "`" + `{3}[a-z]*\n`).ReplaceAllString(poc, "")
	poc = regexp.MustCompile(`(?i)\n` + "`" + `{3}$`).ReplaceAllString(poc, "")

	candidate := &ZeroDayCandidate{
		CVE:      "ANALYZED-" + commit[:8],
		RootCause: extractRootCause(patchResult),
		PoC:      poc,
		Language: "python",
	}

	candidate.CompileCheck, candidate.TestResult = zds.testPoC(ctx, poc)

	return candidate, nil
}

func extractRootCause(patch string) string {
	lines := strings.Split(patch, "\n")
	for _, line := range lines {
		if strings.Contains(strings.ToLower(line), "fix") || strings.Contains(strings.ToLower(line), "vuln") || strings.Contains(strings.ToLower(line), "security") {
			return strings.TrimSpace(line)
		}
	}
	return "Root cause identified in patch analysis"
}

type ChainVerifier struct {
	tools ToolRunner
}

func NewChainVerifier(tools ToolRunner) *ChainVerifier {
	return &ChainVerifier{tools: tools}
}

func (cv *ChainVerifier) VerifyStep(ctx context.Context, step ChainStep) (bool, string) {
	if step.Output == "" {
		return false, "no output to verify"
	}

	verified, status, reason := cv.tools.EvaluateTool(step.Tool, step.Output)
	return verified, fmt.Sprintf("%s: %s", status, reason)
}

func (cv *ChainVerifier) VerifyChain(ctx context.Context, chain *ExploitChain) (bool, []string) {
	var issues []string
	allVerified := true

	for _, step := range chain.Steps {
		verified, reason := cv.VerifyStep(ctx, step)
		if !verified {
			allVerified = false
			issues = append(issues, fmt.Sprintf("Step %d (%s): %s", step.Order, step.Exploit, reason))
		}
	}

	return allVerified, issues
}