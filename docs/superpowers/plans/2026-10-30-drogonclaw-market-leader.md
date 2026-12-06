# DrogonClaw Market-Leader Transformation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Transform DrogonClaw into a market-leading autonomous pentesting platform on par with NodeZero — multi-agent orchestration, chained brain/orchestration, CVE/exploit/zero-day capabilities, professional reporting, and full coverage of Internal/External/Cloud/K8s/AD pentesting.

**Architecture:** Build on DrogonClaw's existing ReAct loop, SubagentManager, Skill Learner, and Intelligence Graph. Add: (1) a MissionOrchestrator that chains multiple specialized agents (Recon, Exploit, PostExploit, AD, Cloud, K8s), (2) an ExploitChainEngine that links CVEs → exploits → zero-day synthesis, (3) a ProfessionalReportGenerator with executive/technical/compliance views, (4) Tripwire/Insight system for continuous monitoring, (5) AD/K8s/Cloud specialized agent types with domain-specific tooling.

**Tech Stack:** Go 1.26+, existing internal packages (agent, memory, intel, redteam, cloud, sandbox), plus new packages for multi-agent orchestration, exploit chaining, and reporting.

**Spec:** This plan derives from NodeZero competitive analysis and DrogonClaw codebase audit.

## Global Constraints

- Go 1.26+ only
- No comments in code unless explicitly requested
- Follow existing patterns — check neighboring files before writing new code
- Use `shellutil.Quote()` for all shell argument escaping
- Evidence pipeline: classifyOutcome → extractFindings → EvaluateTool → RecordVerifiedFinding
- Human-in-the-Loop: Dangerous tools in `longRunningTools` map or explicitly gated
- All new tools registered in `registerBuiltins()` in tools.go
- Tests use `go test ./internal/... -v` with race detection

## Review Focus

1. **Multi-agent context leakage** — agents must not share mutable state; verify isolation with concurrent stress tests
2. **Exploit chain verification** — each link must have evidence before the next triggers; test with broken chains
3. **Report data integrity** — findings must trace to verified tool output; test with hallucinated claims
4. **AD/K8s/Cloud scope boundaries** — tools must respect scope gates; test cross-scope attempts
5. **Tripwire persistence** — monitors must survive restarts; test with process kill and recovery

---

### Task 1: Multi-Agent Orchestration Core

**Files:**
- Create: `internal/agent/multiorch/orchestrator.go`
- Create: `internal/agent/multiorch/agent_types.go`
- Create: `internal/agent/multiorch/agent.go`
- Create: `internal/agent/multiorch/state.go`
- Create: `internal/agent/multiorch/registry.go`
- Create: `internal/agent/multiorch/events.go`
- Modify: `internal/agent/orchestrator.go:580-610` (inject MultiOrchestrator)
- Test: `internal/agent/multiorch/orchestrator_test.go`

**Interfaces:**
- Consumes: `*ToolRegistry`, `*Provider`, `*memory.Graph`, `*SubagentManager`
- Produces: `MultiOrchestrator` with `ExecuteMission(ctx, MissionSpec, chan Event) error`, agent registration via `RegisterAgentType(name string, factory AgentFactory)`

- [ ] **Step 1: Write the failing test**

```go
func TestMultiOrchestrator_SpawnsSpecializedAgents(t *testing.T) {
    orch := NewMultiOrchestrator(provider, tools, graph, subagents)
    orch.RegisterAgentType("recon", NewReconAgent)
    orch.RegisterAgentType("exploit", NewExploitAgent)
    orch.RegisterAgentType("ad", NewADAgent)
    
    mission := MissionSpec{
        Objective: "Full internal pentest of 10.0.0.0/24",
        Scope:     []string{"10.0.0.0/24"},
        Phases:    []string{"recon", "exploit", "postexploit", "ad"},
    }
    events := make(chan Event, 100)
    err := orch.ExecuteMission(ctx, mission, events)
    assert.NoError(t, err)
    // Verify agents spawned in sequence with proper handoff
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./internal/agent/multiorch/... -v -run TestMultiOrchestrator_SpawnsSpecializedAgents`
Expected: FAIL - package doesn't exist

- [ ] **Step 3: Implement MultiOrchestrator in `internal/agent/multiorch/orchestrator.go`**

```go
type AgentFactory func(ctx context.Context, cfg AgentConfig) Agent
type Agent interface {
    Name() string
    Execute(ctx context.Context, input AgentInput, emit EmitFunc) (AgentOutput, error)
    CanHandle(phase string) bool
}

type MultiOrchestrator struct {
    provider   *Provider
    tools      *ToolRegistry
    graph      *memory.Graph
    subagents  *SubagentManager
    agents     map[string]AgentFactory
    stateMu    sync.Mutex
    state      *MissionState
}

func (m *MultiOrchestrator) ExecuteMission(ctx context.Context, spec MissionSpec, events chan Event) error {
    m.state = NewMissionState(spec)
    for _, phase := range spec.Phases {
        agent := m.selectAgentForPhase(phase)
        input := m.buildAgentInput(phase)
        output, err := agent.Execute(ctx, input, func(e Event) { events <- e })
        if err != nil { return err }
        m.state.RecordPhaseOutput(phase, output)
        m.graph.Merge(output.GraphDelta)
    }
    return nil
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `go test ./internal/agent/multiorch/... -v -run TestMultiOrchestrator_SpawnsSpecializedAgents`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add internal/agent/multiorch/ internal/agent/orchestrator.go
git commit -m "feat: add multi-agent orchestration core with phase-based agent chaining"
```

---

### Task 2: Specialized Agent Implementations

**Files:**
- Create: `internal/agent/multiorch/agents/recon_agent.go`
- Create: `internal/agent/multiorch/agents/exploit_agent.go`
- Create: `internal/agent/multiorch/agents/postexploit_agent.go`
- Create: `internal/agent/multiorch/agents/ad_agent.go`
- Create: `internal/agent/multiorch/agents/cloud_agent.go`
- Create: `internal/agent/multiorch/agents/k8s_agent.go`
- Test: `internal/agent/multiorch/agents/agents_test.go`

**Interfaces:**
- Consumes: `AgentConfig` with tool registry, graph, scope
- Produces: `AgentOutput` with findings, graph delta, next-phase recommendations

- [ ] **Step 1: Write failing tests for each agent type**

```go
func TestReconAgent_DiscoversAssets(t *testing.T) {
    agent := NewReconAgent(AgentConfig{Tools: tools, Graph: graph, Scope: scope})
    input := AgentInput{Target: "10.0.0.0/24", Phase: "recon"}
    output, err := agent.Execute(ctx, input, nil)
    assert.NoError(t, err)
    assert.True(t, len(output.Findings) > 0)
    assert.True(t, output.GraphDelta.NodesAdded > 0)
}

func TestADAgent_EnumeratesDomain(t *testing.T) {
    agent := NewADAgent(AgentConfig{Tools: tools, Graph: graph})
    input := AgentInput{Target: "corp.local", Phase: "ad", Credentials: creds}
    output, err := agent.Execute(ctx, input, nil)
    assert.NoError(t, err)
    // Verify BloodHound, Kerberoast, DCSync attempted
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test ./internal/agent/multiorch/agents/... -v`
Expected: FAIL - files don't exist

- [ ] **Step 3: Implement each agent**

**ReconAgent**: Uses `run_nmap`, `run_subfinder`, `run_httpx`, `osint_*`, `profile_target` in parallel via SubagentManager. Outputs asset graph.

**ExploitAgent**: Takes recon output, matches CVEs via `lookup_cve`, runs `run_exploit`, `run_ad_template`, `auth_bypass_scan`, `fuzz_endpoint`. Chains exploits.

**ADAgent**: Runs `ad_bloodhound_collect`, `ad_kerberoast`, `ad_asreproast`, `ad_dcsync`, `ad_pass_the_hash`, `ad_dump_lsass`. Builds AD attack graph.

**CloudAgent**: Runs `aws_enum_iam`, `aws_escalate_privs`, `aws_dump_s3`, plus Azure/GCP equivalents.

**K8sAgent**: Runs kubectl enumeration, RBAC analysis, container escape checks, admission controller bypass.

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test ./internal/agent/multiorch/agents/... -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add internal/agent/multiorch/agents/
git commit -m "feat: add specialized agents for recon, exploit, postexploit, AD, cloud, k8s"
```

---

### Task 3: Exploit Chain Engine

**Files:**
- Create: `internal/agent/chain/engine.go`
- Create: `internal/agent/chain/cve_matcher.go`
- Create: `internal/agent/chain/exploit_selector.go`
- Create: `internal/agent/chain/zero_day_synthesizer.go`
- Create: `internal/agent/chain/verifier.go`
- Modify: `internal/agent/tools.go` (register chain tools)
- Test: `internal/agent/chain/engine_test.go`

**Interfaces:**
- Consumes: `*intel.CVEDatabase`, `*memory.Graph`, `*ToolRegistry`, `*Provider`
- Produces: `ExploitChain` with verified steps, `ZeroDayCandidate` with PoC code

- [ ] **Step 1: Write failing tests**

```go
func TestExploitChainEngine_LinksCVEsToExploits(t *testing.T) {
    engine := NewExploitChainEngine(cveDB, graph, tools, provider)
    chain, err := engine.BuildChain(ctx, "Apache 2.4.49", graphSnapshot)
    assert.NoError(t, err)
    assert.True(t, len(chain.Steps) > 0)
    // Each step must have verified evidence
    for _, step := range chain.Steps {
        assert.True(t, step.Verified)
    }
}

func TestZeroDaySynthesizer_GeneratesPoC(t *testing.T) {
    synth := NewZeroDaySynthesizer(provider, sandbox)
    candidate := synth.Synthesize(ctx, "CVE-2024-XXXX", vulnerableCode)
    assert.NotNil(t, candidate.PoC)
    assert.True(t, candidate.CompileCheck)
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test ./internal/agent/chain/... -v`
Expected: FAIL

- [ ] **Step 3: Implement chain engine**

```go
type ExploitChainEngine struct {
    cveDB       *intel.CVEDatabase
    graph       *memory.Graph
    tools       *ToolRegistry
    provider    *Provider
    selector    *ExploitSelector
    synthesizer *ZeroDaySynthesizer
    verifier    *ChainVerifier
}

func (e *ExploitChainEngine) BuildChain(ctx context.Context, target string, graphSnapshot string) (*ExploitChain, error) {
    // 1. Match CVEs to discovered services/versions in graph
    cves := e.cveDB.Match(graphSnapshot)
    // 2. Select exploit templates for each CVE
    exploits := e.selector.Select(cves)
    // 3. Order by exploitability (CVSS, exploit availability, prerequisites met)
    ordered := e.orderByExploitability(exploits, graphSnapshot)
    // 4. Verify each step has evidence before allowing next
    chain := &ExploitChain{Steps: ordered}
    for i, step := range chain.Steps {
        if i > 0 && !chain.Steps[i-1].Verified {
            step.Blocked = true
            step.Reason = "prerequisite not verified"
        }
    }
    return chain, nil
}
```

**ZeroDaySynthesizer**: Uses LLM to analyze patch diffs (`fetch_patch`), identify root cause, generate PoC, test in sandbox.

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test ./internal/agent/chain/... -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add internal/agent/chain/ internal/agent/tools.go
git commit -m "feat: add exploit chain engine with CVE matching, exploit selection, zero-day synthesis"
```

---

### Task 4: Professional Report Generator

**Files:**
- Create: `internal/report/generator.go`
- Create: `internal/report/templates/executive.tmpl`
- Create: `internal/report/templates/technical.tmpl`
- Create: `internal/report/templates/compliance.tmpl`
- Create: `internal/report/templates/remediation.tmpl`
- Create: `internal/report/evidence.go`
- Create: `internal/report/exporters.go` (PDF, HTML, JSON, SARIF, Word)
- Modify: `internal/core/report.go` (integrate new generator)
- Test: `internal/report/generator_test.go`

**Interfaces:**
- Consumes: `*memory.Graph`, `*memory.LootDB`, `*memory.ActionJournal`, `MissionSpec`
- Produces: `Report` with multiple views, exportable to PDF/HTML/JSON/SARIF/Word

- [ ] **Step 1: Write failing tests**

```go
func TestReportGenerator_ProducesExecutiveSummary(t *testing.T) {
    gen := NewReportGenerator(graph, loot, journal)
    report := gen.Generate(ctx, missionSpec)
    assert.Contains(t, report.ExecutiveSummary, "risk score")
    assert.Contains(t, report.ExecutiveSummary, "critical findings")
}

func TestReportGenerator_TracesFindingsToEvidence(t *testing.T) {
    report := gen.Generate(ctx, missionSpec)
    for _, finding := range report.TechnicalFindings {
        assert.NotEmpty(t, finding.EvidenceRefs)
        assert.True(t, finding.Verified)
    }
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test ./internal/report/... -v`
Expected: FAIL

- [ ] **Step 3: Implement report generator with templates**

```go
type Report struct {
    Metadata       ReportMetadata
    ExecutiveSummary string
    TechnicalFindings []TechnicalFinding
    ComplianceMapping map[string][]ComplianceRef
    RemediationPlan  []RemediationStep
    EvidenceAppendix []EvidenceRef
    AttackChain      []AttackStep
}

func (g *ReportGenerator) Generate(ctx context.Context, spec MissionSpec) *Report {
    findings := g.loot.GetAllVerified()
    graphSnapshot := g.graph.Snapshot()
    journal := g.journal.GetAll()
    
    return &Report{
        Metadata: g.buildMetadata(spec),
        ExecutiveSummary: g.renderTemplate("executive", findings),
        TechnicalFindings: g.buildTechnicalFindings(findings),
        ComplianceMapping: g.mapToFrameworks(findings),
        RemediationPlan: g.buildRemediation(findings),
        EvidenceAppendix: g.buildEvidenceAppendix(journal),
        AttackChain: g.buildAttackChain(graphSnapshot),
    }
}
```

**Templates**: Executive (risk score, business impact, top 5 findings), Technical (full evidence, reproduction steps, CVSS), Compliance (NIST, ISO27001, PCI-DSS, SOC2 mappings), Remediation (prioritized, effort estimates, code/config fixes).

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test ./internal/report/... -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add internal/report/ internal/core/report.go
git commit -m "feat: add professional report generator with executive/technical/compliance/remediation views"
```

---

### Task 5: Tripwires & Insights System (NodeZero Tripwires/Insights Equivalent)

**Files:**
- Create: `internal/tripwire/manager.go`
- Create: `internal/tripwire/detector.go`
- Create: `internal/tripwire/notifier.go`
- Create: `internal/tripwire/persistence.go`
- Create: `internal/insights/engine.go`
- Create: `internal/insights/analyzer.go`
- Create: `internal/insights/trend.go`
- Test: `internal/tripwire/manager_test.go`, `internal/insights/engine_test.go`

**Interfaces:**
- Consumes: `*memory.Graph`, `*memory.LootDB`, `*config.Manager`, notification channels (email, Slack, webhook)
- Produces: Persistent tripwires, real-time alerts, trend analysis, attack path predictions

- [ ] **Step 1: Write failing tests**

```go
func TestTripwireManager_DetectsNewAsset(t *testing.T) {
    mgr := NewTripwireManager(graph, loot, notifier)
    mgr.AddTripwire(Tripwire{Type: "new_asset", Scope: "10.0.0.0/24"})
    // Simulate new asset discovered
    graph.AddNode(&Node{ID: "new-host", Label: "Asset", Properties: map[string]string{"ip": "10.0.0.50"}})
    alerts := mgr.Check(ctx)
    assert.Len(t, alerts, 1)
    assert.Equal(t, "new_asset", alerts[0].Type)
}

func TestInsightsEngine_PredictsAttackPaths(t *testing.T) {
    eng := NewInsightsEngine(graph, cveDB)
    paths := eng.PredictAttackPaths(ctx, "10.0.0.50")
    assert.True(t, len(paths) > 0)
    // Each path should be: asset -> vuln -> exploit -> credential -> lateral -> target
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test ./internal/tripwire/... ./internal/insights/... -v`
Expected: FAIL

- [ ] **Step 3: Implement Tripwire Manager and Insights Engine**

**TripwireManager**: Persistent monitors for (new assets, new vulns, credential changes, config drift, new attack paths). Stores state in SQLite, survives restarts.

**InsightsEngine**: Graph analytics — attack path enumeration, blast radius calculation, crown jewel identification, MITRE ATT&CK coverage gaps, risk trending.

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test ./internal/tripwire/... ./internal/insights/... -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add internal/tripwire/ internal/insights/
git commit -m "feat: add tripwires (continuous monitoring) and insights (attack path prediction, risk trending)"
```

---

### Task 6: AD Password Audit & Phishing Impact Testing

**Files:**
- Create: `internal/redteam/ad/password_audit.go`
- Create: `internal/redteam/ad/phishing.go`
- Create: `internal/redteam/social/campaign.go`
- Modify: `internal/redteam/exploitation/ad.go` (extend templates)
- Test: `internal/redteam/ad/password_audit_test.go`, `internal/redteam/social/campaign_test.go`

**Interfaces:**
- Consumes: AD credentials (hashes, passwords), target domain, email lists
- Produces: Password audit report (weak, reused, breached), phishing campaign results (clicked, compromised, MFA bypass)

- [ ] **Step 1: Write failing tests**

```go
func TestADPasswordAudit_CracksWeakPasswords(t *testing.T) {
    audit := NewADPasswordAudit(sandbox)
    results := audit.Run(ctx, ADAuditConfig{
        Domain: "corp.local",
        DCIP:   "10.0.0.10",
        Hashes: []string{"user1:hash1", "user2:hash2"},
        Wordlist: "/usr/share/wordlists/rockyou.txt",
    })
    assert.True(t, len(results.Cracked) > 0)
    assert.True(t, len(results.Reused) > 0) // Cross-referenced
}

func TestPhishingCampaign_TracksClicksAndCreds(t *testing.T) {
    camp := NewPhishingCampaign(sandbox, smtp)
    result := camp.Execute(ctx, PhishConfig{
        TargetEmails: []string{"user@corp.local"},
        Template:     "o365",
        Domain:       "evil-corp.com",
    })
    assert.NotNil(t, result.Clicked)
    assert.NotNil(t, result.CredentialsHarvested)
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test ./internal/redteam/ad/... ./internal/redteam/social/... -v`
Expected: FAIL

- [ ] **Step 3: Implement**

**ADPasswordAudit**: Uses Hashcat/John in sandbox, checks against breached databases (HIBP API), identifies password reuse across accounts, Kerberoastable accounts, AS-REP roastable accounts.

**PhishingCampaign**: Evilginx2 integration for MFA bypass, click tracking, credential harvesting, session cookie capture, reporting with timeline.

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test ./internal/redteam/ad/... ./internal/redteam/social/... -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add internal/redteam/ad/ internal/redteam/social/
git commit -m "feat: add AD password audit and phishing impact testing with MFA bypass"
```

---

### Task 7: Rapid Response / Continuous Pentesting Mode

**Files:**
- Create: `internal/agent/rapid/manager.go`
- Create: `internal/agent/rapid/scheduler.go`
- Create: `internal/agent/rapid/delta.go`
- Modify: `internal/agent/orchestrator.go` (add rapid mode entry point)
- Test: `internal/agent/rapid/manager_test.go`

**Interfaces:**
- Consumes: `MissionSpec`, schedule config, change detection (git, asset inventory, CVE feeds)
- Produces: Delta reports, re-test results, regression alerts

- [ ] **Step 1: Write failing tests**

```go
func TestRapidManager_RunsOnSchedule(t *testing.T) {
    mgr := NewRapidManager(orchestrator, graph, cveFeeds)
    mgr.Schedule(ScheduleConfig{Interval: 24*time.Hour, TriggerOnCVE: true})
    // Simulate CVE feed update
    cveFeeds.Publish(CVE{ID: "CVE-2024-NEW", Product: "nginx"})
    results := mgr.GetLatestResults()
    assert.True(t, results.ReTested)
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test ./internal/agent/rapid/... -v`
Expected: FAIL

- [ ] **Step 3: Implement rapid response**

- Scheduled re-runs (daily/weekly)
- Trigger on CVE feed updates (CISA KEV, vendor advisories)
- Delta reporting: what changed since last run
- Regression detection: previously fixed vulns re-appeared

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test ./internal/agent/rapid/... -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add internal/agent/rapid/ internal/agent/orchestrator.go
git commit -m "feat: add rapid response / continuous pentesting mode with CVE-triggered re-testing"
```

---

### Task 8: Integration & End-to-End Tests

**Files:**
- Create: `internal/integration/mission_test.go`
- Create: `testdata/missions/internal_pentest.yaml`
- Create: `testdata/missions/external_pentest.yaml`
- Create: `testdata/missions/cloud_pentest.yaml`
- Create: `testdata/missions/k8s_pentest.yaml`
- Create: `testdata/missions/ad_pentest.yaml`

- [ ] **Step 1: Write integration tests for each mission type**

```go
func TestFullInternalPentest(t *testing.T) {
    orch := NewOrchestratorWithMultiAgent(provider, tools, graph, ...)
    mission := loadMission("testdata/missions/internal_pentest.yaml")
    events := make(chan Event, 1000)
    err := orch.ExecuteMission(ctx, mission, events)
    assert.NoError(t, err)
    // Verify all phases completed with findings
    report := generator.Generate(ctx, mission)
    assert.True(t, len(report.TechnicalFindings) > 0)
}

func TestADPentest_DomainCompromise(t *testing.T) {
    // Full AD kill chain: enum -> kerberoast -> dcsync -> domain admin
}
```

- [ ] **Step 2: Run all tests**

Run: `go test ./internal/... -v -race`
Expected: PASS

- [ ] **Step 3: Commit**

```bash
git add internal/integration/ testdata/
git commit -m "test: add end-to-end integration tests for all pentest mission types"
```

---

### Task 9: Documentation & Examples

**Files:**
- Create: `docs/ARCHITECTURE.md` (updated)
- Create: `docs/MULTI_AGENT.md`
- Create: `docs/EXPLOIT_CHAINS.md`
- Create: `docs/REPORTING.md`
- Create: `docs/TRIPWIRES_INSIGHTS.md`
- Create: `examples/missions/internal.yaml`
- Create: `examples/missions/external.yaml`
- Create: `examples/missions/ad.yaml`
- Create: `examples/missions/cloud.yaml`
- Create: `examples/missions/k8s.yaml`

- [ ] **Step 1: Write documentation**

- [ ] **Step 2: Commit**

```bash
git add docs/ examples/
git commit -m "docs: add architecture, multi-agent, exploit chains, reporting, tripwires guides"
```