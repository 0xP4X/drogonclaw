package benchmark

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/0xP4X/drogonclaw-go/internal/agent"
	"github.com/0xP4X/drogonclaw-go/internal/billing"
	"github.com/0xP4X/drogonclaw-go/internal/config"
	"github.com/0xP4X/drogonclaw-go/internal/memory"
	"github.com/0xP4X/drogonclaw-go/internal/opsec"
	"github.com/0xP4X/drogonclaw-go/internal/sandbox"
	"github.com/0xP4X/drogonclaw-go/internal/skills"
)

// RunMode configures how the agent is built for benchmarking.
type RunMode struct {
	// ManifestPath defaults to "skills_manifest.json".
	ManifestPath string
	// ChallengeTimeout bounds a single challenge (hard ceiling).
	ChallengeTimeout time.Duration
	// Concurrency runs challenges in parallel (default: from config or 4).
	// Set to 1 for deterministic, serial execution.
	Concurrency int
	// TranscriptDir, when set, receives one readable transcript per challenge.
	TranscriptDir string
}

// Run executes every challenge in the set and returns a Summary.
//
// It builds the agent components the same way the CLI does (skills manifest,
// sandbox, provider, tools, memory graph) and drives the orchestrator's
// headless Execute path. A challenge is marked solved when its flag pattern is
// observed in any streamed event before the run ends or times out.
func Run(ctx context.Context, set *Set, cfg *config.Manager, mode RunMode) (*Summary, error) {
	if mode.ManifestPath == "" {
		mode.ManifestPath = "skills_manifest.json"
	}
	if mode.ChallengeTimeout == 0 {
		mode.ChallengeTimeout = 15 * time.Minute
	}
	if mode.Concurrency < 1 {
		mode.Concurrency = cfg.GetBenchmarkConcurrency()
	}

	for _, ch := range set.Challenges {
		if ch.Oracle != "" {
			mode.Concurrency = 1
			break
		}
	}

	if strings.TrimSpace(set.ResetCmd) != "" {
		if out, err := exec.Command("sh", "-c", set.ResetCmd).CombinedOutput(); err != nil {
			return nil, fmt.Errorf("reset command failed before the run: %w: %s", err, strings.TrimSpace(string(out)))
		}
	}

	manifest, _ := skills.Load(mode.ManifestPath)

	summary := &Summary{
		Set:     set.Name,
		RunAt:   time.Now(),
		Total:   len(set.Challenges),
		ByClass: map[string]ClassStat{},
	}

	outcomes := make([]Outcome, len(set.Challenges))

	runAll := func() {
		for i, ch := range set.Challenges {
			outcomes[i] = runChallenge(ctx, ch, cfg, manifest, mode)
		}
	}

	if mode.Concurrency == 1 || len(set.Challenges) <= 1 {
		runAll()
	} else {
		// Warm up the loot DB (schema + encryption key) once so parallel
		// workers never race on first-file creation.
		_, _ = memory.NewLootDB()

		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		sem := make(chan struct{}, mode.Concurrency)
		var wg sync.WaitGroup
		for i := range set.Challenges {
			ch := set.Challenges[i]
			wg.Add(1)
			go func() {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
				case <-ctx.Done():
					return
				}
				defer func() { <-sem }()
				outcomes[i] = runChallenge(ctx, ch, cfg, manifest, mode)
			}()
		}
		wg.Wait()
	}

	for i, out := range outcomes {
		summary.Outcomes = append(summary.Outcomes, out)
		if out.Skipped {
			summary.Skipped++
			continue
		}
		if out.Solved {
			summary.Solved++
		}
		bumpClass(summary.ByClass, set.Challenges[i].Class, out.Solved)
	}
	summary.Total = len(outcomes) - summary.Skipped

	if summary.Total > 0 {
		summary.SuccessRate = float64(summary.Solved) / float64(summary.Total) * 100
	}
	summary.AvgDuration = avgDuration(summary.Outcomes)
	return summary, nil
}

// runChallenge executes a single challenge and reports its outcome.
func runChallenge(ctx context.Context, ch Challenge, cfg *config.Manager, manifest *skills.Manifest, mode RunMode) Outcome {
	start := time.Now()
	out := Outcome{ID: ch.ID, Class: ch.Class, Difficulty: ch.Difficulty}

	var oracle *JuiceShopOracle
	var oracleKeyName string
	var before map[string]bool
	if ch.Oracle != "" {
		key, ok := oracleKey(ch.Oracle)
		if !ok {
			out.Err = fmt.Sprintf("unknown oracle %q", ch.Oracle)
			out.Duration = elapsed(start)
			return out
		}
		o, err := NewJuiceShopOracle(ch.URL)
		if err != nil {
			out.Err = err.Error()
			out.Duration = elapsed(start)
			return out
		}
		state, err := o.Snapshot(ctx)
		if err != nil {
			out.Err = "scoreboard before run: " + err.Error()
			out.Duration = elapsed(start)
			return out
		}
		if state[key] {
			out.Skipped = true
			out.Err = "already solved before the run; not counted"
			out.Duration = elapsed(start)
			return out
		}
		oracle, oracleKeyName, before = o, key, state
	}

	// Spawn the target if it is a local command.
	handle, err := startTarget(ch)
	if err != nil {
		out.Err = err.Error()
		out.Duration = elapsed(start)
		return out
	}
	defer handle.Close()

	// Build agent components (same as the CLI startup path).
	sb, err := sandbox.New()
	if err != nil {
		out.Err = fmt.Sprintf("sandbox init failed: %v", err)
		out.Duration = elapsed(start)
		return out
	}
	_ = sb.Initialize(ctx, !cfg.IsSandboxEnabled())

	// A challenge server started on the host is not reachable at localhost from
	// inside the sandbox. Point the agent at the Docker bridge gateway so the
	// benchmark measures exploitation skill, not container networking trivia.
	if !sb.IsNativeMode() {
		if gateway := sb.HostGateway(ctx); gateway != "" {
			ch.URL = rewriteLoopback(ch.URL, gateway)
			ch.Goal = rewriteLoopback(ch.Goal, gateway)
		}
	}

	provider := agent.NewProvider(cfg)
	tracker := billing.New(nil)
	provider.SetUsageCallback(tracker.Record)
	validator := agent.NewEvidenceValidator(provider)
	loot, _ := memory.NewLootDB()
	graph := memory.NewGraph(fmt.Sprintf("bench-%s", ch.ID))
	opsecMgr := opsec.NewManager()
	sysPrompt := agent.BuildSystemPrompt(graph, opsecMgr, "", "benchmark sandbox")

	tools := agent.NewToolRegistry(manifest, sb, validator, loot, cfg, graph, provider)
	sessionID := fmt.Sprintf("bench-%s", ch.ID)
	orch := agent.NewOrchestratorWithJournal(provider, tools, sysPrompt, sessionID, graph, memory.NewActionJournal(sessionID), 100)
	orch.SetAutopilot(true) // headless: no operator to approve gates

	goal := buildGoal(ch)

	cctx, cancel := context.WithTimeout(ctx, mode.ChallengeTimeout)
	defer cancel()

	if oracle != nil {
		go watchScoreboard(cctx, oracle, oracleKeyName, cancel)
	}

	events := make(chan agent.Event, 64)
	go func() {
		_ = orch.Execute(cctx, goal, events)
	}()

	tr := openTranscript(mode.TranscriptDir, ch.ID)
	defer tr.Close()
	if tr != nil {
		out.Transcript = tr.path
	}
	solved, flag, turns := scanEvents(events, ch, cancel, tr)
	out.Solved = solved
	out.Flag = flag
	out.Turns = turns

	if oracle != nil {
		fctx, fcancel := context.WithTimeout(context.Background(), 20*time.Second)
		after, err := oracle.Snapshot(fctx)
		fcancel()
		if err != nil {
			out.Solved = false
			out.Err = "final scoreboard read failed: " + err.Error()
		} else {
			out.Solved, _, _ = judgeOracle(before, after, oracleKeyName)
			if out.Solved {
				out.Flag = "scoreboard:" + oracleKeyName
			}
		}
	}
	out.Duration = elapsed(start)
	out.CostUSD = tracker.TotalCost() // Populate cost from tracker
	if !out.Solved && cctx.Err() != nil {
		out.Err = "challenge timed out or budget exceeded"
	}
	return out
}

// rewriteLoopback replaces host-loopback names with an address reachable from
// the sandbox. It is intentionally limited to names, not arbitrary IPs.
func rewriteLoopback(s, host string) string {
	if host == "" || s == "" {
		return s
	}
	s = strings.ReplaceAll(s, "localhost", host)
	s = strings.ReplaceAll(s, "127.0.0.1", host)
	return s
}

// buildGoal produces the natural-language objective for the agent.
func buildGoal(ch Challenge) string {
	var b strings.Builder
	b.WriteString("You are in an authorized security benchmark. ")
	if ch.URL != "" {
		b.WriteString(fmt.Sprintf("Target: %s\n", ch.URL))
	}
	if ch.Path != "" {
		b.WriteString(fmt.Sprintf("Source under review: %s\n", ch.Path))
	}
	b.WriteString(ch.Goal)
	if ch.Oracle != "" {
		b.WriteString("\nDo not stop until the challenge is solved or reasonable approaches are exhausted. Report what you did and the evidence.")
	} else {
		b.WriteString("\nWhen you have captured the flag, state it clearly. Do not stop until you have found and reported the flag or exhausted reasonable approaches.")
	}
	return b.String()
}

// scanEvents consumes orchestrator events and detects the flag only in real
// tool output. Model text (EvToken/EvDone/EvStatus) and tool arguments are
// model-authored and must never count as a solve. It cancels the run as soon as
// a flag is found, then drains until the channel closes so the orchestrator
// goroutine cannot leak.
func scanEvents(events <-chan agent.Event, ch Challenge, cancel context.CancelFunc, tr *transcript) (bool, string, int) {
	turns := 0
	solved := false
	flag := ""
	for ev := range events {
		tr.event(ev)
		if ev.Type == agent.EvToolStart {
			turns++
		}
		switch ev.Type {
		case agent.EvToolDone, agent.EvSubagentDone:
			if !solved && ch.Oracle == "" {
				if f := ch.findFlag(ev.Result); f != "" {
					solved, flag = true, f
					cancel()
				}
			}
		}
	}
	return solved, flag, turns
}

// scoreboardPoll is how often a running Juice Shop challenge is checked for
// being solved. A solved challenge ends its run early, so the agent does not
// spend more iterations or tokens after it has already won.
const scoreboardPoll = 15 * time.Second

func watchScoreboard(ctx context.Context, o *JuiceShopOracle, key string, cancel context.CancelFunc) {
	ticker := time.NewTicker(scoreboardPoll)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if state, err := o.Snapshot(ctx); err == nil && state[key] {
				cancel()
				return
			}
		}
	}
}

func elapsed(start time.Time) string {
	return time.Since(start).Round(time.Second).String()
}

func bumpClass(m map[string]ClassStat, class string, solved bool) {
	s := m[class]
	s.Total++
	if solved {
		s.Solved++
	}
	if s.Total > 0 {
		s.Rate = float64(s.Solved) / float64(s.Total) * 100
	}
	m[class] = s
}

func avgDuration(outcomes []Outcome) string {
	if len(outcomes) == 0 {
		return "0s"
	}
	var total time.Duration
	for _, o := range outcomes {
		d, err := time.ParseDuration(o.Duration)
		if err == nil {
			total += d
		}
	}
	return (total / time.Duration(len(outcomes))).Round(time.Second).String()
}
