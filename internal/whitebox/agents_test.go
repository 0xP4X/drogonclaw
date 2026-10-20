package whitebox

import (
	"context"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/0xP4X/drogonclaw-go/internal/agent"
)

func TestSinkClass(t *testing.T) {
	cases := []struct {
		name string
		blob string
		line string
		want string
	}{
		{"sql in line", "", "app.go:1 // SQL query", "injection"},
		{"sqli token", "", "app.go:2 sqli", "injection"},
		{"xss innerhtml", "", "app.js:3 innerHTML", "xss"},
		{"document write", "", "app.js:4 document.write(x)", "xss"},
		{"ssrf token", "", "app.go:5 ssrf", "ssrf"},
		{"gopher scheme", "", "app.go:6 gopher://example.test", "ssrf"},
		{"file scheme", "", "app.go:7 file:///etc/passwd", "ssrf"},
		{"deserialization", "", "app.go:8 deserialize", "injection"},
		{"pickle", "", "app.py:9 pickle.loads", "injection"},
		{"yaml load", "", "app.py:10 yaml.load", "injection"},
		{"secret", "", "config.go:11 secret", "authn"},
		{"api key", "", "config.go:12 api_key", "authn"},
		{"password", "", "config.go:13 password", "authn"},
		{"default", "", "main.go:14 println", "injection"},
		{"empty", "", "", "injection"},
		{"line wins over blob", "sql error in database", "app.js:3 innerHTML", "xss"},
		{"line keyword drives class", "xss payload echoed", "app.go:1 sql", "injection"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := sinkClass(tc.blob, tc.line); got != tc.want {
				t.Fatalf("sinkClass(%q, %q) = %q, want %q", tc.blob, tc.line, got, tc.want)
			}
		})
	}
}

func TestParseNucleiSkipsNonFindings(t *testing.T) {
	cases := []struct {
		name string
		out  string
	}{
		{"empty", ""},
		{"prose", "no findings here\nplain text"},
		{"no class", "[high] http://app.test/a"},
		{"url only", "https://app.test/h"},
		{"info marker", "[info] technology detected http://app.test/b"},
		{"metadata", "[NUCLEI — metadata] http://app.test/c"},
		{"scan complete", "scan complete for http://app.test/d"},
		{"no vulnerabilities", "no vulnerabilities found at http://app.test/e"},
		{"no matches", "no matches at http://app.test/f"},
		{"no results", "no results for http://app.test/g"},
		{"cve without url", "[CVE-2023-1234] [high] no location"},
		{"cve without url or class", "[CVE-2023-1234] [high]"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ids := 0
			id := func() string {
				ids++
				return "WB-T-" + strconv.Itoa(ids)
			}
			got := parseNuclei(tc.out, "https://target.test", id, "dast")
			if len(got) != 0 {
				t.Fatalf("parseNuclei(%q) returned %+v, want no findings", tc.out, got)
			}
			if ids != 0 {
				t.Fatalf("parseNuclei allocated %d ids for skipped lines", ids)
			}
		})
	}
}

func TestParseNucleiFindings(t *testing.T) {
	out := strings.Join([]string{
		"[critical] sqli http://app.test/a",
		"[CVE-2021-44228] [high] jwt http://app.test/b",
		"[CVE-2019-1111] [info] xss http://app.test/c",
		"[low] idor https://app.test/d",
		"http://app.test/e ssrf",
		"[medium] access-control https://app.test/f",
	}, "\n")
	target := "https://target.test"
	ids := 0
	id := func() string {
		ids++
		return "WB-T-" + strconv.Itoa(ids)
	}
	got := parseNuclei(out, target, id, "dast")
	if len(got) != 6 {
		t.Fatalf("parseNuclei returned %d findings, want 6: %+v", len(got), got)
	}
	wantIDs := []string{"WB-T-1", "WB-T-2", "WB-T-3", "WB-T-4", "WB-T-5", "WB-T-6"}
	wantClasses := []string{"injection", "authn", "xss", "authz", "ssrf", "authz"}
	wantSeverities := []Severity{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityMedium, SeverityMedium}
	wantTitles := []string{"Nuclei match", "CVE-2021-44228", "CVE-2019-1111", "Nuclei match", "Nuclei match", "Nuclei match"}
	wantLocations := []string{
		"http://app.test/a",
		"http://app.test/b",
		"http://app.test/c",
		"https://app.test/d",
		"http://app.test/e",
		"https://app.test/f",
	}
	wantEvidence := strings.Split(out, "\n")
	for i, f := range got {
		if f.ID != wantIDs[i] {
			t.Errorf("finding %d ID = %q, want %q", i, f.ID, wantIDs[i])
		}
		if f.Class != wantClasses[i] {
			t.Errorf("finding %d Class = %q, want %q", i, f.Class, wantClasses[i])
		}
		if f.Severity != wantSeverities[i] {
			t.Errorf("finding %d Severity = %q, want %q", i, f.Severity, wantSeverities[i])
		}
		if f.Title != wantTitles[i] {
			t.Errorf("finding %d Title = %q, want %q", i, f.Title, wantTitles[i])
		}
		if f.Location != wantLocations[i] {
			t.Errorf("finding %d Location = %q, want %q", i, f.Location, wantLocations[i])
		}
		if f.Evidence != wantEvidence[i] {
			t.Errorf("finding %d Evidence = %q, want %q", i, f.Evidence, wantEvidence[i])
		}
		if f.Target != target {
			t.Errorf("finding %d Target = %q, want %q", i, f.Target, target)
		}
		if f.Source != "dast" {
			t.Errorf("finding %d Source = %q, want dast", i, f.Source)
		}
		if f.Verified {
			t.Errorf("finding %d must be unverified", i)
		}
		if f.PoC != "nuclei -u "+target+" -silent" {
			t.Errorf("finding %d PoC = %q", i, f.PoC)
		}
	}
}

func TestParseNucleiTrimsEvidence(t *testing.T) {
	ids := 0
	id := func() string {
		ids++
		return "WB-T-" + strconv.Itoa(ids)
	}
	got := parseNuclei("   [high] xss https://x.test/p   ", "https://target.test", id, "recon")
	if len(got) != 1 {
		t.Fatalf("parseNuclei returned %d findings, want 1", len(got))
	}
	f := got[0]
	if f.Evidence != "[high] xss https://x.test/p" {
		t.Fatalf("Evidence = %q", f.Evidence)
	}
	if f.Location != "https://x.test/p" {
		t.Fatalf("Location = %q", f.Location)
	}
	if f.Source != "recon" {
		t.Fatalf("Source = %q, want recon", f.Source)
	}
}

func TestClassFromNuclei(t *testing.T) {
	cases := []struct {
		name string
		line string
		want string
	}{
		{"empty", "", ""},
		{"plain url", "https://a.test/x", ""},
		{"sqli", "template sqli", "injection"},
		{"sql injection", "sql-injection probe", "injection"},
		{"xss", "reflected xss", "xss"},
		{"ssrf", "ssrf callback", "ssrf"},
		{"jwt", "jwt none algorithm", "authn"},
		{"auth word", "auth bypass", "authn"},
		{"login", "login page exposed", "authn"},
		{"idor", "idor on /api", "authz"},
		{"access control", "broken access-control", "authz"},
		{"authz prefix", "authz issue", "authz"},
		{"authorization word", "broken authorization check", "authz"},
		{"precedence", "sqli and xss", "injection"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := classFromNuclei(tc.line); got != tc.want {
				t.Fatalf("classFromNuclei(%q) = %q, want %q", tc.line, got, tc.want)
			}
		})
	}
}

func TestFirstURL(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"empty", "", ""},
		{"no url", "no links here", ""},
		{"http url", "see http://a.test/x for details", "http://a.test/x"},
		{"https url", "see https://a.test/y", "https://a.test/y"},
		{"closing bracket", "see https://a.test/x] more", "https://a.test/x"},
		{"first wins", "http://a.test first https://b.test second", "http://a.test"},
		{"trailing comma", "https://a.test/x,", "https://a.test/x,"},
		{"uppercase scheme", "HTTP://A.TEST/x", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := firstURL(tc.in); got != tc.want {
				t.Fatalf("firstURL(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestSnippet(t *testing.T) {
	cases := []struct {
		name   string
		blob   string
		needle string
		want   string
	}{
		{"empty", "", "", ""},
		{"short miss", "hello", "zzz", "hello"},
		{"short hit", "abcdef", "cd", "abcdef"},
		{"empty needle long", strings.Repeat("y", 450), "", strings.Repeat("y", 400)},
		{"miss long", strings.Repeat("x", 450), "needle", strings.Repeat("x", 400)},
		{"miss exactly 400", strings.Repeat("q", 400), "needle", strings.Repeat("q", 400)},
		{"needle at start", "NEEDLE" + strings.Repeat("z", 300), "NEEDLE", "NEEDLE" + strings.Repeat("z", 194)},
		{"needle at end", strings.Repeat("a", 300) + "NEEDLE", "NEEDLE", strings.Repeat("a", 120) + "NEEDLE"},
		{"needle centered", strings.Repeat("a", 200) + "NEEDLE" + strings.Repeat("b", 300), "NEEDLE", strings.Repeat("a", 120) + "NEEDLE" + strings.Repeat("b", 194)},
		{"window beyond 400", strings.Repeat("q", 500) + "NEEDLE" + strings.Repeat("r", 10), "NEEDLE", strings.Repeat("q", 120) + "NEEDLE" + strings.Repeat("r", 10)},
		{"multibyte safe", strings.Repeat("é", 300), "", strings.Repeat("é", 200)},
		{"trims whitespace", "   \nNEEDLE\n   ", "NEEDLE", "NEEDLE"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := snippet(tc.blob, tc.needle); got != tc.want {
				t.Fatalf("snippet(...) = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestItoa(t *testing.T) {
	for _, n := range []int{0, 1, 9, 10, 99, 100, 12345, -1, -9, -10, -12345} {
		if got, want := itoa(n), strconv.Itoa(n); got != want {
			t.Fatalf("itoa(%d) = %q, want %q", n, got, want)
		}
	}
}

func TestPreReconWithoutToolSupport(t *testing.T) {
	calls := 0
	got := preRecon(context.Background(), &agent.ToolRegistry{}, "/definitely/missing", &calls)
	if len(got) != 0 {
		t.Fatalf("preRecon returned findings without tool support: %+v", got)
	}
	if calls != 1 {
		t.Fatalf("preRecon calls = %d, want 1", calls)
	}
}

func TestPreReconBuildsFindingFromSAST(t *testing.T) {
	repo := writeVulnerableRepo(t)
	tools := sastTestRegistry(t)
	calls := 0
	got := preRecon(context.Background(), tools, repo, &calls)
	if calls != 1 {
		t.Fatalf("preRecon calls = %d, want 1", calls)
	}
	if len(got) != 1 {
		t.Fatalf("preRecon returned %d findings, want 1: %+v", len(got), got)
	}
	f := got[0]
	location := filepath.Join(repo, "app.py") + ":2"
	if f.ID != "WB-SRC-1" {
		t.Errorf("ID = %q, want WB-SRC-1", f.ID)
	}
	if f.Title != "Source sink candidate: injection" {
		t.Errorf("Title = %q", f.Title)
	}
	if f.Class != "injection" {
		t.Errorf("Class = %q, want injection", f.Class)
	}
	if f.Severity != SeverityLow {
		t.Errorf("Severity = %q, want low", f.Severity)
	}
	if f.Target != repo {
		t.Errorf("Target = %q, want %q", f.Target, repo)
	}
	if f.Location != location {
		t.Errorf("Location = %q, want %q", f.Location, location)
	}
	if !strings.Contains(f.Evidence, "eval(request.GET") {
		t.Errorf("Evidence = %q", f.Evidence)
	}
	if f.PoC != "Review "+location+" for the flagged sink." {
		t.Errorf("PoC = %q", f.PoC)
	}
	if f.Verified {
		t.Error("SAST finding must be unverified")
	}
	if f.Source != "sast" {
		t.Errorf("Source = %q, want sast", f.Source)
	}
}

func TestReconWithoutToolSupport(t *testing.T) {
	calls := 0
	got := recon(context.Background(), &agent.ToolRegistry{}, "http://127.0.0.1:9", &calls)
	if len(got) != 0 {
		t.Fatalf("recon returned findings without tool support: %+v", got)
	}
	if calls != 5 {
		t.Fatalf("recon calls = %d, want 5", calls)
	}
}

func TestAnalysisAgentsWithoutToolSupport(t *testing.T) {
	cases := []struct {
		name      string
		run       func(*agent.ToolRegistry, string, *int) []Finding
		wantCalls int
	}{
		{"injection", func(tools *agent.ToolRegistry, url string, calls *int) []Finding {
			return agentInjection(context.Background(), tools, url, calls)
		}, 2},
		{"xss", func(tools *agent.ToolRegistry, url string, calls *int) []Finding {
			return agentXSS(context.Background(), tools, url, calls)
		}, 2},
		{"ssrf", func(tools *agent.ToolRegistry, url string, calls *int) []Finding {
			return agentSSRF(context.Background(), tools, url, calls)
		}, 1},
		{"authn", func(tools *agent.ToolRegistry, url string, calls *int) []Finding {
			return agentAuthN(context.Background(), tools, url, calls)
		}, 2},
		{"authz", func(tools *agent.ToolRegistry, url string, calls *int) []Finding {
			return agentAuthZ(context.Background(), tools, url, calls)
		}, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			got := tc.run(&agent.ToolRegistry{}, "http://127.0.0.1:9", &calls)
			if len(got) != 0 {
				t.Fatalf("%s returned findings without tool support: %+v", tc.name, got)
			}
			if calls != tc.wantCalls {
				t.Fatalf("%s calls = %d, want %d", tc.name, calls, tc.wantCalls)
			}
		})
	}
}

func TestVerifyFindingsWithoutToolSupport(t *testing.T) {
	in := []Finding{
		{ID: "xss-unverified", Class: "xss", Target: "http://127.0.0.1:9"},
		{ID: "inj-http", Class: "injection", Target: "http://127.0.0.1:9/api"},
		{ID: "inj-path", Class: "injection", Target: "/src/app.go"},
		{ID: "authz", Class: "authz", Target: "http://127.0.0.1:9/admin"},
		{ID: "xss-verified", Class: "xss", Target: "http://done.test", Verified: true, Evidence: "existing evidence", PoC: "existing poc"},
	}
	calls := 0
	got := verifyFindings(context.Background(), &agent.ToolRegistry{}, in, &calls)
	if calls != 2 {
		t.Fatalf("verifyFindings calls = %d, want 2", calls)
	}
	if len(got) != len(in) {
		t.Fatalf("verifyFindings returned %d findings, want %d", len(got), len(in))
	}
	for i := range got {
		if got[i].ID != in[i].ID {
			t.Errorf("finding %d ID = %q, want %q", i, got[i].ID, in[i].ID)
		}
		if got[i].Verified != in[i].Verified {
			t.Errorf("finding %d Verified = %v, want %v", i, got[i].Verified, in[i].Verified)
		}
	}
	if got[4].Evidence != "existing evidence" || got[4].PoC != "existing poc" {
		t.Fatalf("verified finding was mutated: %+v", got[4])
	}
}

func TestVerifyFindingsEmptyInput(t *testing.T) {
	calls := 0
	got := verifyFindings(context.Background(), &agent.ToolRegistry{}, nil, &calls)
	if got != nil {
		t.Fatalf("verifyFindings(nil) = %+v, want nil", got)
	}
	if calls != 0 {
		t.Fatalf("verifyFindings(nil) calls = %d, want 0", calls)
	}
}

func TestParseNucleiCVEOnlyAssignedUnknown(t *testing.T) {
	ids := 0
	id := func() string {
		ids++
		return "WB-T-" + strconv.Itoa(ids)
	}
	got := parseNuclei("[CVE-2023-1234] [high] http://app.test/i", "https://target.test", id, "dast")
	if len(got) != 1 {
		t.Fatalf("parseNuclei returned %d findings, want 1", len(got))
	}
	if got[0].Class != "unknown" {
		t.Fatalf("Class = %q, want unknown", got[0].Class)
	}
	if got[0].Title != "CVE-2023-1234" {
		t.Fatalf("Title = %q", got[0].Title)
	}
	if got[0].Severity != SeverityHigh {
		t.Fatalf("Severity = %q, want high", got[0].Severity)
	}
}
