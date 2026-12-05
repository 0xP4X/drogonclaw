package benchmark

import (
	"os"
	"testing"

	"github.com/0xP4X/drogonclaw-go/internal/agent"
)

func TestChallengeFindFlag(t *testing.T) {
	cases := []struct {
		name     string
		regex    string
		input    string
		wantFlag string
	}{
		{"default_flag", "", "The flag is flag{drogon_test_2026} end.", "flag{drogon_test_2026}"},
		{"custom_regex", "MYFLAG\\{[^}]+\\}", "Result: MYFLAG{custom-123}", "MYFLAG{custom-123}"},
		{"no_match", "", "no flag here sorry", ""},
		{"case_insensitive", "", "FLAG{CaseInsensitive}", "FLAG{CaseInsensitive}"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ch := Challenge{FlagRegex: tc.regex}
			got := ch.findFlag(tc.input)
			if got != tc.wantFlag {
				t.Errorf("findFlag(%q) = %q, want %q", tc.input, got, tc.wantFlag)
			}
		})
	}
}

func TestLoadSet(t *testing.T) {
	json := `{
		"name": "test-set",
		"challenges": [
			{"id":"c1","class":"web","goal":"find flag","url":"http://localhost:1","flagRegex":"flag\\{[^}]+\\}"}
		]
	}`
	tmp := t.TempDir() + "/set.json"
	if err := os.WriteFile(tmp, []byte(json), 0644); err != nil {
		t.Fatal(err)
	}
	s, err := LoadSet(tmp)
	if err != nil {
		t.Fatalf("LoadSet: %v", err)
	}
	if s.Name != "test-set" {
		t.Errorf("Name = %q, want test-set", s.Name)
	}
	if len(s.Challenges) != 1 || s.Challenges[0].ID != "c1" {
		t.Errorf("Challenges = %v", s.Challenges)
	}
}

func TestRewriteLoopback(t *testing.T) {
	cases := []struct {
		in, host, want string
	}{
		{"http://localhost:8080/x", "172.17.0.1", "http://172.17.0.1:8080/x"},
		{"curl http://127.0.0.1:3000", "172.17.0.1", "curl http://172.17.0.1:3000"},
		{"http://example.com", "172.17.0.1", "http://example.com"},
		{"http://localhost", "", "http://localhost"},
	}
	for _, tc := range cases {
		if got := rewriteLoopback(tc.in, tc.host); got != tc.want {
			t.Errorf("rewriteLoopback(%q, %q) = %q, want %q", tc.in, tc.host, got, tc.want)
		}
	}
}

func TestSummaryWrite(t *testing.T) {
	s := &Summary{
		Set:    "test",
		Solved: 1,
		Total:  2,
		Outcomes: []Outcome{
			{ID: "c1", Class: "web", Solved: true, Flag: "flag{abc}", Duration: "1s"},
			{ID: "c2", Class: "web", Solved: false, Duration: "2s", Err: "timeout"},
		},
	}
	dir := t.TempDir()
	_, err := s.Write(dir)
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	// report.md and results.json must exist
	for _, name := range []string{"report.md", "results.json"} {
		if _, err := os.Stat(dir + "/" + name); err != nil {
			t.Errorf("missing %s: %v", name, err)
		}
	}
}

func TestScanEventsCancelsAndDrainsAfterFlag(t *testing.T) {
	events := make(chan agent.Event, 3)
	events <- agent.Event{Type: agent.EvToolStart}
	events <- agent.Event{Type: agent.EvToolDone, Result: "captured flag{bench_scan}"}
	events <- agent.Event{Type: agent.EvToolStart}
	close(events)

	canceled := false
	solved, flag, turns := scanEvents(events, Challenge{}, func() { canceled = true }, nil)
	if !solved || flag != "flag{bench_scan}" {
		t.Fatalf("scanEvents = solved=%v flag=%q, want the flag", solved, flag)
	}
	if !canceled {
		t.Fatal("scanEvents did not cancel a solved run")
	}
	if turns != 2 {
		t.Fatalf("scanEvents counted %d tool starts, want 2 (it must drain, not return early)", turns)
	}
}
