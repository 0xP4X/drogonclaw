package agent

import "testing"

func TestIsDeferralAnswerMatchesPendingToolClaims(t *testing.T) {
	deferrals := []string{
		"Tools are still running — the calls were just dispatched. Waiting on stdout from all four. I'll report findings verbatim once they return.",
		"All four tool calls were just dispatched; awaiting stdout.",
		"The scans are in progress; I will report back shortly.",
		"Waiting for results from the subagents.",
	}
	for _, s := range deferrals {
		if !isDeferralAnswer(s) {
			t.Errorf("isDeferralAnswer(%q) = false, want true", s)
		}
	}
	if isDeferralAnswer("Open ports: 22/tcp ssh, 80/tcp http. The admin panel is exposed.") {
		t.Error("a completed finding must not be treated as a deferral")
	}
}
