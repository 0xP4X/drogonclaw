package config

import "testing"

func TestAnthropicBaseURLAlwaysEndsInV1(t *testing.T) {
	for _, tc := range []struct{ env, want string }{
		{"", "https://api.anthropic.com/v1"},
		{"https://api.anthropic.com", "https://api.anthropic.com/v1"},
		{"https://api.anthropic.com/", "https://api.anthropic.com/v1"},
		{"https://api.anthropic.com/v1", "https://api.anthropic.com/v1"},
	} {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("AI_PROVIDER", "anthropic")
		t.Setenv("ANTHROPIC_BASE_URL", tc.env)
		instance = nil
		t.Cleanup(func() { instance = nil })

		if got := Get().GetBaseURL(); got != tc.want {
			t.Errorf("ANTHROPIC_BASE_URL=%q: GetBaseURL()=%q, want %q", tc.env, got, tc.want)
		}
	}
}
