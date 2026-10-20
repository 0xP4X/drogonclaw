package opsec

import (
	"strings"
	"testing"
)

func TestManagerLevels(t *testing.T) {
	m := NewManager()
	if m.IsActive() {
		t.Fatal("fresh manager must start disabled")
	}
	if m.Level() != LevelOff {
		t.Fatalf("fresh manager must be off, got %q", m.Level())
	}

	for _, tc := range []struct {
		in     string
		want   Level
		active bool
	}{
		{"low", LevelLow, true},
		{"MEDIUM", LevelMedium, true},
		{"high", LevelHigh, true},
		{" on ", LevelHigh, true},
		{"off", LevelOff, false},
		{"garbage", LevelOff, false},
	} {
		m.SetLevel(tc.in)
		if m.Level() != tc.want {
			t.Errorf("SetLevel(%q) = %q, want %q", tc.in, m.Level(), tc.want)
		}
		if m.IsActive() != tc.active {
			t.Errorf("SetLevel(%q) active = %v, want %v", tc.in, m.IsActive(), tc.active)
		}
	}
}

func TestManagerToggleCyclesTiers(t *testing.T) {
	m := NewManager()
	for _, want := range []Level{LevelLow, LevelMedium, LevelHigh, LevelOff} {
		if got := m.Toggle(); got != want {
			t.Fatalf("Toggle() = %q, want %q", got, want)
		}
	}
}

func TestStealthDirectivesPerTier(t *testing.T) {
	m := NewManager()
	if d := m.StealthDirectives(); d != "" {
		t.Fatalf("off tier must inject nothing, got %q", d)
	}

	expect := map[Level]string{
		LevelLow:    "STEALTH MODE ACTIVE: low",
		LevelMedium: "STEALTH MODE ACTIVE: medium",
		LevelHigh:   "STEALTH MODE ACTIVE: high",
	}
	for level, marker := range expect {
		m.SetLevel(string(level))
		d := m.StealthDirectives()
		if !strings.Contains(d, marker) {
			t.Errorf("tier %q directives missing header %q: %q", level, marker, d)
		}
	}

	m.SetLevel(string(LevelLow))
	if d := m.StealthDirectives(); !strings.Contains(d, "0.5-2 seconds") {
		t.Errorf("low tier must mention light jitter: %q", d)
	}
	m.SetLevel(string(LevelHigh))
	if d := m.StealthDirectives(); !strings.Contains(d, "Rotate user-agents") {
		t.Errorf("high tier must add stricter directives: %q", d)
	}
}
