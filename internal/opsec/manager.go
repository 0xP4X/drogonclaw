package opsec

import (
	"fmt"
	"strings"
	"sync"
)

// Level is a configurable OPSEC/stealth tier.
type Level string

const (
	LevelOff    Level = "off"
	LevelLow    Level = "low"
	LevelMedium Level = "medium"
	LevelHigh   Level = "high"
)

// Manager tracks OPSEC/stealth state for the current session.
type Manager struct {
	mu    sync.RWMutex
	level Level
}

// NewManager creates a manager with stealth disabled.
func NewManager() *Manager { return &Manager{level: LevelOff} }

// EnableStealth turns stealth on at the high tier (backwards-compatible shim).
func (m *Manager) EnableStealth() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.level = LevelHigh
}

// DisableStealth turns stealth off (backwards-compatible shim).
func (m *Manager) DisableStealth() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.level = LevelOff
}

// SetLevel assigns a precise OPSEC tier: off, low, medium or high.
func (m *Manager) SetLevel(level string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch strings.TrimSpace(strings.ToLower(level)) {
	case "off":
		m.level = LevelOff
	case "low":
		m.level = LevelLow
	case "medium":
		m.level = LevelMedium
	case "high", "on":
		m.level = LevelHigh
	}
}

// Toggle cycles through the tiers off → low → medium → high → off.
func (m *Manager) Toggle() Level {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch m.level {
	case LevelOff:
		m.level = LevelLow
	case LevelLow:
		m.level = LevelMedium
	case LevelMedium:
		m.level = LevelHigh
	case LevelHigh:
		m.level = LevelOff
	}
	return m.level
}

// IsActive reports whether any stealth tier is active.
func (m *Manager) IsActive() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.level != LevelOff
}

// Level returns the configured tier.
func (m *Manager) Level() Level {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.level
}

// StealthDirectives returns the OPSEC system prompt injection for the active tier.
func (m *Manager) StealthDirectives() string {
	m.mu.RLock()
	defer m.mu.RUnlock()

	base := `
--- OPSEC DIRECTIVES (STEALTH MODE ACTIVE: %s) ---
- Introduce jitter between commands
- Prefer passive recon methods over active scanning
- Use --rate-limit flags on all scanners
- Proxy all traffic where possible
- Do not generate more network traffic than strictly necessary
- Suppress tool flags that generate excessive logs on the target
`
	switch m.level {
	case LevelLow:
		return fmt.Sprintf(base, "low") + "- Jitter: 0.5-2 seconds between commands\n"
	case LevelMedium:
		return fmt.Sprintf(base, "medium") + "- Jitter: 2-5 seconds between commands\n- Avoid high-noise tools: masscan with fast rates, nuclei with many templates\n"
	case LevelHigh:
		return fmt.Sprintf(base, "high") + "- Jitter: 5-12 seconds between commands, randomized\n- Avoid all active scanning where a passive alternative exists\n- Rotate user-agents and source IPs where feasible\n- Minimize DNS and HTTP noise on the target network\n"
	default:
		return ""
	}
}
