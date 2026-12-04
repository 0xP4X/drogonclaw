package tui

import (
	"strings"
	"testing"
)

func TestSlashCommandRegistryConsistent(t *testing.T) {
	seencan := make(map[string]bool)
	seenname := make(map[string]bool)
	for _, c := range slashCommands {
		if c.category != catOperations && c.category != catControls && c.category != catSession && c.category != catUI {
			t.Errorf("command %s has invalid category %q", c.canonical(), c.category)
		}
		if c.desc == "" {
			t.Errorf("command %s has no description", c.canonical())
		}
		if c.run == nil {
			t.Errorf("command %s has no handler", c.canonical())
		}
		if try := c.canonical(); try != c.names[0] {
			t.Errorf("canonical %s mismatch with names[0] %s", try, c.names[0])
		}
		if seencan[c.canonical()] {
			t.Errorf("duplicate canonical command %s", c.canonical())
		}
		seencan[c.canonical()] = true
		if len(c.names) == 0 {
			t.Fatalf("command entry with empty names")
		}
		for _, n := range c.names {
			if !strings.HasPrefix(n, "/") {
				t.Errorf("command name %q does not start with '/'", n)
			}
			if seenname[n] {
				t.Errorf("duplicate command name %q", n)
			}
			seenname[n] = true
		}
	}

	if !seenname["/help"] {
		t.Error("registry missing /help")
	}
	if !seenname["/commands"] {
		t.Error("registry missing /commands alias")
	}
	if !seenname["/exit"] || !seenname["/quit"] {
		t.Error("registry missing /exit or /quit alias")
	}
	if !seenname["/config"] {
		t.Error("registry missing /config")
	}

	totalNames := 0
	for _, c := range slashCommands {
		totalNames += len(c.names)
	}
	if len(allHints) != totalNames {
		t.Errorf("palette hints (%d) drifted from registry names (%d)", len(allHints), totalNames)
	}
	seenHint := make(map[string]bool)
	for _, h := range allHints {
		seenHint[h.cmd] = true
	}
	for _, c := range slashCommands {
		for _, n := range c.names {
			if !seenHint[n] {
				t.Errorf("hint missing for registry name %s", n)
			}
		}
	}
}

func TestHandleSlashCommandBareSlashShowsHelp(t *testing.T) {
	m := &Model{}
	m, _ = m.handleSlashCommand("/")
	if len(m.lines) == 0 {
		t.Fatal("expected help output appended to the transcript")
	}
	if !strings.Contains(strings.Join(m.lines, "\n"), "Command reference") {
		t.Error("bare '/' did not render the command reference")
	}
}

func TestHandleSlashCommandUnknown(t *testing.T) {
	m := &Model{}
	m, cmd := m.handleSlashCommand("/definitely_not_a_command")
	if cmd != nil {
		t.Error("unknown command should not produce a tea.Cmd")
	}
	if len(m.lines) == 0 ||
		!strings.Contains(strings.Join(m.lines, "\n"), "Unknown command") {
		t.Error("unknown command did not surface a warning")
	}
}

func TestHandleSlashCommandAliasesResolveToSameEntry(t *testing.T) {
	var helpEntry *slashCommand
	for i := range slashCommands {
		if slashCommands[i].matches("/help") {
			helpEntry = &slashCommands[i]
			break
		}
	}
	if helpEntry == nil {
		t.Fatal("could not resolve /help entry")
	}
	if !helpEntry.matches("/commands") {
		t.Error("/commands should resolve to the same entry as /help")
	}
	for i := range slashCommands {
		if &slashCommands[i] == helpEntry {
			continue
		}
		if slashCommands[i].matches("/commands") {
			t.Error("/commands matched more than one registry entry")
		}
	}
}

func TestModelCommandHasSingleName(t *testing.T) {
	var matches []slashCommand
	for _, c := range slashCommands {
		if c.matches("/models") || c.matches("/model") {
			matches = append(matches, c)
		}
	}
	if len(matches) != 1 {
		t.Fatalf("expected exactly one model command, got %d", len(matches))
	}
	if !matches[0].matches("/models") {
		t.Fatal("/models must be the canonical model command")
	}
	if matches[0].matches("/model") {
		t.Fatal("/model must not be a registered alias — /models is the single entry point")
	}
}

func TestMouseCommandRemovedAndRouterRemoved(t *testing.T) {
	seen := make(map[string]bool)
	for _, c := range slashCommands {
		for _, n := range c.names {
			seen[n] = true
		}
	}
	if seen["/mouse"] {
		t.Error("/mouse must not be registered when mouse capture is mandatory")
	}
	if seen["/router"] {
		t.Error("/router must not be registered (was a mock)")
	}
	if seen["/rate"] {
		t.Error("/rate must not be registered (pointed at the /router mock)")
	}
}

func TestConfigSetAutopilotRejectsUnknownValue(t *testing.T) {
	m := &Model{}
	before := len(m.lines)
	m, _ = m.handleConfigSet("AUTOPILOT", "banana")
	if m.autopilot {
		t.Fatal("invalid value must not flip autopilot")
	}
	added := strings.Join(m.lines[before:], "\n")
	if !strings.Contains(added, "Invalid value") {
		t.Fatalf("invalid value must produce feedback, got %q", added)
	}
}
