package tui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

func TestDarkThemeAliasResolvesToEmber(t *testing.T) {
	if got := normalizeThemeName("dark"); got != "ember" {
		t.Fatalf("normalizeThemeName(dark) = %q, want ember", got)
	}
	if _, ok := Themes["dark"]; ok {
		t.Fatal("dark must not be a separate registry entry, or /theme lists it twice")
	}
}

func TestSuggestionsNeverPointAtRemovedSetCommand(t *testing.T) {
	for _, in := range []string{"/stealth", "/opsec", "/sandbox", "/cnfig"} {
		for _, s := range suggestCommands(in) {
			if strings.Contains(s, "/set ") {
				t.Fatalf("suggestion for %s still points at removed /set: %q", in, s)
			}
		}
	}
}

func TestSlashCommandKeepsArgumentWhitespace(t *testing.T) {
	var got string
	saved := slashCommands
	defer func() { slashCommands = saved }()
	slashCommands = []slashCommand{{
		names: []string{"/probe"},
		run: func(m *Model, args string) (*Model, tea.Cmd) {
			got = args
			return m, nil
		},
	}}
	m := &Model{}
	m.handleSlashCommand("/probe   /srv/my  dir/file.bin ")
	if got != "/srv/my  dir/file.bin" {
		t.Fatalf("args = %q, want the raw argument text", got)
	}
}
