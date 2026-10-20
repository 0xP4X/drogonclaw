package tui

import (
	"fmt"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

func msgTypeName(cmd tea.Cmd) string {
	if cmd == nil {
		return "<nil>"
	}
	return fmt.Sprintf("%T", cmd())
}

func TestF8TogglesMouseCapture(t *testing.T) {
	m := &Model{}
	if m.mouseClicks {
		t.Fatal("mouse capture must default to off (opencode parity: terminal owns selection)")
	}

	next, cmd := m.Update(keyMsg(t, "f8"))
	m = next.(*Model)
	if !m.mouseClicks {
		t.Fatal("F8 must enable mouse capture")
	}
	if name := msgTypeName(cmd); !strings.Contains(name, "enableMouseCellMotion") {
		t.Fatalf("enable must be broadcast to the terminal, got %s", name)
	}
	if !strings.Contains(strings.Join(m.lines, "\n"), "Mouse capture ON") {
		t.Fatalf("operator feedback missing: %q", strings.Join(m.lines, "\n"))
	}

	_, cmd = m.Update(keyMsg(t, "f8"))
	if m.mouseClicks {
		t.Fatal("second F8 must disable mouse capture")
	}
	if name := msgTypeName(cmd); !strings.Contains(name, "disableMouse") {
		t.Fatalf("disable must be broadcast to the terminal, got %s", name)
	}
}

func TestMouseCommandMatchesF8(t *testing.T) {
	m := &Model{}
	cmd := m.runSlashCommandByName("/mouse")
	if !m.mouseClicks {
		t.Fatal("/mouse must enable mouse capture")
	}
	if name := msgTypeName(cmd); !strings.Contains(name, "enableMouseCellMotion") {
		t.Fatalf("/mouse must broadcast enable to the terminal, got %s", name)
	}

	cmd = m.runSlashCommandByName("/mouse")
	if m.mouseClicks {
		t.Fatal("/mouse must disable mouse capture on second invocation")
	}
	if name := msgTypeName(cmd); !strings.Contains(name, "disableMouse") {
		t.Fatalf("/mouse must broadcast disable to the terminal, got %s", name)
	}
}
