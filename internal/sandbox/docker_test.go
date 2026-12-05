package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExecuteNativeReturnsNonZeroError(t *testing.T) {
	d := &Docker{nativeMode: true, currentCwd: t.TempDir()}
	out, err := d.Execute(context.Background(), "printf failed-output; exit 7")
	if err == nil {
		t.Fatal("expected a non-zero command to return an error")
	}
	if out != "failed-output" {
		t.Fatalf("unexpected partial output: %q", out)
	}
}

func TestParseSimpleCd(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"cd /tmp", "/tmp", true},
		{`cd "my dir"`, "my dir", true},
		{"cd ..", "..", true},
		{"cd /tmp && ls", "", false},
		{"cd /tmp; ls", "", false},
		{"cd /tmp | cat", "", false},
		{"cd -", "", false},
		{"cd", "", false},
		{"ls -la", "", false},
	}
	for _, tc := range cases {
		got, ok := parseSimpleCd(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Errorf("parseSimpleCd(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestNativeCdPersistsAndCompoundCommandsRun(t *testing.T) {
	dir := t.TempDir()
	d := &Docker{nativeMode: true, currentCwd: dir}
	out, err := d.Execute(context.Background(), "cd ..")
	if err != nil || out == "" {
		t.Fatalf("cd failed: out=%q err=%v", out, err)
	}
	if d.currentCwd != filepath.Dir(dir) {
		t.Fatalf("cwd not persisted: got %q want %q", d.currentCwd, filepath.Dir(dir))
	}
	out, err = d.Execute(context.Background(), "cd "+dir+" && pwd")
	if err != nil {
		t.Fatalf("compound cd failed: %v", err)
	}
	if strings.TrimSpace(out) != dir {
		t.Fatalf("compound command did not execute: %q", out)
	}
}

func TestHostPathMapsSandboxWorkspace(t *testing.T) {
	d := &Docker{currentCwd: defaultWorkDir, hostWorkDir: t.TempDir()}
	got := d.HostPath("/workspace/challenge/flag.txt")
	want := filepath.Join(d.hostWorkDir, "challenge", "flag.txt")
	if got != want {
		t.Fatalf("HostPath = %q, want %q", got, want)
	}
	if trans := d.HostPath("/workspace/../../etc/passwd"); trans != "" {
		t.Fatalf("HostPath escaped the workspace: %q", trans)
	}
	if outside := d.HostPath("/etc/passwd"); outside != "" {
		t.Fatalf("HostPath accepted a path outside the workspace: %q", outside)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(d.hostWorkDir, "escape")); err == nil {
		if escaped := d.HostPath("/workspace/escape"); escaped != "" {
			t.Fatalf("HostPath followed a symlink out of the workspace: %q", escaped)
		}
	}
	if err := os.Symlink("/etc", filepath.Join(d.hostWorkDir, "etclink")); err == nil {
		if escaped := d.HostPath("/workspace/etclink/does-not-exist"); escaped != "" {
			t.Fatalf("HostPath followed a symlinked parent out of the workspace: %q", escaped)
		}
	}
}
