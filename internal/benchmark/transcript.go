package benchmark

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/0xP4X/drogonclaw-go/internal/agent"
)

// transcript records one challenge's agent events as readable text, so a
// failed challenge can be diagnosed from the run's output directory. A nil
// transcript records nothing.
type transcript struct {
	f    *os.File
	path string
}

const (
	transcriptResultChars = 1500
	transcriptFinalChars  = 4000
)

func openTranscript(dir, id string) *transcript {
	if strings.TrimSpace(dir) == "" {
		return nil
	}
	tdir := filepath.Join(dir, "transcripts")
	if err := os.MkdirAll(tdir, 0755); err != nil {
		return nil
	}
	path := filepath.Join(tdir, safeFileName(id)+".txt")
	f, err := os.Create(path)
	if err != nil {
		return nil
	}
	return &transcript{f: f, path: path}
}

func (t *transcript) event(ev agent.Event) {
	if t == nil || t.f == nil {
		return
	}
	switch ev.Type {
	case agent.EvToolStart:
		fmt.Fprintf(t.f, "▶ %s  %s\n", ev.Tool, ev.Detail)
	case agent.EvToolDone:
		fmt.Fprintf(t.f, "◀ %s\n%s\n", ev.Tool, clip(ev.Result, transcriptResultChars))
	case agent.EvError:
		fmt.Fprintf(t.f, "✗ error: %s\n", clip(ev.Content, transcriptFinalChars))
	case agent.EvDone:
		fmt.Fprintf(t.f, "\n== final ==\n%s\n", clip(ev.Content, transcriptFinalChars))
	case agent.EvToken, agent.EvReasoning, agent.EvThinking, agent.EvStatus:
	}
}

func (t *transcript) Close() {
	if t == nil || t.f == nil {
		return
	}
	_ = t.f.Close()
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "\n…[clipped]"
}

func safeFileName(id string) string {
	var b strings.Builder
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	return b.String()
}
