package agent

import (
	"encoding/json"
	"strings"
	"unicode/utf8"
)

var toolLabels = map[string]string{
	"shell_execute":          "Shell",
	"shell_session_exec":     "Shell session",
	"read_file":              "Read",
	"write_file":             "Write",
	"edit_file":              "Edit",
	"list_files":             "List",
	"glob_files":             "Glob",
	"search_text":            "Grep",
	"web_search":             "Web search",
	"fetch_url":              "Fetch",
	"todo_write":             "Tasks",
	"update_neural_memory":   "Memory",
	"ask_operator":           "Ask operator",
	"spawn_subagent":         "Subagent",
	"run_parallel_subagents": "Subagents",
	"write_and_run_script":   "Script",
	"download_loot":          "Download",
	"save_document":          "Save",
	"ctf_triage":             "CTF triage",
	"create_skill":           "Create skill",
	"update_directive":       "Directive",
	"install_tool":           "Install",
	"github_download":        "Download",
	"catch_shell":            "Listener",
}

// ToolLabel returns the short name an operator reads in the transcript:
// "Shell" rather than "shell_execute", "nmap" rather than "run_nmap".
func ToolLabel(name string) string {
	if label, ok := toolLabels[name]; ok {
		return label
	}
	base := strings.TrimPrefix(name, "run_")
	base = strings.TrimPrefix(base, "osint_")
	base = strings.ReplaceAll(base, "_", " ")
	if base == "" {
		return name
	}
	return base
}

var toolDetailKeys = []string{"command", "target", "url", "path", "file", "query", "pattern", "objective", "host", "domain", "ip", "name"}

// ToolDetail picks the one argument that says what a tool call is doing, such
// as the shell command or the target, from its raw JSON arguments. It is
// whitespace-collapsed and cut to a readable width.
func ToolDetail(raw string) string {
	var args map[string]any
	if err := json.Unmarshal([]byte(raw), &args); err != nil {
		return truncateDetail(strings.Join(strings.Fields(raw), " "))
	}
	for _, key := range toolDetailKeys {
		if v, ok := args[key]; ok {
			if s := strings.TrimSpace(anyString(v)); s != "" {
				return truncateDetail(strings.Join(strings.Fields(s), " "))
			}
		}
	}
	return ""
}

func anyString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case nil:
		return ""
	default:
		b, _ := json.Marshal(t)
		return string(b)
	}
}

const maxDetailRunes = 96

func truncateDetail(s string) string {
	if utf8.RuneCountInString(s) <= maxDetailRunes {
		return s
	}
	r := []rune(s)
	return string(r[:maxDetailRunes-1]) + "…"
}
