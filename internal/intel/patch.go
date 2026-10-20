package intel

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

type PatchFileStat struct {
	Path    string
	Added   int
	Removed int
}

type PatchSummary struct {
	Repo         string
	Files        []PatchFileStat
	TotalAdded   int
	TotalRemoved int
	SecurityHits []string
	CVEs         []string
	Raw          string
	Truncated    bool
}

var patchSecurityKeywords = []string{
	"overflow", "use-after-free", "double free", "double-free", "out-of-bounds", "out of bounds",
	"oob", "race condition", "sql injection", "sqli", "command injection", "deserializ",
	"xxe", "ssrf", "path traversal", "directory traversal", "integer overflow", "null deref",
	"use after free", "buffer", "uaf", "authentication bypass", "auth bypass", "privilege escalation",
	"privesc", "sanitiz", "validate", "security", "vulnerab",
}

func FetchPatch(ctx context.Context, repo, commit, base, head, pr string) (*PatchSummary, error) {
	repo = strings.TrimSpace(repo)
	commit = strings.TrimSpace(commit)
	base = strings.TrimSpace(base)
	head = strings.TrimSpace(head)
	pr = strings.TrimSpace(pr)
	if repo == "" || !strings.Contains(repo, "/") {
		return nil, fmt.Errorf("repo must be owner/name")
	}

	var endpoint string
	switch {
	case pr != "":
		endpoint = fmt.Sprintf("https://patch-diff.githubusercontent.com/raw/%s/pull/%s.diff", repo, url.PathEscape(pr))
	case commit != "":
		endpoint = fmt.Sprintf("https://github.com/%s/commit/%s.diff", repo, url.PathEscape(commit))
	case base != "" && head != "":
		endpoint = fmt.Sprintf("https://github.com/%s/compare/%s...%s.diff", repo, url.PathEscape(base), url.PathEscape(head))
	default:
		return nil, fmt.Errorf("provide commit, pr, or base+head")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("patch fetch failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("patch fetch error %d for %s", resp.StatusCode, endpoint)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	summary := SummarizeUnifiedDiff(string(body))
	summary.Repo = repo
	return summary, nil
}

func SummarizeUnifiedDiff(diff string) *PatchSummary {
	s := &PatchSummary{}
	current := -1
	for _, line := range strings.Split(diff, "\n") {
		switch {
		case strings.HasPrefix(line, "diff --git "):
			s.Files = append(s.Files, PatchFileStat{Path: diffPathFromGitHeader(line)})
			current = len(s.Files) - 1
		case strings.HasPrefix(line, "+++ ") || strings.HasPrefix(line, "--- "):
		case strings.HasPrefix(line, "+"):
			if current >= 0 {
				s.Files[current].Added++
				s.TotalAdded++
				lower := strings.ToLower(line)
				for _, kw := range patchSecurityKeywords {
					if strings.Contains(lower, kw) {
						if len(s.SecurityHits) < 20 {
							s.SecurityHits = append(s.SecurityHits, fmt.Sprintf("%s: %s", s.Files[current].Path, truncateHit(line)))
						}
						break
					}
				}
			}
		case strings.HasPrefix(line, "-"):
			if current >= 0 {
				s.Files[current].Removed++
				s.TotalRemoved++
			}
		}
	}
	s.CVEs = extractCVEs(diff)
	const maxRaw = 32000
	if len(diff) > maxRaw {
		s.Raw = diff[:maxRaw] + "\n[... diff truncated ...]"
		s.Truncated = true
	} else {
		s.Raw = diff
	}
	return s
}

func diffPathFromGitHeader(line string) string {
	parts := strings.Fields(line)
	if len(parts) >= 4 {
		return strings.TrimPrefix(parts[3], "b/")
	}
	return strings.TrimSpace(strings.TrimPrefix(line, "diff --git"))
}

func truncateHit(line string) string {
	line = strings.TrimSpace(line)
	if len(line) > 140 {
		return line[:140] + "…"
	}
	return line
}
