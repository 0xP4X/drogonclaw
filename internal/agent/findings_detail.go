package agent

import (
	"fmt"
	"regexp"
	"strings"
)

// Finding is one piece of evidence a tool call produced. Evidence is the exact
// output line it came from, so the operator can check it.
type Finding struct {
	Kind     string
	Evidence string
}

const (
	maxFindingsPerKind = 10
	maxEvidenceChars   = 200
	maxPortsListed     = 8
)

var reRecon = regexp.MustCompile(`(?i)found [1-9]\d* subdomain|certificate transparency|\bmx\b.*\bns\b|\bA\s+record\b`)

// DetectFindings returns every distinct finding in a tool's output, using the
// same rules the agent applies to its evidence. Repeated matches collapse to
// one entry, and each entry carries the output line that proves it.
func DetectFindings(name, output string) []Finding {
	kinds := extractFindings(name, output)
	if len(kinds) == 0 {
		return nil
	}
	lines := strings.Split(output, "\n")
	seen := map[string]bool{}
	var out []Finding
	add := func(kind, evidence string) {
		evidence = strings.Join(strings.Fields(evidence), " ")
		if evidence == "" || seen[evidence] {
			return
		}
		seen[evidence] = true
		if len(evidence) > maxEvidenceChars {
			evidence = evidence[:maxEvidenceChars] + "…"
		}
		out = append(out, Finding{Kind: kind, Evidence: evidence})
	}
	lineWith := func(match string) string {
		for _, l := range lines {
			if strings.Contains(l, match) {
				return strings.TrimSpace(l)
			}
		}
		return match
	}

	for _, k := range kinds {
		kind, _, _ := strings.Cut(k, ":")
		switch kind {
		case "flag":
			for _, m := range uniqueMatches(reFlag, output, maxFindingsPerKind) {
				add("flag", lineWith(m))
			}
		case "cve":
			for _, m := range uniqueMatches(reCVE, output, maxFindingsPerKind) {
				add("cve", lineWith(m))
			}
		case "vuln":
			n := 0
			for _, l := range lines {
				low := strings.ToLower(l)
				if (strings.Contains(low, "is vulnerable") || reParamVuln.MatchString(low)) && n < maxFindingsPerKind {
					add("vuln", l)
					n++
				}
			}
		case "port":
			ports := openPorts(lines)
			if len(ports) > 0 {
				shown := ports
				more := ""
				if len(ports) > maxPortsListed {
					shown = ports[:maxPortsListed]
					more = fmt.Sprintf(" +%d more", len(ports)-maxPortsListed)
				}
				add("port", fmt.Sprintf("%d open port(s): %s%s", len(ports), strings.Join(shown, ", "), more))
			}
		case "exploit":
			for _, l := range lines {
				if exploitMarkersPresent(strings.ToLower(l)) {
					add("exploit", l)
					break
				}
			}
		case "recon":
			for _, l := range lines {
				if reRecon.MatchString(l) {
					add("recon", l)
					break
				}
			}
		}
	}
	return out
}

func uniqueMatches(re *regexp.Regexp, text string, limit int) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range re.FindAllString(text, -1) {
		if seen[m] {
			continue
		}
		seen[m] = true
		out = append(out, m)
		if len(out) == limit {
			break
		}
	}
	return out
}

func openPorts(lines []string) []string {
	var ports []string
	seen := map[string]bool{}
	for _, l := range lines {
		if !reOpenPort.MatchString(l) && !reNmapOpenPort.MatchString(l) {
			continue
		}
		p := strings.Fields(l)[0]
		if seen[p] {
			continue
		}
		seen[p] = true
		ports = append(ports, p)
	}
	return ports
}
