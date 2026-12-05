package agent

import (
	"strings"
	"testing"
)

func TestDetectFindingsReportsEveryDistinctItemWithEvidence(t *testing.T) {
	out := "CVE-2024-1111 in /a\nCVE-2024-2222 in /b\nCVE-2024-1111 again\n22/tcp open ssh\n80/tcp open http\n443/tcp open https"
	got := DetectFindings("run_nuclei", out)

	cves := 0
	for _, f := range got {
		if f.Kind == "cve" {
			cves++
			if !strings.Contains(f.Evidence, "in /") {
				t.Fatalf("evidence must be the proving line, got %q", f.Evidence)
			}
		}
	}
	if cves != 2 {
		t.Fatalf("two distinct CVEs must give two findings, got %d: %+v", cves, got)
	}
}

func TestDetectFindingsGroupsOpenPorts(t *testing.T) {
	out := "22/tcp open ssh\n80/tcp open http\n443/tcp open https"
	got := DetectFindings("run_nmap", out)
	ports := 0
	for _, f := range got {
		if f.Kind == "port" {
			ports++
			if !strings.HasPrefix(f.Evidence, "3 open port(s)") {
				t.Fatalf("ports must be grouped with a count, got %q", f.Evidence)
			}
		}
	}
	if ports != 1 {
		t.Fatalf("open ports must produce one grouped finding, got %d", ports)
	}
}

func TestDetectFindingsIgnoresToolsWithoutEvidenceRules(t *testing.T) {
	if got := DetectFindings("write_file", "CVE-2024-1234 mentioned in notes"); len(got) != 0 {
		t.Fatalf("non-scanner tool output must not produce findings: %+v", got)
	}
}
