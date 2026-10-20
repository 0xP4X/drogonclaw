package intel

import (
	"strings"
	"testing"
)

const sampleDiff = `diff --git a/src/parse.c b/src/parse.c
index 1111111..2222222 100644
--- a/src/parse.c
+++ b/src/parse.c
@@ -10,6 +10,7 @@ static int parse_header(const uint8_t *buf, size_t len) {
 static int parse_header(const uint8_t *buf, size_t len) {
+    if (len < 8) return -1; /* fix CVE-2024-12345 buffer overflow */
     memcpy(dst, buf, len);
 }
diff --git a/README.md b/README.md
--- a/README.md
+++ b/README.md
@@ -1,2 +1,2 @@
-Old
+New fix 5.1.2
`

func TestSummarizeUnifiedDiff(t *testing.T) {
	s := SummarizeUnifiedDiff(sampleDiff)
	if len(s.Files) != 2 {
		t.Fatalf("files = %d, want 2", len(s.Files))
	}
	if s.Files[0].Path != "src/parse.c" {
		t.Errorf("file[0] = %q", s.Files[0].Path)
	}
	if s.Files[0].Added != 1 || s.Files[0].Removed != 0 {
		t.Errorf("parse.c +%d/-%d", s.Files[0].Added, s.Files[0].Removed)
	}
	if s.Files[1].Added != 1 || s.Files[1].Removed != 1 {
		t.Errorf("README +%d/-%d", s.Files[1].Added, s.Files[1].Removed)
	}
	if s.TotalAdded != 2 || s.TotalRemoved != 1 {
		t.Errorf("totals +%d/-%d", s.TotalAdded, s.TotalRemoved)
	}
	if len(s.CVEs) != 1 || s.CVEs[0] != "CVE-2024-12345" {
		t.Errorf("CVEs = %v", s.CVEs)
	}
	if len(s.SecurityHits) == 0 {
		t.Error("expected security hits")
	}
	if s.Truncated {
		t.Error("small diff should not be truncated")
	}
	if !strings.Contains(s.Raw, "memcpy") {
		t.Error("raw diff missing content")
	}
}

func TestSummarizeUnifiedDiffTruncates(t *testing.T) {
	big := "diff --git a/x b/x\n" + strings.Repeat("+line\n", 10000)
	s := SummarizeUnifiedDiff(big)
	if !s.Truncated {
		t.Fatal("expected truncation")
	}
	if len(s.Raw) > 33100 {
		t.Errorf("raw length = %d", len(s.Raw))
	}
}

func TestSummarizeUnifiedDiffEmpty(t *testing.T) {
	s := SummarizeUnifiedDiff("")
	if len(s.Files) != 0 || s.Raw != "" || s.Truncated {
		t.Errorf("unexpected summary for empty diff: %+v", s)
	}
}
