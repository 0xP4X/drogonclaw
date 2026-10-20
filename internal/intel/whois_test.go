package intel

import (
	"strings"
	"testing"
)

func TestSafeWHOISTarget(t *testing.T) {
	valid := []string{"example.com", "adacoe.edu.gh", "8.8.8.8", "2001:db8::1", "sub-domain.example.co.uk"}
	for _, s := range valid {
		if !safeWHOISTarget(s) {
			t.Errorf("safeWHOISTarget(%q) = false, want true", s)
		}
	}
	invalid := []string{"", "-h attacker.com", "example.com; rm -rf /", "example.com --help", "example.com|id", "example.com$(id)"}
	for _, s := range invalid {
		if safeWHOISTarget(s) {
			t.Errorf("safeWHOISTarget(%q) = true, want false", s)
		}
	}
}

func TestTrimWHOISOutputDropsBoilerplate(t *testing.T) {
	raw := "Domain Name: example.com\nRegistrar: Test Registrar\n\nTERMS OF USE: data is provided for information only.\nmore legal text"
	got := trimWHOISOutput(raw)
	if strings.Contains(got, "TERMS OF USE") {
		t.Fatalf("boilerplate must be stripped: %q", got)
	}
	if !strings.Contains(got, "Registrar: Test Registrar") {
		t.Fatalf("registration data must be preserved: %q", got)
	}
}
