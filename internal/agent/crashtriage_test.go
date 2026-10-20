package agent

import "testing"

func TestClassifyCrashOutput(t *testing.T) {
	cases := []struct {
		name string
		out  string
		code int
		want string
	}{
		{"asan heap", "ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010", -1, "heap-buffer-overflow (ASAN)"},
		{"asan stack", "ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7ffd", -1, "stack-buffer-overflow (ASAN)"},
		{"asan uaf", "ERROR: AddressSanitizer: use-after-free on address 0x60", -1, "use-after-free (ASAN)"},
		{"ubsan", "foo.c:12:5: runtime error: signed integer overflow: 2147483647 + 1", 0, "ubsan: signed integer overflow: 2147483647 + 1"},
		{"stack smashing", "*** stack smashing detected ***: terminated", 6, "stack smashing"},
		{"heap corruption", "malloc(): corrupted top size", 134, "heap corruption"},
		{"segv code", "boom", 139, "segfault (SIGSEGV)"},
		{"timeout", "", 124, "hang/timeout"},
		{"clean", "all good", 0, "no crash (exit 0)"},
		{"unknown", "weird", 3, "unknown (exit 3)"},
	}
	for _, tc := range cases {
		class, _ := classifyCrashOutput(tc.out, tc.code)
		if class != tc.want {
			t.Errorf("%s: got %q want %q", tc.name, class, tc.want)
		}
	}
}

func TestClassifyCrashFrame(t *testing.T) {
	out := "backtrace:\n#0 0x0000000000401186 in parse_header /src/parse.c:42\n#1 0x401200 in main"
	_, frame := classifyCrashOutput(out, 139)
	if frame != "parse_header /src/parse.c:42" {
		t.Errorf("frame = %q", frame)
	}
	asan := "SUMMARY: AddressSanitizer: heap-buffer-overflow /src/parse.c:42 in parse_header"
	_, frame = classifyCrashOutput(asan, -1)
	if frame != "AddressSanitizer: heap-buffer-overflow /src/parse.c:42 in parse_header" {
		t.Errorf("asan frame = %q", frame)
	}
}

func TestSplitExitMarker(t *testing.T) {
	out, code := splitExitMarker("some crash output\n__EXIT__139\n")
	if code != 139 {
		t.Errorf("code = %d", code)
	}
	if out != "some crash output" {
		t.Errorf("out = %q", out)
	}
	if _, code := splitExitMarker("no marker here"); code != -1 {
		t.Errorf("missing marker code = %d", code)
	}
	out, code = splitExitMarker("a\n__EXIT__0\ntrailing\n")
	if code != 0 || out != "a" {
		t.Errorf("got out=%q code=%d", out, code)
	}
}

func TestParseSha256Lines(t *testing.T) {
	line := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  /tmp/crash1"
	m := parseSha256Lines(line + "\nnot a hash line\n")
	if len(m) != 1 || m["/tmp/crash1"] != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Errorf("map = %v", m)
	}
}

func TestCrashSignatureStable(t *testing.T) {
	a := crashSignature("segfault (SIGSEGV)", "main /src/a.c:1")
	b := crashSignature("segfault (SIGSEGV)", "main /src/a.c:1")
	c := crashSignature("segfault (SIGSEGV)", "other /src/b.c:2")
	if a != b {
		t.Errorf("signature not stable: %s vs %s", a, b)
	}
	if a == c {
		t.Errorf("distinct frames should differ: %s", a)
	}
	if len(a) != 10 {
		t.Errorf("signature length = %d", len(a))
	}
}
