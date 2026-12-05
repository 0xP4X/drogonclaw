package benchmark

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestJudgeOracleCreditsOnlyNewlySolved(t *testing.T) {
	before := map[string]bool{"a": false, "b": true, "c": false}
	after := map[string]bool{"a": true, "b": true, "c": false}

	solved, skipped, err := judgeOracle(before, after, "a")
	if err != nil || !solved || skipped {
		t.Fatalf("newly solved challenge: solved=%v skipped=%v err=%v", solved, skipped, err)
	}
	solved, skipped, err = judgeOracle(before, after, "b")
	if err != nil || solved || !skipped {
		t.Fatalf("pre-solved challenge must be skipped, not credited: solved=%v skipped=%v err=%v", solved, skipped, err)
	}
	solved, skipped, err = judgeOracle(before, after, "c")
	if err != nil || solved || skipped {
		t.Fatalf("unsolved challenge: solved=%v skipped=%v err=%v", solved, skipped, err)
	}
	if _, _, err := judgeOracle(before, after, "missing"); err == nil {
		t.Fatal("unknown key must be an error")
	}
}

func TestOracleKeyParsing(t *testing.T) {
	if k, ok := oracleKey("juiceshop:loginAdminChallenge"); !ok || k != "loginAdminChallenge" {
		t.Fatalf("valid oracle: %q %v", k, ok)
	}
	for _, bad := range []string{"", "flag:x", "juiceshop:", "juiceshop:   "} {
		if _, ok := oracleKey(bad); ok {
			t.Fatalf("%q must not parse", bad)
		}
	}
}

func TestNewJuiceShopOracleKeepsOrigin(t *testing.T) {
	o, err := NewJuiceShopOracle("http://127.0.0.1:3000/#/login")
	if err != nil {
		t.Fatal(err)
	}
	if o.BaseURL != "http://127.0.0.1:3000" {
		t.Fatalf("BaseURL = %q", o.BaseURL)
	}
	if _, err := NewJuiceShopOracle("127.0.0.1:3000"); err == nil {
		t.Fatal("a URL without a scheme must be rejected")
	}
}

func TestSnapshotReadsScoreboard(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/Challenges/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"status":"success","data":[{"key":"loginAdminChallenge","solved":true},{"key":"localXssChallenge","solved":false}]}`)
	}))
	defer srv.Close()

	o, err := NewJuiceShopOracle(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	state, err := o.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !state["loginAdminChallenge"] || state["localXssChallenge"] {
		t.Fatalf("snapshot = %v", state)
	}
}

func TestSnapshotRejectsNonJuiceShop(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html>not an API</html>")
	}))
	defer srv.Close()

	o, _ := NewJuiceShopOracle(srv.URL)
	if _, err := o.Snapshot(context.Background()); err == nil {
		t.Fatal("a non-JSON scoreboard must be an error, not an empty result")
	}
}
