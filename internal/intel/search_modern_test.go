package intel

import (
	"context"
	"testing"
)

func backendNames(bs []searchBackend) []string {
	out := make([]string, 0, len(bs))
	for _, b := range bs {
		out = append(out, b.name)
	}
	return out
}

func assertOrder(t *testing.T, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v want %v", got, want)
		}
	}
}

func TestActiveSearchBackendsOrder(t *testing.T) {
	t.Setenv("EXA_API_KEY", "")
	t.Setenv("TAVILY_API_KEY", "")
	t.Setenv("SEARXNG_URL", "")

	assertOrder(t, backendNames(activeSearchBackends("")), []string{"duckduckgo"})

	t.Setenv("TAVILY_API_KEY", "tk")
	t.Setenv("SEARXNG_URL", "https://searx.example.com/")
	assertOrder(t, backendNames(activeSearchBackends("brave-key")), []string{"brave", "tavily", "searxng", "duckduckgo"})

	t.Setenv("EXA_API_KEY", "ex")
	assertOrder(t, backendNames(activeSearchBackends("")), []string{"exa", "tavily", "searxng", "duckduckgo"})
}

func TestSearxngBaseURL(t *testing.T) {
	t.Setenv("SEARXNG_URL", "")
	if searxngBaseURL() != "" {
		t.Error("expected empty base URL")
	}
	t.Setenv("SEARXNG_URL", " https://searx.example.com/ ")
	if got := searxngBaseURL(); got != "https://searx.example.com" {
		t.Errorf("got %q", got)
	}
}

func TestModernBackendsRequireConfig(t *testing.T) {
	t.Setenv("TAVILY_API_KEY", "")
	if _, err := tavilySearchCtx(context.Background(), "q", 3, ""); err == nil {
		t.Fatal("tavily should error without a key")
	}
	t.Setenv("SEARXNG_URL", "")
	if _, err := searxngSearchCtx(context.Background(), "q", 3, ""); err == nil {
		t.Fatal("searxng should error without a URL")
	}
}
