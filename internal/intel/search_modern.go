package intel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
)

// ── Tavily ────────────────────────────────────────────────────────────────────

func tavilySearchCtx(ctx context.Context, query string, numResults int, apiKey string) ([]SearchResult, error) {
	if apiKey == "" {
		apiKey = strings.TrimSpace(os.Getenv("TAVILY_API_KEY"))
	}
	if apiKey == "" {
		return nil, fmt.Errorf("tavily requires TAVILY_API_KEY")
	}
	payload, _ := json.Marshal(map[string]any{
		"query":        query,
		"max_results":  numResults,
		"search_depth": "basic",
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.tavily.com/search", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("tavily search request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("tavily search error %d", resp.StatusCode)
	}

	var parsed struct {
		Results []struct {
			Title   string `json:"title"`
			URL     string `json:"url"`
			Content string `json:"content"`
		} `json:"results"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, fmt.Errorf("tavily decode error: %w", err)
	}
	out := make([]SearchResult, 0, len(parsed.Results))
	for _, r := range parsed.Results {
		out = append(out, SearchResult{Title: r.Title, URL: r.URL, Snippet: r.Content, Source: "tavily"})
		if len(out) >= numResults {
			break
		}
	}
	return out, nil
}

// ── SearXNG ───────────────────────────────────────────────────────────────────

func searxngBaseURL() string {
	return strings.TrimRight(strings.TrimSpace(os.Getenv("SEARXNG_URL")), "/")
}

func searxngSearchCtx(ctx context.Context, query string, numResults int, _ string) ([]SearchResult, error) {
	base := searxngBaseURL()
	if base == "" {
		return nil, fmt.Errorf("searxng requires SEARXNG_URL")
	}
	endpoint := fmt.Sprintf("%s/search?q=%s&format=json&safesearch=0", base, url.QueryEscape(query))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("searxng request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("searxng error %d (is JSON output enabled on the instance?)", resp.StatusCode)
	}

	var parsed struct {
		Results []struct {
			Title   string `json:"title"`
			URL     string `json:"url"`
			Content string `json:"content"`
		} `json:"results"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, fmt.Errorf("searxng decode error: %w", err)
	}
	out := make([]SearchResult, 0, len(parsed.Results))
	for _, r := range parsed.Results {
		out = append(out, SearchResult{Title: r.Title, URL: r.URL, Snippet: r.Content, Source: "searxng"})
		if len(out) >= numResults {
			break
		}
	}
	return out, nil
}
