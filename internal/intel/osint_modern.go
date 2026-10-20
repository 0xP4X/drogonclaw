package intel

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
)

func URLScanLookup(domain string) (*OSINTResult, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" {
		return nil, fmt.Errorf("domain is required")
	}
	endpoint := fmt.Sprintf("https://urlscan.io/api/v1/search/?q=domain%%3A%s&size=200", url.QueryEscape(domain))
	req := mustGET(endpoint)
	if key := strings.TrimSpace(os.Getenv("URLSCAN_API_KEY")); key != "" {
		req.Header.Set("api-key", key)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("urlscan request failed: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("urlscan error %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return parseURLScanSearch(domain, body)
}

func parseURLScanSearch(domain string, body []byte) (*OSINTResult, error) {
	var parsed struct {
		Total   int `json:"total"`
		Results []struct {
			Page struct {
				URL     string `json:"url"`
				Domain  string `json:"domain"`
				IP      string `json:"ip"`
				ASN     string `json:"asn"`
				ASNName string `json:"asnname"`
				Server  string `json:"server"`
			} `json:"page"`
			Task struct {
				URL  string `json:"url"`
				Time string `json:"time"`
			} `json:"task"`
		} `json:"results"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("urlscan decode: %w", err)
	}

	seenURL := map[string]bool{}
	ips := map[string]bool{}
	asns := map[string]bool{}
	servers := map[string]bool{}
	var pageURLs []string
	for _, r := range parsed.Results {
		if r.Page.URL != "" && !seenURL[r.Page.URL] {
			seenURL[r.Page.URL] = true
			if len(pageURLs) < 30 {
				pageURLs = append(pageURLs, r.Page.URL)
			}
		}
		if r.Page.IP != "" {
			ips[r.Page.IP] = true
		}
		if asn := strings.TrimSpace(r.Page.ASN + " " + r.Page.ASNName); asn != "" {
			asns[asn] = true
		}
		if r.Page.Server != "" {
			servers[r.Page.Server] = true
		}
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("URLScan.io — %s\n", domain))
	sb.WriteString(fmt.Sprintf("Scans in dataset: %d (total reported: %d)\n", len(parsed.Results), parsed.Total))
	if v := sortedBoolKeys(ips, 12); len(v) > 0 {
		sb.WriteString("IPs: " + strings.Join(v, ", ") + "\n")
	}
	if v := sortedBoolKeys(asns, 8); len(v) > 0 {
		sb.WriteString("ASNs: " + strings.Join(v, ", ") + "\n")
	}
	if v := sortedBoolKeys(servers, 10); len(v) > 0 {
		sb.WriteString("Servers: " + strings.Join(v, ", ") + "\n")
	}
	if len(pageURLs) > 0 {
		sb.WriteString("\nObserved page URLs:\n")
		for _, u := range pageURLs {
			sb.WriteString("  " + u + "\n")
		}
	}
	data := map[string]interface{}{
		"domain":     domain,
		"scan_count": len(parsed.Results),
		"ips":        sortedBoolKeys(ips, 50),
		"asns":       sortedBoolKeys(asns, 50),
		"servers":    sortedBoolKeys(servers, 50),
		"page_urls":  pageURLs,
	}
	return &OSINTResult{Source: "urlscan", Target: domain, Data: data, Summary: sb.String()}, nil
}

func WaybackLookup(domain string) (*OSINTResult, error) {
	return WaybackLookupLimit(domain, 0)
}

func WaybackLookupLimit(domain string, limit int) (*OSINTResult, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" {
		return nil, fmt.Errorf("domain is required")
	}
	if limit <= 0 || limit > 4000 {
		limit = 4000
	}
	endpoint := fmt.Sprintf("https://web.archive.org/cdx/search/cdx?url=%s&matchType=domain&output=json&collapse=urlkey&fl=original,timestamp,statuscode&limit=%d", url.QueryEscape(domain), limit)
	resp, err := httpClient.Do(mustGET(endpoint))
	if err != nil {
		return nil, fmt.Errorf("wayback request failed: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("wayback error %d", resp.StatusCode)
	}
	return parseWaybackCDX(domain, body)
}

func parseWaybackCDX(domain string, body []byte) (*OSINTResult, error) {
	var rows [][]string
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, fmt.Errorf("wayback decode: %w (CDX may have returned no data)", err)
	}
	seen := map[string]bool{}
	var originals []string
	for _, row := range rows {
		if len(row) == 0 {
			continue
		}
		u := strings.TrimSpace(row[0])
		if u == "" || u == "original" || seen[u] {
			continue
		}
		seen[u] = true
		originals = append(originals, u)
	}

	markers := []string{"?", ".env", ".sql", ".bak", ".zip", ".tar", ".gz", ".log", ".json", ".xml", ".yml", ".yaml", ".git", "admin", "api", "debug", "backup", "config", "swagger", "graphql", "internal", "private", "token", "secret"}
	var interesting []string
	for _, u := range originals {
		low := strings.ToLower(u)
		for _, m := range markers {
			if strings.Contains(low, m) {
				interesting = append(interesting, u)
				break
			}
		}
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Wayback Machine (CDX) — %s\n", domain))
	sb.WriteString(fmt.Sprintf("Unique archived URLs: %d\n", len(originals)))
	sb.WriteString(fmt.Sprintf("High-interest (params, secrets, config, admin): %d\n", len(interesting)))
	if len(interesting) > 0 {
		sb.WriteString("\nHigh-interest URLs:\n")
		for i, u := range interesting {
			if i >= 40 {
				sb.WriteString(fmt.Sprintf("  … +%d more\n", len(interesting)-40))
				break
			}
			sb.WriteString("  " + u + "\n")
		}
	}
	sb.WriteString("\nSample archived URLs:\n")
	for i, u := range originals {
		if i >= 30 {
			sb.WriteString(fmt.Sprintf("  … +%d more\n", len(originals)-30))
			break
		}
		sb.WriteString("  " + u + "\n")
	}
	data := map[string]interface{}{
		"domain":          domain,
		"unique_urls":     len(originals),
		"interesting":     capList(interesting, 80),
		"sample_archived": capList(originals, 80),
	}
	return &OSINTResult{Source: "wayback", Target: domain, Data: data, Summary: sb.String()}, nil
}

func sortedBoolKeys(m map[string]bool, limit int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func capList(in []string, limit int) []string {
	if limit > 0 && len(in) > limit {
		return in[:limit]
	}
	return in
}
