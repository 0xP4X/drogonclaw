package intel

import "testing"

func TestParseURLScanSearch(t *testing.T) {
	body := []byte(`{"total":42,"results":[
		{"page":{"url":"https://app.example.com/login","domain":"app.example.com","ip":"203.0.113.5","asn":"AS13335","asnname":"CLOUDFLARENET","server":"nginx"},"task":{"url":"https://urlscan.io/result/abc","time":"2026-01-01T00:00:00Z"}},
		{"page":{"url":"https://app.example.com/login","domain":"app.example.com","ip":"203.0.113.5","server":"nginx"},"task":{}},
		{"page":{"url":"https://cdn.example.com/","domain":"cdn.example.com","ip":"198.51.100.7","server":"cloudflare"},"task":{}}
	]}`)
	res, err := parseURLScanSearch("example.com", body)
	if err != nil {
		t.Fatal(err)
	}
	if res.Source != "urlscan" || res.Target != "example.com" {
		t.Errorf("source=%s target=%s", res.Source, res.Target)
	}
	urls, _ := res.Data["page_urls"].([]string)
	if len(urls) != 2 {
		t.Fatalf("page_urls = %v", urls)
	}
	ips, _ := res.Data["ips"].([]string)
	if len(ips) != 2 || ips[0] != "198.51.100.7" || ips[1] != "203.0.113.5" {
		t.Errorf("ips = %v", ips)
	}
	if res.Data["scan_count"].(int) != 3 {
		t.Errorf("scan_count = %v", res.Data["scan_count"])
	}
}

func TestParseURLScanSearchInvalid(t *testing.T) {
	if _, err := parseURLScanSearch("example.com", []byte("not json")); err == nil {
		t.Fatal("expected decode error")
	}
}

func TestParseWaybackCDX(t *testing.T) {
	body := []byte(`[["original","timestamp","statuscode"],
		["https://example.com/","20200101000000","200"],
		["https://example.com/.env","20210101000000","200"],
		["https://example.com/app?debug=1","20220101000000","200"],
		["https://example.com/","20230101000000","200"]]`)
	res, err := parseWaybackCDX("example.com", body)
	if err != nil {
		t.Fatal(err)
	}
	if res.Source != "wayback" {
		t.Errorf("source = %s", res.Source)
	}
	if res.Data["unique_urls"].(int) != 3 {
		t.Errorf("unique_urls = %v", res.Data["unique_urls"])
	}
	interesting, _ := res.Data["interesting"].([]string)
	if len(interesting) != 2 {
		t.Fatalf("interesting = %v", interesting)
	}
	sample, _ := res.Data["sample_archived"].([]string)
	if len(sample) != 3 {
		t.Errorf("sample = %v", sample)
	}
}

func TestParseWaybackCDXInvalid(t *testing.T) {
	if _, err := parseWaybackCDX("example.com", []byte("{}")); err == nil {
		t.Fatal("expected decode error")
	}
}
