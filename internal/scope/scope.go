package scope

import (
	"net"
	"net/url"
	"regexp"
	"strings"
)

type Scope struct {
	raw    []string
	exact  map[string]bool
	suffix []string
	cidrs  []*net.IPNet
}

var (
	targetKeySet = []string{"target", "host", "url", "domain", "ip", "endpoint", "rhost", "rhosts", "targets", "hosts", "urls"}
	skipKeyParts = []string{"wordlist", "wordlists", "path", "file", "dir", "output", "proxy", "lhost", "listen", "callback", "webhook", "oast", "collaborator", "payload_out", "download"}
	hostnameRe   = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9._-]*[a-zA-Z0-9])?$`)
	urlRe        = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^\s"'` + "`" + `<>]+`)
	ipv4Re       = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
)

func Parse(patterns []string) *Scope {
	s := &Scope{exact: map[string]bool{}}
	for _, raw := range patterns {
		for _, p := range strings.FieldsFunc(raw, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\n' || r == '\t' || r == ';'
		}) {
			p = strings.ToLower(strings.TrimSpace(p))
			if p == "" {
				continue
			}
			if strings.Contains(p, "://") {
				p = ExtractHost(p)
				if p == "" {
					continue
				}
			}
			if host, _, err := net.SplitHostPort(p); err == nil {
				p = host
			}
			switch {
			case strings.HasPrefix(p, "*."):
				if !hostnameRe.MatchString(p[2:]) {
					continue
				}
				s.suffix = append(s.suffix, p[1:])
			default:
				if _, ipnet, err := net.ParseCIDR(p); err == nil {
					s.cidrs = append(s.cidrs, ipnet)
					break
				}
				if ip := net.ParseIP(p); ip != nil {
					s.exact[ip.String()] = true
					break
				}
				host := strings.TrimSuffix(p, ".")
				if !hostnameRe.MatchString(host) || !strings.Contains(host, ".") {
					continue
				}
				s.exact[host] = true
				s.suffix = append(s.suffix, "."+host)
			}
			s.raw = append(s.raw, p)
		}
	}
	return s
}

func (s *Scope) Configured() bool {
	return s != nil && (len(s.exact) > 0 || len(s.suffix) > 0 || len(s.cidrs) > 0)
}

func (s *Scope) Summary() string {
	if !s.Configured() {
		return "(unrestricted)"
	}
	return strings.Join(s.raw, ", ")
}

func (s *Scope) Allows(target string) bool {
	host := ExtractHost(target)
	if host == "" {
		trimmed := strings.ToLower(strings.TrimSpace(target))
		if trimmed == "localhost" || isLoopback(trimmed) {
			return true
		}
		if hostnameRe.MatchString(trimmed) {
			return !s.Configured()
		}
		return true
	}
	hl := strings.ToLower(host)
	if hl == "localhost" || isLoopback(hl) {
		return true
	}
	if !s.Configured() {
		return true
	}
	if s.exact[hl] {
		return true
	}
	for _, suf := range s.suffix {
		if strings.HasSuffix(hl, suf) {
			return true
		}
	}
	if ip := net.ParseIP(hl); ip != nil {
		for _, n := range s.cidrs {
			if n.Contains(ip) {
				return true
			}
		}
	}
	if _, ipnet, err := net.ParseCIDR(hl); err == nil && s.cidrAllowed(ipnet) {
		return true
	}
	return false
}

func (s *Scope) cidrAllowed(target *net.IPNet) bool {
	last := lastIP(target)
	for _, n := range s.cidrs {
		if n.Contains(target.IP) && n.Contains(last) {
			return true
		}
	}
	return false
}

func lastIP(n *net.IPNet) net.IP {
	ip := n.IP.To4()
	if ip == nil {
		ip = n.IP.To16()
	}
	if ip == nil {
		return n.IP
	}
	last := make(net.IP, len(ip))
	for i := range ip {
		last[i] = ip[i] | ^n.Mask[i]
	}
	return last
}

func isLoopback(host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func ExtractHost(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" {
		return ""
	}
	if ip := net.ParseIP(v); ip != nil {
		return v
	}
	if _, ipnet, err := net.ParseCIDR(v); err == nil {
		return ipnet.String()
	}
	if strings.Contains(v, "://") {
		if u, err := url.Parse(v); err == nil && u.Hostname() != "" {
			return strings.ToLower(u.Hostname())
		}
		return ""
	}
	if strings.HasPrefix(v, "/") || strings.HasPrefix(v, ".") || strings.HasPrefix(v, "~") {
		return ""
	}
	if !strings.Contains(v, ".") && !strings.Contains(v, ":") {
		return ""
	}
	if host, _, err := net.SplitHostPort(v); err == nil {
		return strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	}
	if strings.Contains(v, "/") {
		return ""
	}
	v = strings.TrimSuffix(v, ".")
	if !hostnameRe.MatchString(v) {
		return ""
	}
	return strings.ToLower(v)
}

func (s *Scope) Targets(args map[string]any) []string {
	var out []string
	walkTargets(args, "", func(key, value string) {
		if !isTargetKey(key) {
			return
		}
		if host := ExtractHost(value); host != "" {
			out = append(out, host)
			return
		}
		trimmed := strings.ToLower(strings.TrimSpace(value))
		if hostnameRe.MatchString(trimmed) && !strings.ContainsAny(trimmed, "/\\") {
			out = append(out, trimmed)
		}
	})
	return dedupe(out)
}

func (s *Scope) Check(args map[string]any) []string {
	if !s.Configured() {
		return nil
	}
	var violations []string
	for _, t := range s.Targets(args) {
		if !s.Allows(t) {
			violations = append(violations, t)
		}
	}
	return dedupe(violations)
}

func (s *Scope) CheckCommand(cmd string) []string {
	if !s.Configured() {
		return nil
	}
	var violations []string
	for _, t := range s.commandTargets(cmd) {
		if !s.Allows(t) {
			violations = append(violations, t)
		}
	}
	return dedupe(violations)
}

func (s *Scope) commandTargets(cmd string) []string {
	var out []string
	for _, m := range urlRe.FindAllString(cmd, -1) {
		if host := ExtractHost(m); host != "" {
			out = append(out, host)
		}
	}
	for _, m := range ipv4Re.FindAllString(cmd, -1) {
		out = append(out, m)
	}
	return out
}

func walkTargets(v any, key string, fn func(key, value string)) {
	switch t := v.(type) {
	case string:
		fn(key, t)
	case map[string]any:
		for k, val := range t {
			walkTargets(val, k, fn)
		}
	case []any:
		for _, item := range t {
			walkTargets(item, key, fn)
		}
	case []string:
		for _, item := range t {
			walkTargets(item, key, fn)
		}
	}
}

func isTargetKey(key string) bool {
	k := strings.ToLower(key)
	for _, skip := range skipKeyParts {
		if strings.Contains(k, skip) {
			return false
		}
	}
	for _, want := range targetKeySet {
		if k == want || strings.HasSuffix(k, "_"+want) {
			return true
		}
	}
	return false
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range in {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}
