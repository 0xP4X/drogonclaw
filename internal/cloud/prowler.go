package cloud

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/0xP4X/drogonclaw-go/internal/sandbox"
	"github.com/0xP4X/drogonclaw-go/internal/shellutil"
)

// Provider enumerates the CSPM providers Prowler supports. DrogonClaw's
// existing aws.go covers only AWS IAM enumeration; this wrapper extends the
// cloud package to multi-cloud posture management by orchestrating Prowler
// (wrapped, never forked) so we absorb its 1000+ checks without duplicating them.
type Provider string

const (
	ProviderAWS        Provider = "aws"
	ProviderAzure      Provider = "azure"
	ProviderGCP        Provider = "gcp"
	ProviderKubernetes Provider = "kubernetes"
)

// Options controls a single Prowler scan.
type Options struct {
	// Account / subscription / project id (provider-specific). Optional; when
	// empty Prowler uses the credentials already present in the sandbox.
	Account string
	// Region narrows the scan (AWS/Azure/GCP). Optional.
	Region string
	// OutDir is where Prowler writes its JSON inside the sandbox.
	OutDir string
	// Env carries provider credentials as environment variables that are
	// exported into the sandbox before the scan (e.g. AWS_ACCESS_KEY_ID, …).
	// They are never persisted to disk by DrogonClaw.
	Env map[string]string
}

// Finding is one Prowler result, mapped to DrogonClaw's finding shape.
type Finding struct {
	Provider string
	Account  string
	CheckID  string
	Status   string // FAIL | PASS | INFO | MANUAL
	Severity string // critical | high | medium | low | informational
	Service  string
	Region   string
	Resource string
	Message  string
}

// RunProwler executes Prowler against a provider inside the sandbox and returns
// parsed FAIL findings. Prowler must be installed in the sandbox image
// (pip install prowler); this function orchestrates it, it does not reimplement
// any checks.
func RunProwler(ctx context.Context, sb *sandbox.Docker, provider Provider, opts Options) ([]Finding, error) {
	if sb == nil {
		return nil, fmt.Errorf("no sandbox configured; prowler runs inside the sandbox")
	}
	if opts.OutDir == "" {
		opts.OutDir = "/workspace/prowler_output"
	}
	switch provider {
	case ProviderAWS, ProviderAzure, ProviderGCP, ProviderKubernetes:
	default:
		return nil, fmt.Errorf("unsupported prowler provider %q", provider)
	}

	// Prowler must be present. Do not silently report "no findings" when the
	// tool was never installed or the scan never ran.
	if out, err := sb.Execute(ctx, "command -v prowler >/dev/null 2>&1 && echo PROWLER_OK || echo PROWLER_MISSING"); err != nil || !strings.Contains(out, "PROWLER_OK") {
		return nil, fmt.Errorf("prowler is not installed in the sandbox (pip install prowler)")
	}

	var b strings.Builder
	for k, v := range opts.Env {
		if !envKeyRe.MatchString(k) {
			return nil, fmt.Errorf("invalid environment variable name %q", k)
		}
		b.WriteString(fmt.Sprintf("export %s=%q && ", k, v))
	}
	args := fmt.Sprintf("prowler %s scan --status FAIL --output-format json -F %s/results.json", string(provider), shellutil.Quote(opts.OutDir+"/results.json"))
	if opts.Account != "" {
		args += " --account " + shellutil.Quote(opts.Account)
	}
	if opts.Region != "" {
		args += " --region " + shellutil.Quote(opts.Region)
	}
	scanCmd := fmt.Sprintf("%smkdir -p %s && rm -f %s && %s; echo \"PROWLER_EXIT=$?\"",
		b.String(), shellutil.Quote(opts.OutDir), shellutil.Quote(opts.OutDir+"/results.json"), args)

	out, err := sb.Execute(ctx, scanCmd)
	if err != nil {
		return nil, fmt.Errorf("prowler run failed: %w\nOutput: %s", err, out)
	}
	exitCode := ""
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "PROWLER_EXIT=") {
			exitCode = strings.TrimPrefix(line, "PROWLER_EXIT=")
		}
	}
	if exitCode == "" {
		return nil, fmt.Errorf("prowler produced no exit marker; treating scan as failed:\n%s", out)
	}
	if exitCode != "0" && exitCode != "3" {
		return nil, fmt.Errorf("prowler exited with status %s:\n%s", exitCode, out)
	}

	raw, err := sb.Execute(ctx, "cat "+shellutil.Quote(opts.OutDir+"/results.json"))
	if err != nil {
		return nil, fmt.Errorf("reading prowler results: %w\nOutput: %s", err, raw)
	}
	if strings.TrimSpace(raw) == "" {
		return nil, fmt.Errorf("prowler wrote no results.json; scan output:\n%s", out)
	}
	findings, parseErr := parseProwlerJSONStrict(raw, string(provider), opts.Account)
	if parseErr != nil {
		return nil, fmt.Errorf("could not parse prowler results: %w", parseErr)
	}
	return findings, nil
}

var envKeyRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// parseProwlerJSONStrict is parseProwlerJSON but reports malformed output
// instead of silently returning zero findings.
func parseProwlerJSONStrict(raw, provider, account string) ([]Finding, error) {
	var rows []map[string]any
	if err := json.Unmarshal([]byte(raw), &rows); err != nil {
		return nil, err
	}
	return parseProwlerRows(rows, provider, account), nil
}

// parseProwlerJSON tolerates schema drift across Prowler versions by reading
// findings as generic maps and extracting the common fields.
func parseProwlerJSON(raw, provider, account string) []Finding {
	var rows []map[string]any
	if err := json.Unmarshal([]byte(raw), &rows); err != nil {
		return nil
	}
	return parseProwlerRows(rows, provider, account)
}

func parseProwlerRows(rows []map[string]any, provider, account string) []Finding {
	var out []Finding
	for _, row := range rows {
		status := str(row["Status"])
		if status == "" {
			status = str(row["StatusReason"])
		}
		if strings.EqualFold(status, "PASS") || strings.EqualFold(status, "INFO") {
			continue // report only FAIL/MANUAL by default
		}
		f := Finding{
			Provider: provider,
			Account:  orDefault(account, str(row["AccountId"]), str(row["SubscriptionId"]), str(row["ProjectId"])),
			CheckID:  orDefault(str(row["CheckID"]), str(row["CheckId"]), str(row["Check"])),
			Status:   status,
			Severity: str(row["Severity"]),
			Service:  str(row["ServiceName"]),
			Region:   str(row["Region"]),
			Resource: orDefault(str(row["ResourceId"]), str(row["ResourceArn"]), str(row["Resource"])),
		}
		if info, ok := row["FindingInfo"].(map[string]any); ok {
			f.Message = str(info["Description"])
		}
		if f.Message == "" {
			f.Message = orDefault(str(row["Message"]), str(row["Description"]))
		}
		out = append(out, f)
	}
	return out
}

func str(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case float64:
		return fmt.Sprintf("%.0f", x)
	default:
		return ""
	}
}

func orDefault(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
