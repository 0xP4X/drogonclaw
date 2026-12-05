package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/openai/openai-go"
)

// unavailableModels remembers models that failed with a definitive
// availability error (HTTP 404/410) during this session, so the TUI picker can
// mark them instead of letting the operator re-pick a retired model.
var unavailableModels = struct {
	sync.RWMutex
	reasons map[string]string
}{reasons: make(map[string]string)}

// NoteModelUnavailable records a model as unusable for the remainder of the
// session. reason is a short human-readable explanation.
func NoteModelUnavailable(model, reason string) {
	model = strings.TrimSpace(model)
	if model == "" {
		return
	}
	unavailableModels.Lock()
	defer unavailableModels.Unlock()
	unavailableModels.reasons[model] = reason
}

// ModelUnavailableReason returns the recorded unavailability reason, or "".
func ModelUnavailableReason(model string) string {
	unavailableModels.RLock()
	defer unavailableModels.RUnlock()
	return unavailableModels.reasons[strings.TrimSpace(model)]
}

// MarkModelAvailable clears any recorded unavailability after a successful call.
func MarkModelAvailable(model string) {
	unavailableModels.Lock()
	defer unavailableModels.Unlock()
	delete(unavailableModels.reasons, strings.TrimSpace(model))
}

// providerErrorBody extracts the JSON body of an API error response. The SDK
// consumes most error bodies, but providers returning application/problem+json
// (NVIDIA NIM, Gateways) leave the body readable.
func providerErrorBody(apiErr *openai.Error) string {
	if apiErr == nil {
		return ""
	}
	if body := strings.TrimSpace(apiErr.RawJSON()); body != "" {
		return body
	}
	if apiErr.Response != nil && apiErr.Response.Body != nil {
		raw, err := io.ReadAll(io.LimitReader(apiErr.Response.Body, 4096))
		if err == nil {
			if body := strings.TrimSpace(string(raw)); body != "" {
				return body
			}
		}
	}
	return ""
}

// providerErrorDetail pulls the most useful single line out of an API error
// body: the provider's "detail" (RFC 9457) or "message" field when present,
// otherwise the raw body.
func providerErrorDetail(apiErr *openai.Error) string {
	body := providerErrorBody(apiErr)
	if body == "" {
		return ""
	}
	var m map[string]any
	if json.Unmarshal([]byte(body), &m) == nil {
		for _, key := range []string{"detail", "message", "title", "error"} {
			switch v := m[key].(type) {
			case string:
				if strings.TrimSpace(v) != "" {
					return strings.TrimSpace(v)
				}
			case map[string]any:
				if msg, ok := v["message"].(string); ok && strings.TrimSpace(msg) != "" {
					return strings.TrimSpace(msg)
				}
			}
		}
	}
	return body
}

// endpointNotFoundError reports a 404 that does not name a model. That is a
// wrong base URL or path, not a retired model, so the model must not be
// flagged in the picker and the operator needs the URL that was actually hit.
func endpointNotFoundError(apiErr *openai.Error) error {
	where := "the configured endpoint"
	if apiErr.Request != nil && apiErr.Request.URL != nil {
		u := apiErr.Request.URL
		where = u.Scheme + "://" + u.Host + u.Path
	}
	return fmt.Errorf("endpoint not found (HTTP %d) at %s — check the base URL; Anthropic's OpenAI-compatible base must end in /v1 (ANTHROPIC_BASE_URL=https://api.anthropic.com/v1)", apiErr.StatusCode, where)
}

// classifyLLMError converts a raw SDK error into an actionable message and,
// for definitive availability failures, records the model so the picker can
// flag it. It returns the original error untouched when nothing more useful
// can be said.
func classifyLLMError(model string, err error) error {
	if err == nil {
		return nil
	}
	var apiErr *openai.Error
	if !errors.As(err, &apiErr) {
		return err
	}
	detail := providerErrorDetail(apiErr)
	suffix := ""
	if detail != "" {
		if len(detail) > 220 {
			detail = detail[:220] + "…"
		}
		suffix = ": " + detail
	}
	switch apiErr.StatusCode {
	case http.StatusNotFound, http.StatusGone:
		if !strings.Contains(strings.ToLower(detail), "model") {
			return endpointNotFoundError(apiErr)
		}
		reason := "unavailable (HTTP " + fmt.Sprint(apiErr.StatusCode) + ")"
		if detail != "" {
			reason = detail
		}
		NoteModelUnavailable(model, reason)
		return fmt.Errorf("model %q is not available on this provider (HTTP %d)%s — models get retired; run /models to pick a live one", model, apiErr.StatusCode, suffix)
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("provider rejected the request (HTTP %d)%s — check the API key via /setup", apiErr.StatusCode, suffix)
	case http.StatusTooManyRequests:
		return fmt.Errorf("provider rate limit hit (HTTP 429)%s — wait a moment or switch model with /models", suffix)
	case http.StatusBadRequest:
		return fmt.Errorf("provider rejected the request (HTTP 400)%s", suffix)
	default:
		if apiErr.StatusCode >= 500 {
			return fmt.Errorf("provider-side error (HTTP %d)%s", apiErr.StatusCode, suffix)
		}
	}
	if detail != "" {
		return fmt.Errorf("%w — %s", err, detail)
	}
	return err
}
