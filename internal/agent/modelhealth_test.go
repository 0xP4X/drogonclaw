package agent

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/openai/openai-go"
)

func testAPIError(status int, body string) *openai.Error {
	return &openai.Error{
		StatusCode: status,
		Response: &http.Response{
			StatusCode: status,
			Body:       io.NopCloser(strings.NewReader(body)),
		},
	}
}

func TestClassifyLLMErrorMarksRetiredModel(t *testing.T) {
	const model = "openai/gpt-oss-120b"
	t.Cleanup(func() { MarkModelAvailable(model) })

	err := classifyLLMError(model, testAPIError(http.StatusGone, `{"detail":"The model 'openai/gpt-oss-120b' has reached its end of life."}`))
	if err == nil {
		t.Fatal("expected a classified error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "is not available") || !strings.Contains(msg, "/models") {
		t.Fatalf("message must tell the operator what to do, got: %v", err)
	}
	if !strings.Contains(msg, "end of life") {
		t.Fatalf("provider detail must be surfaced, got: %v", err)
	}
	if got := ModelUnavailableReason(model); !strings.Contains(got, "end of life") {
		t.Fatalf("unavailability reason must be recorded, got %q", got)
	}
}

func TestClassifyLLMErrorAuthDoesNotMarkModel(t *testing.T) {
	const model = "vendor/model"
	err := classifyLLMError(model, testAPIError(http.StatusUnauthorized, `{"message":"Invalid API key"}`))
	if err == nil || !strings.Contains(err.Error(), "check the API key") {
		t.Fatalf("401 must point at the API key, got: %v", err)
	}
	if ModelUnavailableReason(model) != "" {
		t.Fatal("auth failures must not mark the model unavailable")
	}
}

func TestClassifyLLMErrorRateLimit(t *testing.T) {
	const model = "vendor/model"
	err := classifyLLMError(model, testAPIError(http.StatusTooManyRequests, `{"message":"slow down"}`))
	if err == nil || !strings.Contains(err.Error(), "rate limit") {
		t.Fatalf("429 must be explained, got: %v", err)
	}
	if ModelUnavailableReason(model) != "" {
		t.Fatal("rate limits must not mark the model unavailable")
	}
}

func TestClassifyLLMErrorPassthrough(t *testing.T) {
	orig := errors.New("network down")
	if got := classifyLLMError("m", orig); got != orig {
		t.Fatalf("non-SDK errors must pass through untouched, got %v", got)
	}
	if got := classifyLLMError("m", nil); got != nil {
		t.Fatalf("nil must stay nil, got %v", got)
	}
}

func TestProviderErrorDetailPrefersStructuredFields(t *testing.T) {
	if got := providerErrorDetail(testAPIError(404, `{"title":"Not found","detail":"Function 'x'"}`)); got != "Function 'x'" {
		t.Fatalf("expected detail field, got %q", got)
	}
	if got := providerErrorDetail(testAPIError(500, `{"error":{"message":"upstream broke"}}`)); got != "upstream broke" {
		t.Fatalf("expected error.message, got %q", got)
	}
	if got := providerErrorDetail(testAPIError(500, "plain text failure")); got != "plain text failure" {
		t.Fatalf("expected raw body fallback, got %q", got)
	}
	if got := providerErrorDetail(nil); got != "" {
		t.Fatalf("nil error must yield empty detail, got %q", got)
	}
}

func TestModelUnavailableRegistryRoundTrip(t *testing.T) {
	const model = "vendor/roundtrip"
	MarkModelAvailable(model)
	if ModelUnavailableReason(model) != "" {
		t.Fatal("cleanup failed")
	}
	NoteModelUnavailable(model, "gone")
	if ModelUnavailableReason(model) != "gone" {
		t.Fatalf("reason lost, got %q", ModelUnavailableReason(model))
	}
	MarkModelAvailable(model)
	if ModelUnavailableReason(model) != "" {
		t.Fatal("MarkModelAvailable must clear the record")
	}
	NoteModelUnavailable("   ", "x")
	if ModelUnavailableReason("") != "" {
		t.Fatal("blank model names must be ignored")
	}
}

func TestClassifyLLM404WithoutModelMentionIsEndpointError(t *testing.T) {
	const model = "claude-haiku-5-5"
	t.Cleanup(func() { MarkModelAvailable(model) })

	err := classifyLLMError(model, testAPIError(http.StatusNotFound, `{"error":{"type":"not_found_error","message":"Not Found"}}`))
	if err == nil || !strings.Contains(err.Error(), "endpoint not found") || !strings.Contains(err.Error(), "/v1") {
		t.Fatalf("404 without a model mention must report the endpoint, got: %v", err)
	}
	if strings.Contains(err.Error(), "not available") {
		t.Fatalf("endpoint 404 must not be reported as a retired model: %v", err)
	}
	if ModelUnavailableReason(model) != "" {
		t.Fatal("endpoint 404 must not mark the model unavailable")
	}
}
