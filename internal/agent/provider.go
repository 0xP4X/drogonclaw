package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/0xP4X/drogonclaw-go/internal/config"
	"github.com/0xP4X/drogonclaw-go/internal/memory"
	"github.com/0xP4X/drogonclaw-go/internal/opsec"
	"github.com/openai/openai-go"
	"github.com/openai/openai-go/option"
	"github.com/openai/openai-go/packages/respjson"
)

// Provider wraps the OpenAI-compatible client for all LLM providers.
type Provider struct {
	client       *openai.Client
	model        string
	fastModel    string
	fastExplicit bool
	provider     string
	baseURL      string
	apiKey       string
	onUsage      func(model string, prompt, completion int64)
}

var providerXMLTagRegex = regexp.MustCompile(`(?s)<environment_details>.*?</environment_details>|<[^>]+>`)

func stripProviderXMLTags(s string) string {
	return providerXMLTagRegex.ReplaceAllString(s, "")
}

// inlineThinkingRegex captures reasoning that models emit inside content tags
// instead of a dedicated reasoning field (DeepSeek/QwQ style).
var inlineThinkingRegex = regexp.MustCompile(`(?s)<(?:thinking|reasoning)>(.*?)</(?:thinking|reasoning)>`)

// extractInlineReasoning splits <thinking>/<reasoning> blocks out of content so
// they can be displayed as a thinking block instead of being discarded by the
// tag stripper.
func extractInlineReasoning(content string) (cleaned, reasoning string) {
	matches := inlineThinkingRegex.FindAllStringSubmatch(content, -1)
	if len(matches) == 0 {
		return content, ""
	}
	parts := make([]string, 0, len(matches))
	for _, m := range matches {
		if s := strings.TrimSpace(m[1]); s != "" {
			parts = append(parts, s)
		}
	}
	cleaned = inlineThinkingRegex.ReplaceAllString(content, "")
	return cleaned, strings.Join(parts, "\n\n")
}

// reasoningFromExtra reads provider-specific reasoning fields the OpenAI SDK
// does not type (reasoning_content on NVIDIA NIM / DeepSeek / OpenRouter,
// reasoning on some gateways). Untyped extras carry Valid()==false but a
// populated Raw(), so only Raw is consulted.
func reasoningFromExtra(fields map[string]respjson.Field) string {
	for _, key := range []string{"reasoning_content", "reasoning"} {
		f, ok := fields[key]
		if !ok {
			continue
		}
		raw := strings.TrimSpace(f.Raw())
		if raw == "" || raw == "null" {
			continue
		}
		var s string
		if json.Unmarshal([]byte(raw), &s) == nil {
			if strings.TrimSpace(s) != "" {
				return s
			}
			continue
		}
		return strings.Trim(raw, `"`)
	}
	return ""
}

// NewProvider constructs the LLM client, pointing to the correct provider base URL.
func NewProvider(cfg *config.Manager) *Provider {
	primary := cfg.GetModel()
	fast := cfg.GetFastModel()
	p := &Provider{
		model:        primary,
		fastModel:    fast,
		fastExplicit: fast != "" && fast != primary,
		provider:     cfg.GetProvider(),
		baseURL:      cfg.GetBaseURL(),
		apiKey:       cfg.GetAPIKey(),
	}

	opts := []option.RequestOption{
		option.WithAPIKey(p.apiKey),
		option.WithBaseURL(p.baseURL),
	}

	// OpenRouter requires these headers for ranking/analytics
	if cfg.GetProvider() == "openrouter" {
		opts = append(opts,
			option.WithHeader("HTTP-Referer", "https://drogonclaw.xyz"),
			option.WithHeader("X-Title", "DrogonClaw"),
		)
	}
	if cfg.GetProvider() == "anthropic" {
		opts = append(opts, option.WithHeader("anthropic-version", "2023-06-01"))
	}

	client := openai.NewClient(opts...)
	p.client = &client
	return p
}

// SetUsageCallback registers a hook that fires after every successful LLM
// call with the model name and token counts. Used by internal/billing to
// track session cost without coupling Provider to a specific billing impl.
func (p *Provider) SetUsageCallback(fn func(model string, prompt, completion int64)) {
	p.onUsage = fn
}

// GetModel returns the model name being used by this provider.
func (p *Provider) GetModel() string {
	return p.model
}

// SetModel hot-swaps the active model mid-session (e.g. via /models). When no
// distinct fast/cheap tier was configured, the fast tier follows the primary
// model instead of staying pinned to the previously active one.
func (p *Provider) SetModel(model string) {
	m := strings.TrimSpace(model)
	if m == "" {
		return
	}
	p.model = m
	if !p.fastExplicit {
		p.fastModel = m
	}
}

// ListModels fetches available model IDs from the provider's /models endpoint.
// Falls back to a local static list when the endpoint is unavailable.
func (p *Provider) ListModels(ctx context.Context) ([]string, error) {
	if p.provider == "anthropic" {
		return config.AnthropicModels(p.baseURL, p.apiKey)
	}
	cctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	page, err := p.client.Models.List(cctx)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, m := range page.Data {
		if id := strings.TrimSpace(m.ID); id != "" {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("no models returned")
	}
	return ids, nil
}

func (p *Provider) recordUsage(model string, prompt, completion int64) {
	if p.onUsage != nil {
		p.onUsage(model, prompt, completion)
	}
}

// CompletionResponse from the LLM.
type CompletionResponse struct {
	Message   openai.ChatCompletionMessage
	ToolCalls []openai.ChatCompletionMessageToolCall
	// Reasoning carries model thinking text when the provider exposes it.
	Reasoning string
	// FinishReason is the provider's stop reason ("stop", "length", ...).
	FinishReason string
}

// Complete sends messages to the LLM and returns the response.
// Non-streaming: used during tool-calling loops where we need the full response.
func (p *Provider) Complete(ctx context.Context, messages []openai.ChatCompletionMessageParamUnion, tools []openai.ChatCompletionToolParam) (*CompletionResponse, error) {
	return p.complete(ctx, p.model, messages, tools)
}

// CompleteFast sends messages to the LLM using the fast/cheap tier when one is
// configured; otherwise it falls back to the primary model. It is intended for
// high-volume, low-stakes turns (parsing recon/scan output) where latency and
// cost dominate over reasoning depth.
func (p *Provider) CompleteFast(ctx context.Context, messages []openai.ChatCompletionMessageParamUnion, tools []openai.ChatCompletionToolParam) (*CompletionResponse, error) {
	return p.complete(ctx, p.fastModel, messages, tools)
}

// HasFast reports whether a distinct fast/cheap model tier is configured.
func (p *Provider) HasFast() bool {
	return p.fastModel != "" && p.fastModel != p.model
}

// maxContinuations bounds how many times a reply cut off at the output limit
// is continued. A report that still does not finish after this many rounds is
// returned as it is, so the operator sees what was produced.
const maxContinuations = 3

// complete returns a full reply. A text reply that stops at the provider's
// output limit (finish_reason "length") is continued, so long reports are not
// cut mid-sentence. Tool-call replies are never continued.
func (p *Provider) complete(ctx context.Context, model string, messages []openai.ChatCompletionMessageParamUnion, tools []openai.ChatCompletionToolParam) (*CompletionResponse, error) {
	resp, err := p.completeOnce(ctx, model, messages, tools)
	if err != nil {
		return nil, err
	}
	for round := 0; round < maxContinuations && resp.FinishReason == "length" && len(resp.ToolCalls) == 0; round++ {
		next := make([]openai.ChatCompletionMessageParamUnion, 0, len(messages)+2)
		next = append(next, messages...)
		next = append(next, resp.Message.ToParam(), openai.UserMessage("Continue exactly where you stopped. Do not repeat anything already written."))
		more, err := p.completeOnce(ctx, model, next, nil)
		if err != nil {
			break
		}
		resp.Message.Content += more.Message.Content
		resp.FinishReason = more.FinishReason
	}
	return resp, nil
}

// maxOutputTokens is the per-reply output budget sent to the provider. Without
// it, providers apply small defaults that cut long reports short.
func maxOutputTokens() int64 {
	if v := strings.TrimSpace(os.Getenv("DROGONCLAW_MAX_OUTPUT_TOKENS")); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			return n
		}
	}
	return 16384
}

func (p *Provider) completeOnce(ctx context.Context, model string, messages []openai.ChatCompletionMessageParamUnion, tools []openai.ChatCompletionToolParam) (*CompletionResponse, error) {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		params := openai.ChatCompletionNewParams{
			Model:     model,
			Messages:  providerSafe(messages),
			MaxTokens: openai.Int(maxOutputTokens()),
		}
		if len(tools) > 0 {
			params.Tools = tools
		}

		resp, err := p.client.Chat.Completions.New(ctx, params)
		if err == nil {
			MarkModelAvailable(model)
			if len(resp.Choices) == 0 {
				return nil, fmt.Errorf("LLM returned no choices")
			}
			choice := resp.Choices[0]
			reasoning := reasoningFromExtra(choice.Message.JSON.ExtraFields)
			if choice.Message.Content != "" {
				cleaned, inline := extractInlineReasoning(choice.Message.Content)
				if inline != "" {
					if reasoning != "" {
						reasoning += "\n\n" + inline
					} else {
						reasoning = inline
					}
				}
				choice.Message.Content = stripProviderXMLTags(cleaned)
			}
			if resp.Usage.TotalTokens > 0 {
				p.recordUsage(model, resp.Usage.PromptTokens, resp.Usage.CompletionTokens)
			}
			return &CompletionResponse{
				Message:      choice.Message,
				ToolCalls:    choice.Message.ToolCalls,
				Reasoning:    reasoning,
				FinishReason: string(choice.FinishReason),
			}, nil
		}

		lastErr = err
		if !isRetryableLLMError(err) || attempt == 2 {
			break
		}
		if err := sleepWithContext(ctx, retryBackoffForErr(attempt, err)); err != nil {
			return nil, err
		}
	}

	if lastErr != nil {
		return nil, classifyLLMError(model, lastErr)
	}
	return nil, fmt.Errorf("LLM completion failed after retries: %w", lastErr)
}

// CompleteText is a convenience function that sends messages and returns just the string content.
func (p *Provider) CompleteText(ctx context.Context, messages []openai.ChatCompletionMessageParamUnion) (string, error) {
	resp, err := p.Complete(ctx, messages, nil)
	if err != nil {
		return "", err
	}
	return stripProviderXMLTags(resp.Message.Content), nil
}

// StreamFinal streams the final text response (no tools) token by token.
// onReasoning, when non-nil, receives incremental reasoning deltas from
// providers that stream them (e.g. reasoning_content).
func (p *Provider) StreamFinal(ctx context.Context, messages []openai.ChatCompletionMessageParamUnion, onToken func(string), onReasoning func(string)) (string, error) {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		stream := p.client.Chat.Completions.NewStreaming(ctx, openai.ChatCompletionNewParams{
			Model:    p.model,
			Messages: providerSafe(messages),
		})

		var sb strings.Builder
		for stream.Next() {
			chunk := stream.Current()
			if len(chunk.Choices) > 0 {
				delta := chunk.Choices[0].Delta
				if r := reasoningFromExtra(delta.JSON.ExtraFields); r != "" && onReasoning != nil {
					onReasoning(r)
				}
				if delta.Content != "" {
					clean := stripProviderXMLTags(delta.Content)
					sb.WriteString(clean)
					onToken(clean)
				}
			}
		}
		if err := stream.Err(); err != nil {
			lastErr = err
			if !isRetryableLLMError(err) || attempt == 2 || sb.Len() > 0 {
				return sb.String(), fmt.Errorf("stream error: %w", classifyLLMError(p.model, err))
			}
			if err := sleepWithContext(ctx, retryBackoffForErr(attempt, err)); err != nil {
				return sb.String(), err
			}
			continue
		}
		MarkModelAvailable(p.model)
		if last := stream.Current(); last.Usage.TotalTokens > 0 {
			p.recordUsage(p.model, last.Usage.PromptTokens, last.Usage.CompletionTokens)
		}
		return sb.String(), nil
	}
	return "", fmt.Errorf("stream error after retries: %w", classifyLLMError(p.model, lastErr))
}

// Ping tests connectivity to the LLM provider.
func (p *Provider) Ping(ctx context.Context) error {
	// Ping the models endpoint rather than generating a completion
	// This avoids 504 timeouts on cold models (e.g. NVIDIA NIM or Ollama)
	_, err := p.client.Models.List(ctx)
	if err != nil {
		// Fallback to chat completion ping if the provider doesn't support /models
		_, fallbackErr := p.client.Chat.Completions.New(ctx, openai.ChatCompletionNewParams{
			Model: p.model,
			Messages: []openai.ChatCompletionMessageParamUnion{
				openai.UserMessage("ping"),
			},
			MaxTokens: openai.Int(1),
		})
		return classifyLLMError(p.model, fallbackErr)
	}
	return nil
}

// BuildMessages constructs the initial message array from history + new user message.
// BuildMessages assembles the message list for one LLM call. memoryContext, if
// non-empty, is appended as a second system message so the agent can see the
// current state of its memory graph (entities/links) on every turn. It is kept
// separate from systemPrompt so persona/stealth overrides applied via
// UpdateSystemPrompt are not clobbered.
func BuildMessages(systemPrompt string, memoryContext string, history []openai.ChatCompletionMessageParamUnion, userMsg string) []openai.ChatCompletionMessageParamUnion {
	msgs := []openai.ChatCompletionMessageParamUnion{
		openai.SystemMessage(systemPrompt),
	}
	if memoryContext != "" {
		msgs = append(msgs, openai.SystemMessage(memoryContext))
	}
	msgs = append(msgs, history...)
	msgs = append(msgs, openai.UserMessage(userMsg))
	return msgs
}

// IsChatOnly returns true if the message is purely conversational and needs no tools.
// It is intentionally conservative: when in doubt, the agent should use tools so the
// LLM can decide at runtime rather than being blocked here.
func IsChatOnly(msg string, graph *memory.Graph, opsecMgr *opsec.Manager) bool {
	lower := strings.ToLower(strings.TrimSpace(msg))

	// Never treat actionable OSINT / tool intents as chat, even if prefixed with a greeting.
	// "hi, check my github" must go through Execute, not ExecuteChat.
	actionableKeywords := []string{
		"github", "osint", "shodan", "virustotal", "whois", "check my",
		"search my", "lookup", "profile_target", "scan", "nmap", "nuclei",
		"gobuster", "ffuf", "sqlmap", "subfinder", "httpx", "who am i",
		"tell me about", "projects", "repos", "repositories",
	}
	for _, kw := range actionableKeywords {
		if strings.Contains(lower, kw) {
			return false
		}
	}

	// Obvious greetings / small talk — no tools needed.
	greetings := []string{
		"hi", "hello", "hey", "greetings", "good morning", "good afternoon",
		"good evening", "howdy", "yo", "sup", "what's up", "whats up",
		"nice to meet you", "pleasure", "thanks", "thank you", "thx",
	}
	for _, g := range greetings {
		if lower == g {
			return true
		}
	}

	// Short pleasantries with no actionable content.
	if len(strings.Fields(lower)) <= 2 {
		for _, g := range greetings {
			if strings.HasPrefix(lower, g) {
				return true
			}
		}
	}

	// Anything with a target, a tool keyword, or a question about a system
	// should go through the full agent so it can use tools.
	return false
}

func retryBackoff(attempt int) time.Duration {
	switch attempt {
	case 0:
		return 350 * time.Millisecond
	case 1:
		return 900 * time.Millisecond
	default:
		return 1500 * time.Millisecond
	}
}

func retryBackoffForErr(attempt int, err error) time.Duration {
	if err != nil {
		low := strings.ToLower(err.Error())
		if strings.Contains(low, "429") || strings.Contains(low, "rate limit") || strings.Contains(low, "rate-limit") {
			// Free-tier per-minute bucket — wait out the window, not 350ms.
			switch attempt {
			case 0:
				return 8 * time.Second
			case 1:
				return 15 * time.Second
			default:
				return 25 * time.Second
			}
		}
	}
	return retryBackoff(attempt)
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func isRetryableLLMError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "timeout"),
		strings.Contains(msg, "temporarily"),
		strings.Contains(msg, "try again"),
		strings.Contains(msg, "rate limit"),
		strings.Contains(msg, "rate-limit"),
		strings.Contains(msg, "429"),
		strings.Contains(msg, "eof"),
		strings.Contains(msg, "connection reset"),
		strings.Contains(msg, "broken pipe"),
		strings.Contains(msg, "503"),
		strings.Contains(msg, "502"),
		strings.Contains(msg, "504"):
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	if _, ok := err.(*url.Error); ok {
		return true
	}
	return false
}
