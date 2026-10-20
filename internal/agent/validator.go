package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/openai/openai-go"
)

type ValidationResult struct {
	IsValid           bool   `json:"isValid"`
	ConfidenceScore   int    `json:"confidenceScore"`
	Reasoning         string `json:"reasoning"`
	ExtractedEntities struct {
		Assets          []string `json:"assets,omitempty"`
		Ports           []int    `json:"ports,omitempty"`
		Vulnerabilities []string `json:"vulnerabilities,omitempty"`
	} `json:"extractedEntities"`
}

type EvidenceValidator struct {
	provider *Provider
}

func NewEvidenceValidator(provider *Provider) *EvidenceValidator {
	return &EvidenceValidator{provider: provider}
}

const validatorPrompt = `You are the DrogonClaw Evidence Validator — a critical component of an AI-driven offensive security OS.
Your job is to review raw tool outputs (from nmap, curl, sqlmap, etc.) alongside the agent's claim about what that output means.
You must prevent hallucinations. If the agent claims a vulnerability exists but the raw tool output does NOT explicitly prove it, you must REJECT it.

Analyze the provided data and return a JSON object with the following schema:
{
  "isValid": boolean, // True only if the evidence directly supports the claim
  "confidenceScore": number, // 0-100. 100 = Absolute mathematical proof. 0 = Pure hallucination.
  "reasoning": string, // Briefly explain why you accepted or rejected the claim based strictly on the evidence
  "extractedEntities": { // Extract verified entities to populate the Intelligence Graph
    "assets": string[], // e.g., ["10.10.10.1", "target.com"]
    "ports": number[], // e.g., [80, 443, 22]
    "vulnerabilities": string[] // e.g., ["CVE-2021-44228", "SQL Injection in /login"]
  }
}

Respond ONLY with valid JSON.`

func (v *EvidenceValidator) Validate(ctx context.Context, toolName, rawOutput, agentClaim string) (*ValidationResult, error) {
	if v == nil || v.provider == nil || v.provider.client == nil {
		return nil, fmt.Errorf("validator provider unavailable")
	}
	prompt := fmt.Sprintf("Tool Executed: %s\n\nRaw Output:\n```\n%.5000s\n```\n\nAgent's Claim/Finding: %s", toolName, rawOutput, agentClaim)

	messages := []openai.ChatCompletionMessageParamUnion{
		openai.SystemMessage(validatorPrompt),
		openai.UserMessage(prompt),
	}

	params := openai.ChatCompletionNewParams{
		Messages: messages,
		Model:    v.provider.model,
	}

	resp, err := v.provider.client.Chat.Completions.New(ctx, params)
	if err != nil {
		return nil, fmt.Errorf("llm error: %w", err)
	}

	if len(resp.Choices) == 0 {
		return nil, fmt.Errorf("no response choices returned from validator")
	}

	content := strings.TrimSpace(resp.Choices[0].Message.Content)
	content = stripCodeFences(content)

	var res ValidationResult
	if err := json.Unmarshal([]byte(content), &res); err != nil {
		return nil, fmt.Errorf("failed to parse validator JSON: %w (raw: %.200s)", err, content)
	}

	return &res, nil
}

// stripCodeFences removes surrounding ```json ... ``` wrappers that many
// models emit despite "Respond ONLY with JSON" instructions.
func stripCodeFences(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "```") {
		if idx := strings.Index(s, "\n"); idx >= 0 {
			s = s[idx+1:]
		} else {
			s = strings.TrimPrefix(strings.TrimPrefix(s, "```json"), "```")
		}
		if idx := strings.LastIndex(s, "```"); idx >= 0 {
			s = s[:idx]
		}
		s = strings.TrimSpace(s)
	}
	if s != "" && s[0] != '{' {
		if lo := strings.Index(s, "{"); lo >= 0 {
			if hi := strings.LastIndex(s, "}"); hi > lo {
				s = s[lo : hi+1]
			}
		}
	}
	return s
}
