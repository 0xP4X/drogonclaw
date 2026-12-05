package agent

import (
	"context"
	"fmt"
	"strings"

	"github.com/openai/openai-go"
)

// budgetWarnAt is the iteration after which the agent is told its budget is
// nearly spent, so it stops probing and starts closing out verified findings.
func budgetWarnAt(maxIter int) int {
	return maxIter * 4 / 5
}

func budgetWarningMessage(used, maxIter int) string {
	return fmt.Sprintf("[SYSTEM] %d of %d iterations used. Finish the verification in progress, then write the final report. Do not start new scans or probes.", used, maxIter)
}

const budgetFinalMessage = "[SYSTEM] The iteration budget is spent. Do not call any tools. Write the final report now from the evidence already collected: each finding with its status (CANDIDATE or CONFIRMED), the request or command that proved it, the observed output, and the remediation. List what was not verified."

// finalizeBudget ends a run that used all its iterations. It asks the model
// for one tools-off completion so the operator gets a report built from the
// evidence already gathered, instead of a bare error. It returns an error only
// if that completion also fails.
func (o *Orchestrator) finalizeBudget(ctx context.Context, messages []openai.ChatCompletionMessageParamUnion, maxIter int, events chan<- Event) error {
	messages = append(messages, openai.UserMessage(budgetFinalMessage))
	resp, err := o.provider.Complete(ctx, elideStaleToolResults(messages), nil)
	if err == nil && resp != nil && strings.TrimSpace(resp.Message.Content) != "" {
		content := strings.TrimSpace(resp.Message.Content)
		o.history = append(o.history, openai.UserMessage(budgetFinalMessage), openai.AssistantMessage(content))
		o.retainHistory()
		if o.actions != nil {
			o.actions.Finish("completed", fmt.Sprintf("iteration budget (%d) reached; report written from collected evidence", maxIter))
		}
		events <- Event{Type: EvStatus, Content: fmt.Sprintf("Iteration budget (%d) reached. Writing the report from the evidence so far.", maxIter)}
		events <- Event{Type: EvDone, Content: content}
		return nil
	}

	cause := fmt.Sprintf("agent hit max iteration limit (%d) and the final report could not be written", maxIter)
	if err != nil {
		cause = fmt.Sprintf("%s: %v", cause, err)
	}
	if o.actions != nil {
		o.actions.Finish("failed", cause)
	}
	events <- Event{Type: EvError, Content: cause}
	return fmt.Errorf("%s", cause)
}
