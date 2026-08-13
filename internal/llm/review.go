package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"resolvepr/internal/ast"
)

type apiMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// systemBlock lets us attach cache_control to the system prompt so Anthropic
// caches it across requests — saves tokens and cuts per-request latency.
type systemBlock struct {
	Type         string        `json:"type"`
	Text         string        `json:"text"`
	CacheControl *cacheControl `json:"cache_control,omitempty"`
}

type cacheControl struct {
	Type string `json:"type"` // "ephemeral"
}

type apiRequest struct {
	Model       string        `json:"model"`
	MaxTokens   int           `json:"max_tokens"`
	Temperature float64       `json:"temperature"`
	System      []systemBlock `json:"system"`
	Messages    []apiMessage  `json:"messages"`
}

type apiResponse struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
}

// Review calls the LLM to security-scan a chunk. Finding.Line values in the
// returned slice are chunk-relative (1 = first line of ch.FunctionBody).
func Review(ctx context.Context, ch ast.Chunk) ([]Finding, error) {
	// XML tags give the model unambiguous delimiters for each input field,
	// reducing the chance of it confusing file paths for code or vice-versa.
	user := fmt.Sprintf(
		"<file>%s</file>\n<language>%s</language>\n<function_name>%s</function_name>\n<changed_lines>%v</changed_lines>\n\n<function_body>\n%s\n</function_body>\n\nReview for security issues. Output JSON only.",
		ch.File, ch.Language, ch.FunctionName, ch.ChangedLines, ch.FunctionBody,
	)

	body, _ := json.Marshal(apiRequest{
		Model: "claude-sonnet-4-6",
		// A chunk with several findings — each carrying a summary, rationale and
		// fix patch — overruns 1024 tokens, and a truncated response fails JSON
		// parsing, so the whole chunk's findings are lost rather than trimmed.
		MaxTokens:   8192,
		Temperature: 0, // deterministic output for structured JSON
		System: []systemBlock{{
			Type: "text",
			Text: systemPrompt,
			CacheControl: &cacheControl{Type: "ephemeral"}, // cache across requests
		}},
		Messages: []apiMessage{{Role: "user", Content: user}},
	})

	raw, err := doWithRetry(ctx, body)
	if err != nil {
		return nil, err
	}

	var apiResp apiResponse
	if err := json.Unmarshal(raw, &apiResp); err != nil {
		return nil, err
	}

	var text string
	for _, block := range apiResp.Content {
		if block.Type == "text" {
			text += block.Text
		}
	}
	text = strings.TrimSpace(text)
	text = strings.TrimPrefix(text, "```json")
	text = strings.TrimPrefix(text, "```")
	text = strings.TrimSuffix(text, "```")
	text = strings.TrimSpace(text)

	var parsed struct {
		Findings []Finding `json:"findings"`
	}
	if err := json.Unmarshal([]byte(text), &parsed); err != nil {
		return nil, fmt.Errorf("parse: %w (raw: %s)", err, text)
	}
	return Validate(parsed.Findings, ch), nil
}

// anthropicClient carries an explicit timeout — http.DefaultClient has none.
var anthropicClient = &http.Client{Timeout: 2 * time.Minute}

// retryable reports whether a status code is worth another attempt: 429 (rate
// limited), 529 (overloaded), and 5xx (transient server errors). 5xx was
// previously treated as fatal, which failed a chunk on a blip that a retry
// would have cleared.
func retryable(status int) bool {
	return status == http.StatusTooManyRequests || status == 529 || status >= 500
}

// parseRetryAfter reads the delay-seconds form of the Retry-After header.
// Returns 0 when absent or unparseable, leaving the caller's backoff in place.
func parseRetryAfter(v string) time.Duration {
	if v == "" {
		return 0
	}
	secs, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || secs <= 0 {
		return 0
	}
	const maxWait = 60
	if secs > maxWait {
		secs = maxWait
	}
	return time.Duration(secs) * time.Second
}

// doWithRetry posts to the Anthropic API with exponential backoff, honouring
// the Retry-After header when the server sends one.
func doWithRetry(ctx context.Context, body []byte) ([]byte, error) {
	const maxAttempts = 4
	delays := []time.Duration{0, 2 * time.Second, 4 * time.Second, 8 * time.Second}

	var (
		lastStatus int
		lastBody   []byte
		// retryAfterHint is carried between iterations rather than stored on the
		// package, so concurrent scans don't race on it.
		retryAfterHint time.Duration
	)

	for attempt := 0; attempt < maxAttempts; attempt++ {
		delay := delays[attempt]
		// A Retry-After from the previous response beats our fixed backoff.
		if retryAfterHint > delay {
			delay = retryAfterHint
		}
		if delay > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(delay):
			}
		}

		req, _ := http.NewRequestWithContext(ctx, "POST",
			"https://api.anthropic.com/v1/messages",
			bytes.NewReader(body),
		)
		req.Header.Set("x-api-key", os.Getenv("ANTHROPIC_API_KEY"))
		req.Header.Set("anthropic-version", "2023-06-01")
		req.Header.Set("content-type", "application/json")

		resp, err := anthropicClient.Do(req)
		if err != nil {
			return nil, err
		}
		raw, _ := io.ReadAll(resp.Body)
		retryAfterHint = parseRetryAfter(resp.Header.Get("Retry-After"))
		resp.Body.Close()

		if resp.StatusCode == http.StatusOK {
			return raw, nil
		}
		if !retryable(resp.StatusCode) {
			return nil, fmt.Errorf("anthropic %d: %s", resp.StatusCode, raw)
		}
		lastStatus, lastBody = resp.StatusCode, raw
	}
	// Report the status we actually kept hitting rather than assuming a 429.
	return nil, fmt.Errorf("anthropic: giving up after %d attempts (last status %d: %s)",
		maxAttempts, lastStatus, lastBody)
}
