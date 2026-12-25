package activeledger

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// maxReplyBytes is the largest reply body SubmitRaw reads.
const maxReplyBytes = 32 << 20

// Response is the ledger's reply to a submitted transaction.
type Response struct {
	Raw string

	doc    map[string]interface{}
	status int // HTTP status; 0 when the response was not read from a request
}

func newResponse(raw string) *Response {
	r := &Response{Raw: raw}
	_ = json.Unmarshal([]byte(raw), &r.doc)
	return r
}

// Errors the network reported.
//
// Non-empty means the transaction did NOT commit, even though the HTTP status
// was 200. The ledger answers 200 for a rejected transaction, so treating
// HTTP success as ledger success is wrong -- and wrong in a way that looks
// fine until something important silently did not happen.
//
// A non-2xx HTTP status, a body that is not a JSON object (empty, HTML, an
// array, null), or an object without a "$summary" object (such as {}) is also
// reported as an error: that is a proxy or a failed node talking, never a
// commit. Every real ledger reply carries a $summary.
func (r *Response) Errors() []string {
	summary, hasSummary := r.doc["$summary"].(map[string]interface{})
	raw, _ := summary["errors"].([]interface{})
	out := make([]string, 0, len(raw)+2)
	if r.status != 0 && (r.status < 200 || r.status > 299) {
		out = append(out, fmt.Sprintf("HTTP status %d", r.status))
	}
	if r.doc == nil {
		out = append(out, "response body is not a JSON object")
	} else if !hasSummary {
		out = append(out, "response has no $summary")
	}
	for _, e := range raw {
		out = append(out, fmt.Sprint(e))
	}
	return out
}

// Committed reports whether the transaction was accepted.
func (r *Response) Committed() bool { return len(r.Errors()) == 0 }

// NewStreams returns stream ids this transaction created.
func (r *Response) NewStreams() []string {
	streams, _ := r.doc["$streams"].(map[string]interface{})
	raw, _ := streams["new"].([]interface{})
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if m, ok := item.(map[string]interface{}); ok {
			if id, ok := m["id"].(string); ok {
				out = append(out, id)
			}
		}
	}
	return out
}

// Responses returns values contracts handed back with returnToRemote.
func (r *Response) Responses() []interface{} {
	raw, _ := r.doc["$responses"].([]interface{})
	return raw
}

// Identity is an onboarded identity: its stream id and the key controlling it.
type Identity struct {
	StreamID string
	Signer   Signer
}

// Client talks to one Activeledger node.
type Client struct {
	BaseURL string
	HTTP    *http.Client
}

// NewClient creates a client with sensible timeouts.
func NewClient(baseURL string) *Client {
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		HTTP:    &http.Client{Timeout: 30 * time.Second},
	}
}

// Submit sends a signed transaction.
func (c *Client) Submit(ctx context.Context, tx *Transaction) (*Response, error) {
	body, err := tx.JSON()
	if err != nil {
		return nil, err
	}
	return c.SubmitRaw(ctx, body)
}

// SubmitRaw sends a pre-built envelope.
//
// For envelopes built elsewhere, and for testing rejection paths -- a
// tampered body cannot be expressed through Submit, because the builder would
// re-sign it into a valid transaction.
//
// Redirects are not followed, whatever c.HTTP.CheckRedirect says: a 3xx reply
// is returned as it is, and Errors reports its status. A reply larger than
// 32 MB is an error.
func (c *Client) SubmitRaw(ctx context.Context, body string) (*Response, error) {
	request, err := http.NewRequestWithContext(
		ctx, http.MethodPost, c.BaseURL+"/", bytes.NewReader([]byte(body)))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json; charset=utf-8")

	client := *c.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(response.Body, maxReplyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxReplyBytes {
		return nil, fmt.Errorf("the reply is larger than %d bytes", maxReplyBytes)
	}
	result := newResponse(string(raw))
	result.status = response.StatusCode
	return result, nil
}

// Onboard creates a new identity.
//
// Returns an error if the ledger rejected it, rather than an Identity with an
// empty StreamID -- an onboarding that silently produced no identity is a
// failure that surfaces three calls later.
func (c *Client) Onboard(ctx context.Context, signer Signer) (*Identity, error) {
	tx, err := OnboardTransaction(signer, "identity")
	if err != nil {
		return nil, err
	}
	response, err := c.Submit(ctx, tx)
	if err != nil {
		return nil, err
	}
	streams := response.NewStreams()
	if len(streams) == 0 || !response.Committed() {
		return nil, fmt.Errorf("onboard failed: %s", response.Raw)
	}
	return &Identity{StreamID: streams[0], Signer: signer}, nil
}
