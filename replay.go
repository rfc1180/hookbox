package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ReplayResult captures the outcome of forwarding or replaying a webhook.
type ReplayResult struct {
	TargetURL  string
	StatusCode int
	Status     string
	Duration   time.Duration
	Headers    http.Header
	Body       []byte
}

var hopByHopHeaders = map[string]bool{
	"Connection":          true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Te":                  true,
	"Trailers":            true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
	"Host":                true,
	"Content-Length":      true,
}

// Replay sends a captured webhook to targetURL with optional header overrides ("Key: Value").
func Replay(ctx context.Context, client *http.Client, rec WebhookRecord, targetURL string, extraHeaders []string) (ReplayResult, error) {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}

	u, err := url.Parse(targetURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ReplayResult{}, fmt.Errorf("invalid target URL %q", targetURL)
	}

	// Preserve original query string when target URL has none.
	if u.RawQuery == "" && rec.Query != "" {
		u.RawQuery = rec.Query
	}

	rawBody, err := rec.RawBody()
	if err != nil {
		return ReplayResult{}, fmt.Errorf("decode webhook body: %w", err)
	}

	method := rec.Method
	if method == "" {
		method = http.MethodPost
	}

	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(rawBody))
	if err != nil {
		return ReplayResult{}, fmt.Errorf("build request: %w", err)
	}

	for k, vals := range rec.Headers {
		canon := http.CanonicalHeaderKey(k)
		if hopByHopHeaders[canon] {
			continue
		}
		for _, v := range vals {
			req.Header.Add(canon, v)
		}
	}

	for _, h := range extraHeaders {
		k, v, ok := strings.Cut(h, ":")
		if !ok || strings.TrimSpace(k) == "" {
			return ReplayResult{}, fmt.Errorf("invalid header %q (expected Key:Value)", h)
		}
		req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
	}

	start := time.Now()
	resp, err := client.Do(req)
	dur := time.Since(start)
	if err != nil {
		return ReplayResult{
			TargetURL: u.String(),
			Duration:  dur,
		}, err
	}
	defer resp.Body.Close()

	// Cap response preview read to 1 MiB.
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return ReplayResult{
			TargetURL:  u.String(),
			StatusCode: resp.StatusCode,
			Status:     resp.Status,
			Duration:   dur,
			Headers:    resp.Header.Clone(),
		}, err
	}

	return ReplayResult{
		TargetURL:  u.String(),
		StatusCode: resp.StatusCode,
		Status:     resp.Status,
		Duration:   dur,
		Headers:    resp.Header.Clone(),
		Body:       respBody,
	}, nil
}
