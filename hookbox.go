package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	maxBodyBytes = 10 << 20 // 10 MiB

	HMACValid   = "valid"
	HMACInvalid = "invalid"
	HMACMissing = "missing"
)

// WebhookRecord represents a single captured HTTP webhook.
type WebhookRecord struct {
	ID            int                 `json:"id"`
	Timestamp     time.Time           `json:"timestamp"`
	Method        string              `json:"method"`
	Path          string              `json:"path"`
	Query         string              `json:"query,omitempty"`
	RemoteAddr    string              `json:"remote_addr,omitempty"`
	Headers       map[string][]string `json:"headers"`
	Body          string              `json:"body"`
	BodyBase64    bool                `json:"body_base64,omitempty"`
	ContentLength int                 `json:"content_length"`
	HMACHeader    string              `json:"hmac_header,omitempty"`
	HMACStatus    string              `json:"hmac_status,omitempty"`
	ForwardURL    string              `json:"forward_url,omitempty"`
	ForwardStatus int                 `json:"forward_status,omitempty"`
	ForwardMs     int64               `json:"forward_ms,omitempty"`
	ForwardError  string              `json:"forward_error,omitempty"`
}

// RequestTarget returns Path with optional "?Query".
func (r WebhookRecord) RequestTarget() string {
	if r.Query == "" {
		return r.Path
	}
	return r.Path + "?" + r.Query
}

// RawBody returns the original byte slice of the webhook body.
func (r WebhookRecord) RawBody() ([]byte, error) {
	if r.BodyBase64 {
		return base64.StdEncoding.DecodeString(r.Body)
	}
	return []byte(r.Body), nil
}

// SetBody stores raw bytes as UTF-8 text when valid, or base64 otherwise.
func (r *WebhookRecord) SetBody(data []byte) {
	r.ContentLength = len(data)
	if utf8.Valid(data) {
		r.Body = string(data)
		r.BodyBase64 = false
		return
	}
	r.Body = base64.StdEncoding.EncodeToString(data)
	r.BodyBase64 = true
}

// Store manages thread-safe JSONL persistence for captured webhooks.
type Store struct {
	mu     sync.Mutex
	path   string
	nextID int
}

// NewStore opens or initializes a JSONL webhook store at path.
func NewStore(path string) (*Store, error) {
	s := &Store{path: path, nextID: 1}
	records, err := s.LoadAll()
	if err != nil {
		return nil, err
	}
	for _, rec := range records {
		if rec.ID >= s.nextID {
			s.nextID = rec.ID + 1
		}
	}
	return s, nil
}

// Append assigns the next sequential ID (if rec.ID == 0) and appends the record as JSONL.
func (s *Store) Append(rec *WebhookRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if rec.ID == 0 {
		rec.ID = s.nextID
		s.nextID++
	} else if rec.ID >= s.nextID {
		s.nextID = rec.ID + 1
	}

	if dir := filepath.Dir(s.path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create store directory: %w", err)
		}
	}

	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return fmt.Errorf("open store %q: %w", s.path, err)
	}
	defer f.Close()

	line, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("marshal webhook record: %w", err)
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("write store %q: %w", s.path, err)
	}
	return nil
}

// LoadAll reads all records from the JSONL store. Returns nil if the file does not exist.
func (s *Store) LoadAll() ([]WebhookRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	f, err := os.Open(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("open store %q: %w", s.path, err)
	}
	defer f.Close()

	var records []WebhookRecord
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)

	for lineNum := 1; scanner.Scan(); lineNum++ {
		text := strings.TrimSpace(scanner.Text())
		if text == "" {
			continue
		}
		var rec WebhookRecord
		if err := json.Unmarshal([]byte(text), &rec); err != nil {
			return nil, fmt.Errorf("parse %s line %d: %w", s.path, lineNum, err)
		}
		records = append(records, rec)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read store %q: %w", s.path, err)
	}
	return records, nil
}

// Get returns a webhook by numeric ID (with optional leading '#') or "last".
func (s *Store) Get(selector string) (WebhookRecord, error) {
	records, err := s.LoadAll()
	if err != nil {
		return WebhookRecord{}, err
	}
	if len(records) == 0 {
		return WebhookRecord{}, fmt.Errorf("store %q is empty", s.path)
	}

	sel := strings.TrimSpace(strings.ToLower(selector))
	if sel == "last" {
		return records[len(records)-1], nil
	}

	id, err := strconv.Atoi(strings.TrimPrefix(sel, "#"))
	if err != nil || id <= 0 {
		return WebhookRecord{}, fmt.Errorf("invalid webhook id %q (use a positive integer or \"last\")", selector)
	}
	for _, rec := range records {
		if rec.ID == id {
			return rec, nil
		}
	}
	return WebhookRecord{}, fmt.Errorf("webhook #%d not found in %q", id, s.path)
}

// FilterRecords returns webhooks matching optional HTTP method (case-insensitive)
// and request path prefix filters.
func FilterRecords(records []WebhookRecord, method, pathPrefix string) []WebhookRecord {
	method = strings.TrimSpace(method)
	pathPrefix = strings.TrimSpace(pathPrefix)
	if pathPrefix != "" && !strings.HasPrefix(pathPrefix, "/") {
		pathPrefix = "/" + pathPrefix
	}
	if method == "" && pathPrefix == "" {
		return records
	}

	out := make([]WebhookRecord, 0, len(records))
	for _, rec := range records {
		if method != "" && !strings.EqualFold(rec.Method, method) {
			continue
		}
		if pathPrefix != "" && !strings.HasPrefix(rec.Path, pathPrefix) {
			continue
		}
		out = append(out, rec)
	}
	return out
}

// SignHMAC computes a lowercase hex HMAC-SHA256 signature with the "sha256=" prefix.
func SignHMAC(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifyHMAC checks an HMAC-SHA256 header value against body in constant time.
// Accepts both "sha256=<hex>" and bare "<hex>" formats.
func VerifyHMAC(secret, headerValue string, body []byte) string {
	val := strings.TrimSpace(headerValue)
	if val == "" {
		return HMACMissing
	}
	if len(val) >= 7 && strings.EqualFold(val[:7], "sha256=") {
		val = strings.TrimSpace(val[7:])
	}
	got, err := hex.DecodeString(val)
	if err != nil {
		return HMACInvalid
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	if hmac.Equal(got, mac.Sum(nil)) {
		return HMACValid
	}
	return HMACInvalid
}

// ListenConfig configures the webhook capture HTTP handler.
type ListenConfig struct {
	Store      *Store
	Printer    *Printer
	ErrOut     io.Writer
	StatusCode int
	ForwardURL string
	HMACSecret string
	HMACHeader string
	HTTPClient *http.Client
	Now        func() time.Time
}

// NewHandler returns an http.Handler that captures, stores, logs, and optionally forwards webhooks.
func NewHandler(cfg ListenConfig) http.Handler {
	if cfg.StatusCode == 0 {
		cfg.StatusCode = http.StatusOK
	}
	if cfg.HMACHeader == "" {
		cfg.HMACHeader = "X-Hub-Signature-256"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 30 * time.Second}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	var printMu sync.Mutex

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes))
		if err != nil {
			http.Error(w, "failed to read request body", http.StatusBadRequest)
			return
		}

		rec := WebhookRecord{
			Timestamp:  cfg.Now().UTC(),
			Method:     r.Method,
			Path:       r.URL.Path,
			Query:      r.URL.RawQuery,
			RemoteAddr: r.RemoteAddr,
			Headers:    r.Header.Clone(),
		}
		rec.SetBody(body)

		if cfg.HMACSecret != "" {
			rec.HMACHeader = cfg.HMACHeader
			rec.HMACStatus = VerifyHMAC(cfg.HMACSecret, r.Header.Get(cfg.HMACHeader), body)
		}

		if cfg.ForwardURL != "" {
			rec.ForwardURL = cfg.ForwardURL
			res, fwdErr := Replay(r.Context(), cfg.HTTPClient, rec, cfg.ForwardURL, nil)
			rec.ForwardMs = res.Duration.Milliseconds()
			if fwdErr != nil {
				rec.ForwardError = fwdErr.Error()
			} else {
				rec.ForwardStatus = res.StatusCode
			}
		}

		if cfg.Store != nil {
			if err := cfg.Store.Append(&rec); err != nil && cfg.ErrOut != nil {
				fmt.Fprintf(cfg.ErrOut, "hookbox: store error: %v\n", err)
			}
		}

		if cfg.Printer != nil {
			printMu.Lock()
			cfg.Printer.PrintCapture(rec)
			printMu.Unlock()
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(cfg.StatusCode)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "id": rec.ID})
	})
}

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
	"Connection": true, "Keep-Alive": true, "Proxy-Authenticate": true,
	"Proxy-Authorization": true, "Te": true, "Trailers": true,
	"Transfer-Encoding": true, "Upgrade": true, "Host": true, "Content-Length": true,
}

// Replay sends a captured webhook to targetURL with optional "Key: Value" header overrides.
func Replay(ctx context.Context, client *http.Client, rec WebhookRecord, targetURL string, extraHeaders []string) (ReplayResult, error) {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}

	u, err := url.Parse(targetURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ReplayResult{}, fmt.Errorf("invalid target URL %q", targetURL)
	}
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
	res := ReplayResult{TargetURL: u.String(), Duration: dur}
	if err != nil {
		return res, err
	}
	defer resp.Body.Close()

	res.StatusCode = resp.StatusCode
	res.Status = resp.Status
	res.Headers = resp.Header.Clone()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return res, err
	}
	res.Body = respBody
	return res, nil
}
