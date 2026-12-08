package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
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

// RawBody returns the original byte slice of the webhook body.
func (r WebhookRecord) RawBody() ([]byte, error) {
	if r.BodyBase64 {
		return base64.StdEncoding.DecodeString(r.Body)
	}
	return []byte(r.Body), nil
}

// EncodeBody stores raw bytes as UTF-8 text when valid, or base64 otherwise.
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
	s := &Store{
		path:   path,
		nextID: 1,
	}
	records, err := s.LoadAll()
	if err != nil {
		return nil, err
	}
	maxID := 0
	for _, rec := range records {
		if rec.ID > maxID {
			maxID = rec.ID
		}
	}
	s.nextID = maxID + 1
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
	line = append(line, '\n')

	if _, err := f.Write(line); err != nil {
		return fmt.Errorf("write store %q: %w", s.path, err)
	}
	return nil
}

// LoadAll reads all records from the JSONL store. Returns an empty slice if the file does not exist.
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
	// Support large webhook payloads up to 16 MiB per line.
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)

	lineNum := 0
	for scanner.Scan() {
		lineNum++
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

	sel = strings.TrimPrefix(sel, "#")
	id, err := strconv.Atoi(sel)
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
