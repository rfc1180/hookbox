package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

const maxBodyBytes = 10 << 20 // 10 MiB

// ListenConfig configures the webhook capture HTTP handler.
type ListenConfig struct {
	Store       *Store
	Printer     *Printer
	ErrOut      io.Writer
	StatusCode  int
	ForwardURL  string
	HMACSecret  string
	HMACHeader  string
	HTTPClient  *http.Client
	Now         func() time.Time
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
		body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes))
		if err != nil {
			http.Error(w, "failed to read request body", http.StatusBadRequest)
			return
		}
		defer r.Body.Close()

		headers := make(map[string][]string, len(r.Header))
		for k, vals := range r.Header {
			cp := make([]string, len(vals))
			copy(cp, vals)
			headers[k] = cp
		}

		rec := WebhookRecord{
			Timestamp:  cfg.Now().UTC(),
			Method:     r.Method,
			Path:       r.URL.Path,
			Query:      r.URL.RawQuery,
			RemoteAddr: r.RemoteAddr,
			Headers:    headers,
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
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true,
			"id": rec.ID,
		})
	})
}
