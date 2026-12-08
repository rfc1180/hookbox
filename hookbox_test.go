package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestStoreAppendLoadAndGet(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "webhooks.jsonl")
	store, err := NewStore(storePath)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	r1 := WebhookRecord{
		Timestamp: time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC),
		Method:    http.MethodPost,
		Path:      "/stripe",
		Headers:   map[string][]string{"Content-Type": {"application/json"}},
	}
	r1.SetBody([]byte(`{"type":"invoice.paid"}`))
	if err := store.Append(&r1); err != nil {
		t.Fatalf("Append r1: %v", err)
	}
	if r1.ID != 1 {
		t.Fatalf("expected r1.ID=1, got %d", r1.ID)
	}

	r2 := WebhookRecord{
		Timestamp: time.Date(2026, 4, 1, 10, 1, 0, 0, time.UTC),
		Method:    http.MethodPut,
		Path:      "/github",
		Query:     "env=staging",
		Headers:   map[string][]string{"X-Event": {"push"}},
	}
	r2.SetBody([]byte{0xff, 0xfe, 0x00, 0x01}) // binary payload
	if err := store.Append(&r2); err != nil {
		t.Fatalf("Append r2: %v", err)
	}
	if r2.ID != 2 || !r2.BodyBase64 {
		t.Fatalf("expected r2.ID=2 and BodyBase64=true, got id=%d b64=%v", r2.ID, r2.BodyBase64)
	}

	// Re-open store to verify sequential ID continuity across restarts.
	reopened, err := NewStore(storePath)
	if err != nil {
		t.Fatalf("reopen NewStore: %v", err)
	}
	r3 := WebhookRecord{Method: http.MethodPost, Path: "/third"}
	r3.SetBody([]byte("ok"))
	if err := reopened.Append(&r3); err != nil {
		t.Fatalf("Append r3: %v", err)
	}
	if r3.ID != 3 {
		t.Fatalf("expected r3.ID=3 after reopen, got %d", r3.ID)
	}

	got1, err := reopened.Get("1")
	if err != nil || got1.Path != "/stripe" {
		t.Fatalf("Get(1) = %+v, err=%v", got1, err)
	}
	gotHash2, err := reopened.Get("#2")
	if err != nil || gotHash2.ID != 2 {
		t.Fatalf("Get(#2) = %+v, err=%v", gotHash2, err)
	}
	raw2, err := gotHash2.RawBody()
	if err != nil || !bytes.Equal(raw2, []byte{0xff, 0xfe, 0x00, 0x01}) {
		t.Fatalf("RawBody mismatch: %x, err=%v", raw2, err)
	}
	gotLast, err := reopened.Get("last")
	if err != nil || gotLast.ID != 3 {
		t.Fatalf("Get(last) = %+v, err=%v", gotLast, err)
	}
	if _, err := reopened.Get("99"); err == nil {
		t.Fatalf("expected error for missing ID 99")
	}
}

func TestVerifyHMAC(t *testing.T) {
	secret := "top-secret-key"
	body := []byte(`{"event":"deployment.created","id":42}`)
	validSig := SignHMAC(secret, body)
	bareHex := strings.TrimPrefix(validSig, "sha256=")

	cases := []struct {
		name   string
		header string
		want   string
	}{
		{"valid with prefix", validSig, HMACValid},
		{"valid uppercase prefix", "SHA256=" + bareHex, HMACValid},
		{"valid bare hex", bareHex, HMACValid},
		{"wrong signature", SignHMAC("other-secret", body), HMACInvalid},
		{"malformed hex", "sha256=not-hex-at-all", HMACInvalid},
		{"missing header", "", HMACMissing},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := VerifyHMAC(secret, tc.header, body); got != tc.want {
				t.Fatalf("VerifyHMAC(%q) = %q, want %q", tc.header, got, tc.want)
			}
		})
	}
}

func TestHandlerCaptureAndHMAC(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "capture.jsonl")
	store, err := NewStore(storePath)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	var out bytes.Buffer
	secret := "whsec_test_123"
	handler := NewHandler(ListenConfig{
		Store:      store,
		Printer:    NewPrinter(&out, true),
		ErrOut:     &out,
		StatusCode: http.StatusAccepted,
		HMACSecret: secret,
		HMACHeader: "X-Hub-Signature-256",
	})

	srv := httptest.NewServer(handler)
	defer srv.Close()

	payload := []byte(`{"action":"opened","number":7}`)
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/webhooks/github?source=test", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-GitHub-Event", "pull_request")
	req.Header.Set("X-Hub-Signature-256", SignHMAC(secret, payload))

	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected status 202, got %d", resp.StatusCode)
	}

	var ack map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&ack); err != nil {
		t.Fatalf("decode ack: %v", err)
	}
	if ack["ok"] != true || ack["id"] != float64(1) {
		t.Fatalf("unexpected ack: %+v", ack)
	}

	rec, err := store.Get("1")
	if err != nil {
		t.Fatalf("store.Get(1): %v", err)
	}
	if rec.Method != http.MethodPost || rec.Path != "/webhooks/github" || rec.Query != "source=test" {
		t.Fatalf("unexpected record metadata: %+v", rec)
	}
	if rec.HMACStatus != HMACValid {
		t.Fatalf("expected HMACStatus=valid, got %q", rec.HMACStatus)
	}
	if got := out.String(); !strings.Contains(got, "#1") || !strings.Contains(got, "HMAC: valid") {
		t.Fatalf("expected terminal output to include #1 and HMAC: valid, got:\n%s", got)
	}
}

func TestHandlerConcurrentCaptures(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "concurrent.jsonl")
	store, err := NewStore(storePath)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	var out bytes.Buffer
	srv := httptest.NewServer(NewHandler(ListenConfig{
		Store:   store,
		Printer: NewPrinter(&out, true),
		ErrOut:  &out,
	}))
	defer srv.Close()

	const n = 15
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := srv.Client().Post(srv.URL+"/hook", "application/json", strings.NewReader(`{"ping":true}`))
			if err != nil {
				t.Errorf("POST failed: %v", err)
				return
			}
			resp.Body.Close()
		}()
	}
	wg.Wait()

	records, err := store.LoadAll()
	if err != nil {
		t.Fatalf("LoadAll: %v", err)
	}
	if len(records) != n {
		t.Fatalf("expected %d records, got %d", n, len(records))
	}
}

func TestHandlerLiveForward(t *testing.T) {
	var (
		gotMethod string
		gotQuery  string
		gotHeader string
		gotBody   []byte
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotQuery = r.URL.RawQuery
		gotHeader = r.Header.Get("X-Custom-Trace")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"received":true}`))
	}))
	defer upstream.Close()

	storePath := filepath.Join(t.TempDir(), "forward.jsonl")
	store, err := NewStore(storePath)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	var out bytes.Buffer
	catcher := httptest.NewServer(NewHandler(ListenConfig{
		Store:      store,
		Printer:    NewPrinter(&out, true),
		ErrOut:     &out,
		ForwardURL: upstream.URL + "/ingest",
		HTTPClient: upstream.Client(),
	}))
	defer catcher.Close()

	req, err := http.NewRequest(http.MethodPost, catcher.URL+"/hook?retry=1", strings.NewReader(`{"order":"ord_9"}`))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Custom-Trace", "trace-abc")

	resp, err := catcher.Client().Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	resp.Body.Close()

	if gotMethod != http.MethodPost || gotQuery != "retry=1" || gotHeader != "trace-abc" {
		t.Fatalf("upstream received method=%q query=%q header=%q", gotMethod, gotQuery, gotHeader)
	}
	if string(gotBody) != `{"order":"ord_9"}` {
		t.Fatalf("upstream body mismatch: %q", string(gotBody))
	}

	rec, err := store.Get("last")
	if err != nil {
		t.Fatalf("store.Get(last): %v", err)
	}
	if rec.ForwardStatus != http.StatusCreated || rec.ForwardError != "" {
		t.Fatalf("unexpected forward result: status=%d err=%q", rec.ForwardStatus, rec.ForwardError)
	}
}

func TestReplayAndCLICommands(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "cli.jsonl")
	store, err := NewStore(storePath)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	rec := WebhookRecord{
		Timestamp: time.Date(2026, 4, 2, 12, 30, 0, 0, time.UTC),
		Method:    http.MethodPost,
		Path:      "/payments",
		Query:     "v=2",
		Headers: map[string][]string{
			"Content-Type": {"application/json"},
			"X-Original":   {"keep-me"},
			"X-Override":   {"old"},
		},
	}
	rec.SetBody([]byte(`{"amount":4900,"currency":"usd"}`))
	if err := store.Append(&rec); err != nil {
		t.Fatalf("Append: %v", err)
	}

	// Test `hookbox list`
	var stdout, stderr bytes.Buffer
	if code := run([]string{"list", "--store", storePath, "--no-color"}, &stdout, &stderr); code != 0 {
		t.Fatalf("list failed (code %d): %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "#1") || !strings.Contains(stdout.String(), "/payments?v=2") {
		t.Fatalf("unexpected list output:\n%s", stdout.String())
	}

	// Test `hookbox show last --store ...` (positional arg before flags)
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"show", "last", "--store", storePath, "--no-color"}, &stdout, &stderr); code != 0 {
		t.Fatalf("show failed (code %d): %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"amount": 4900`) || !strings.Contains(stdout.String(), "X-Original: keep-me") {
		t.Fatalf("unexpected show output:\n%s", stdout.String())
	}

	// Test `hookbox replay 1 --to <url> --header X-Override:new`
	var (
		replayedBody     []byte
		replayedOriginal string
		replayedOverride string
		replayedQuery    string
	)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		replayedOriginal = r.Header.Get("X-Original")
		replayedOverride = r.Header.Get("X-Override")
		replayedQuery = r.URL.RawQuery
		replayedBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"replayed":true}`))
	}))
	defer target.Close()

	stdout.Reset()
	stderr.Reset()
	code := run([]string{
		"replay", "1",
		"--to", target.URL + "/target",
		"--store", storePath,
		"--header", "X-Override: new",
		"--no-color",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("replay failed (code %d): %s", code, stderr.String())
	}
	if replayedOriginal != "keep-me" || replayedOverride != "new" || replayedQuery != "v=2" {
		t.Fatalf("unexpected replayed headers/query: orig=%q override=%q query=%q", replayedOriginal, replayedOverride, replayedQuery)
	}
	if string(replayedBody) != `{"amount":4900,"currency":"usd"}` {
		t.Fatalf("unexpected replayed body: %q", string(replayedBody))
	}
	if !strings.Contains(stdout.String(), "200 OK") || !strings.Contains(stdout.String(), `"replayed": true`) {
		t.Fatalf("unexpected replay CLI output:\n%s", stdout.String())
	}
}

func TestReplayValidationErrors(t *testing.T) {
	rec := WebhookRecord{Method: http.MethodPost, Path: "/x"}
	rec.SetBody([]byte(`{}`))

	if _, err := Replay(context.Background(), nil, rec, "not-a-url", nil); err == nil {
		t.Fatalf("expected error for invalid URL")
	}
	if _, err := Replay(context.Background(), nil, rec, "http://127.0.0.1:1/x", []string{"BadHeaderNoColon"}); err == nil {
		t.Fatalf("expected error for invalid header format")
	}
}

func TestCLIDefaultListenAndMeta(t *testing.T) {
	var stdout, stderr bytes.Buffer

	if code := run([]string{"--help"}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "hookbox [listen flags]") {
		t.Fatalf("--help failed: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"--version"}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "hookbox ") {
		t.Fatalf("--version failed: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"bogus"}, &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), "unknown command") {
		t.Fatalf("unknown command failed: code=%d stderr=%q", code, stderr.String())
	}

	// Flag-first invocation defaults to `listen`.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	stdout.Reset()
	stderr.Reset()
	storePath := filepath.Join(t.TempDir(), "default-listen.jsonl")
	code := runCtx(ctx, []string{"--port", "0", "--store", storePath, "--no-color"}, &stdout, &stderr)
	if code != 0 || !strings.Contains(stdout.String(), "hookbox listening on http://127.0.0.1:") || !strings.Contains(stdout.String(), "hookbox stopped.") {
		t.Fatalf("flag-first listen failed: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	// Bare invocation (no args) defaults to `listen`.
	origDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatalf("Chdir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(origDir) })
	stdout.Reset()
	stderr.Reset()
	code = runCtx(ctx, nil, &stdout, &stderr)
	if code != 0 || !strings.Contains(stdout.String(), "hookbox listening on http://127.0.0.1:8787") {
		t.Fatalf("bare listen failed: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}

func TestFormatCurl(t *testing.T) {
	t.Run("json post strips hop-by-hop headers and escapes quotes", func(t *testing.T) {
		rec := WebhookRecord{
			Method: http.MethodPost,
			Path:   "/webhooks/stripe",
			Query:  "env=prod",
			Headers: map[string][]string{
				"Content-Type":   {"application/json"},
				"Host":           {"127.0.0.1:8787"},
				"Content-Length": {"32"},
				"Connection":     {"keep-alive"},
				"X-Note":         {"it's live"},
			},
		}
		rec.SetBody([]byte(`{"msg":"it's paid"}`))

		got, err := FormatCurl(rec, "", []string{"X-Debug: true"})
		if err != nil {
			t.Fatalf("FormatCurl: %v", err)
		}

		for _, want := range []string{
			"curl -X POST",
			`-H 'Content-Type: application/json'`,
			`-H 'X-Debug: true'`,
			`-H 'X-Note: it'\''s live'`,
			`--data-raw '{"msg":"it'\''s paid"}'`,
			`'http://127.0.0.1:8787/webhooks/stripe?env=prod'`,
		} {
			if !strings.Contains(got, want) {
				t.Fatalf("FormatCurl output missing %q:\n%s", want, got)
			}
		}
		for _, forbidden := range []string{"Host:", "Content-Length:", "Connection:"} {
			if strings.Contains(got, forbidden) {
				t.Fatalf("FormatCurl output should strip hop-by-hop header %q:\n%s", forbidden, got)
			}
		}
	})

	t.Run("uses forward URL by default and respects --to override", func(t *testing.T) {
		rec := WebhookRecord{
			Method:     http.MethodDelete,
			Path:       "/items/42",
			Query:      "force=1",
			ForwardURL: "http://localhost:4000/ingest",
		}

		gotDefault, err := FormatCurl(rec, "", nil)
		if err != nil {
			t.Fatalf("FormatCurl default: %v", err)
		}
		if !strings.Contains(gotDefault, "curl -X DELETE") || !strings.Contains(gotDefault, `'http://localhost:4000/ingest?force=1'`) {
			t.Fatalf("unexpected default curl:\n%s", gotDefault)
		}
		if strings.Contains(gotDefault, "--data-raw") {
			t.Fatalf("empty body should omit --data-raw:\n%s", gotDefault)
		}

		gotOverride, err := FormatCurl(rec, "https://api.example.com/hook?v=2", nil)
		if err != nil {
			t.Fatalf("FormatCurl override: %v", err)
		}
		if !strings.Contains(gotOverride, `'https://api.example.com/hook?v=2'`) {
			t.Fatalf("expected --to query to be preserved:\n%s", gotOverride)
		}
	})

	t.Run("binary payload uses base64 pipe and data-binary", func(t *testing.T) {
		rec := WebhookRecord{
			Method: http.MethodPost,
			Path:   "/bin",
		}
		rec.SetBody([]byte{0xff, 0x00, 0xfe, 0x01})

		got, err := FormatCurl(rec, "http://localhost:8080/bin", nil)
		if err != nil {
			t.Fatalf("FormatCurl binary: %v", err)
		}
		if !strings.Contains(got, "base64 -d | curl -X POST") || !strings.Contains(got, "--data-binary @-") {
			t.Fatalf("unexpected binary curl output:\n%s", got)
		}
	})

	t.Run("validation errors", func(t *testing.T) {
		rec := WebhookRecord{Method: http.MethodPost, Path: "/x"}
		if _, err := FormatCurl(rec, "not-a-url", nil); err == nil {
			t.Fatalf("expected error for invalid URL")
		}
		if _, err := FormatCurl(rec, "http://localhost:3000/x", []string{"MissingColon"}); err == nil {
			t.Fatalf("expected error for invalid header")
		}
	})
}

func TestCLICurlCommand(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "curl.jsonl")
	store, err := NewStore(storePath)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	r1 := WebhookRecord{
		Timestamp: time.Date(2026, 4, 3, 9, 0, 0, 0, time.UTC),
		Method:    http.MethodPost,
		Path:      "/events",
		Headers:   map[string][]string{"Content-Type": {"application/json"}, "X-Token": {"old"}},
	}
	r1.SetBody([]byte(`{"event":"order.paid"}`))
	if err := store.Append(&r1); err != nil {
		t.Fatalf("Append: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"curl", "last",
		"--store", storePath,
		"--to", "http://localhost:3000/webhook",
		"--header", "X-Token: new",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("curl failed (code %d): %s", code, stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{
		"curl -X POST",
		`-H 'X-Token: new'`,
		`--data-raw '{"event":"order.paid"}'`,
		`'http://localhost:3000/webhook'`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("CLI curl output missing %q:\n%s", want, out)
		}
	}

	// Missing id -> exit code 2
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"curl", "--store", storePath}, &stdout, &stderr); code != 2 {
		t.Fatalf("expected exit code 2 for missing id, got %d (stderr=%q)", code, stderr.String())
	}

	// Non-existent id -> exit code 1
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"curl", "999", "--store", storePath}, &stdout, &stderr); code != 1 {
		t.Fatalf("expected exit code 1 for unknown id, got %d (stderr=%q)", code, stderr.String())
	}
}

func TestFilterRecordsAndListCLI(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "filter.jsonl")
	store, err := NewStore(storePath)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	seed := []WebhookRecord{
		{Timestamp: time.Date(2026, 4, 3, 10, 0, 0, 0, time.UTC), Method: http.MethodPost, Path: "/webhooks/stripe"},
		{Timestamp: time.Date(2026, 4, 3, 10, 1, 0, 0, time.UTC), Method: http.MethodPut, Path: "/webhooks/github"},
		{Timestamp: time.Date(2026, 4, 3, 10, 2, 0, 0, time.UTC), Method: http.MethodPost, Path: "/health"},
	}
	for i := range seed {
		seed[i].SetBody([]byte(`{}`))
		if err := store.Append(&seed[i]); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}

	all, err := store.LoadAll()
	if err != nil {
		t.Fatalf("LoadAll: %v", err)
	}
	if got := FilterRecords(all, "", ""); len(got) != 3 {
		t.Fatalf("empty filter expected 3, got %d", len(got))
	}
	if got := FilterRecords(all, "post", ""); len(got) != 2 {
		t.Fatalf("method=post expected 2, got %d", len(got))
	}
	if got := FilterRecords(all, "", "webhooks"); len(got) != 2 {
		t.Fatalf("path=webhooks (no leading slash) expected 2, got %d", len(got))
	}
	if got := FilterRecords(all, "POST", "/webhooks"); len(got) != 1 || got[0].Path != "/webhooks/stripe" {
		t.Fatalf("combined filter mismatch: %+v", got)
	}

	var stdout, stderr bytes.Buffer
	if code := run([]string{"list", "--store", storePath, "--method", "post", "--path", "/webhooks", "--no-color"}, &stdout, &stderr); code != 0 {
		t.Fatalf("list filtered failed (code %d): %s", code, stderr.String())
	}
	out := stdout.String()
	if !strings.Contains(out, "/webhooks/stripe") || strings.Contains(out, "/webhooks/github") || strings.Contains(out, "/health") {
		t.Fatalf("unexpected filtered list output:\n%s", out)
	}

	// No matches case
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"list", "--store", storePath, "--method", "DELETE", "--no-color"}, &stdout, &stderr); code != 0 {
		t.Fatalf("list no-match failed (code %d): %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "No webhooks match the given filters.") {
		t.Fatalf("expected no-match message, got:\n%s", stdout.String())
	}
}

func TestNoColorEnv(t *testing.T) {
	rec := WebhookRecord{
		ID:            1,
		Timestamp:     time.Date(2026, 4, 3, 12, 0, 0, 0, time.UTC),
		Method:        http.MethodPost,
		Path:          "/webhooks/stripe",
		Headers:       map[string][]string{"Content-Type": {"application/json"}},
		HMACHeader:    "X-Hub-Signature-256",
		HMACStatus:    HMACValid,
		ForwardURL:    "http://localhost:3000/hook",
		ForwardStatus: http.StatusOK,
		ForwardMs:     12,
	}
	rec.SetBody([]byte(`{"ok":true}`))

	t.Run("NO_COLOR disables ANSI escapes across printers", func(t *testing.T) {
		t.Setenv("NO_COLOR", "1")
		var buf bytes.Buffer
		p := NewPrinter(&buf, false)
		p.PrintCapture(rec)
		p.PrintShow(rec)
		p.PrintList([]WebhookRecord{rec}, 10)
		p.PrintNoMatches()
		p.PrintReplay(rec, ReplayResult{
			TargetURL:  "http://localhost:3000/hook",
			StatusCode: http.StatusOK,
			Status:     "200 OK",
			Duration:   5 * time.Millisecond,
			Body:       []byte(`{"ok":true}`),
		})
		if strings.Contains(buf.String(), "\033[") {
			t.Fatalf("expected zero ANSI escape codes when NO_COLOR=1, got:\n%q", buf.String())
		}
	})

	t.Run("colors enabled when NO_COLOR unset and --no-color false", func(t *testing.T) {
		t.Setenv("NO_COLOR", "")
		var colorBuf, plainBuf bytes.Buffer
		NewPrinter(&colorBuf, false).PrintList([]WebhookRecord{rec}, 10)
		if !strings.Contains(colorBuf.String(), "\033[") {
			t.Fatalf("expected ANSI escape codes when NO_COLOR is unset, got:\n%q", colorBuf.String())
		}
		NewPrinter(&plainBuf, true).PrintList([]WebhookRecord{rec}, 10)
		if strings.Contains(plainBuf.String(), "\033[") {
			t.Fatalf("expected zero ANSI escape codes when --no-color is true, got:\n%q", plainBuf.String())
		}
	})
}
