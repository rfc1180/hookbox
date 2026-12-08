package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"
)

const (
	ansiReset   = "\033[0m"
	ansiBold    = "\033[1m"
	ansiDim     = "\033[2m"
	ansiRed     = "\033[31m"
	ansiGreen   = "\033[32m"
	ansiYellow  = "\033[33m"
	ansiMagenta = "\033[35m"
	ansiCyan    = "\033[36m"
)

// Printer handles colorized or plain terminal formatting.
type Printer struct {
	out   io.Writer
	color bool
}

// NewPrinter creates a Printer that honors NO_COLOR and explicit --no-color.
func NewPrinter(out io.Writer, noColor bool) *Printer {
	return &Printer{out: out, color: !noColor && os.Getenv("NO_COLOR") == ""}
}

func (p *Printer) paint(code, s string) string {
	if !p.color {
		return s
	}
	return code + s + ansiReset
}

func methodColor(method string) string {
	switch strings.ToUpper(method) {
	case "POST":
		return ansiGreen
	case "PUT", "PATCH":
		return ansiYellow
	case "DELETE":
		return ansiRed
	case "GET":
		return ansiCyan
	default:
		return ansiMagenta
	}
}

func statusColor(code int) string {
	switch {
	case code >= 200 && code < 300:
		return ansiGreen
	case code >= 300 && code < 400:
		return ansiCyan
	case code >= 400 && code < 500:
		return ansiYellow
	default:
		return ansiRed
	}
}

func (p *Printer) formatHMAC(status string) string {
	switch status {
	case HMACValid:
		return p.paint(ansiGreen, "HMAC: valid")
	case HMACInvalid:
		return p.paint(ansiRed, "HMAC: INVALID")
	case HMACMissing:
		return p.paint(ansiYellow, "HMAC: missing")
	default:
		return ""
	}
}

// PrintCapture writes a live incoming webhook capture to the terminal.
func (p *Printer) PrintCapture(rec WebhookRecord) {
	line := fmt.Sprintf("%s  %s  %s %s  (%s)",
		p.paint(ansiBold+ansiCyan, fmt.Sprintf("#%d", rec.ID)),
		p.paint(ansiDim, rec.Timestamp.Local().Format("15:04:05")),
		p.paint(ansiBold+methodColor(rec.Method), rec.Method),
		p.paint(ansiBold, rec.RequestTarget()),
		p.paint(ansiDim, formatBytes(rec.ContentLength)),
	)
	if rec.HMACStatus != "" {
		line += "  [" + p.formatHMAC(rec.HMACStatus) + "]"
	}
	fmt.Fprintln(p.out, line)

	for _, k := range sortedHeaderKeys(rec.Headers) {
		fmt.Fprintf(p.out, "  %s: %s\n", p.paint(ansiDim, k), strings.Join(rec.Headers[k], ", "))
	}

	if rec.ContentLength > 0 {
		fmt.Fprintln(p.out, indentLines(p.formatBody(rec), "  "))
	}

	if rec.ForwardURL != "" {
		outcome := p.paint(statusColor(rec.ForwardStatus), fmt.Sprintf("%d", rec.ForwardStatus))
		if rec.ForwardError != "" {
			outcome = p.paint(ansiRed, "ERROR: "+rec.ForwardError)
		}
		fmt.Fprintf(p.out, "  %s %s -> %s (%dms)\n",
			p.paint(ansiMagenta, "forward"), rec.ForwardURL, outcome, rec.ForwardMs)
	}
	fmt.Fprintln(p.out)
}

// PrintShow writes full details of a single stored webhook.
func (p *Printer) PrintShow(rec WebhookRecord) {
	fmt.Fprintf(p.out, "%s  %s  %s %s\n",
		p.paint(ansiBold+ansiCyan, fmt.Sprintf("#%d", rec.ID)),
		p.paint(ansiDim, rec.Timestamp.Format(time.RFC3339)),
		p.paint(ansiBold+methodColor(rec.Method), rec.Method),
		p.paint(ansiBold, rec.RequestTarget()),
	)
	fmt.Fprintf(p.out, "Size: %s", formatBytes(rec.ContentLength))
	if rec.RemoteAddr != "" {
		fmt.Fprintf(p.out, "  From: %s", rec.RemoteAddr)
	}
	if rec.HMACStatus != "" {
		fmt.Fprintf(p.out, "  %s (%s)", p.formatHMAC(rec.HMACStatus), rec.HMACHeader)
	}
	fmt.Fprintln(p.out)

	if rec.ForwardURL != "" {
		if rec.ForwardError != "" {
			fmt.Fprintf(p.out, "Forward: %s -> ERROR: %s (%dms)\n", rec.ForwardURL, rec.ForwardError, rec.ForwardMs)
		} else {
			fmt.Fprintf(p.out, "Forward: %s -> %d (%dms)\n", rec.ForwardURL, rec.ForwardStatus, rec.ForwardMs)
		}
	}

	fmt.Fprintln(p.out)
	fmt.Fprintln(p.out, p.paint(ansiBold, "Headers:"))
	for _, k := range sortedHeaderKeys(rec.Headers) {
		fmt.Fprintf(p.out, "  %s: %s\n", p.paint(ansiCyan, k), strings.Join(rec.Headers[k], ", "))
	}

	fmt.Fprintln(p.out)
	fmt.Fprintln(p.out, p.paint(ansiBold, "Body:"))
	if rec.ContentLength == 0 {
		fmt.Fprintln(p.out, p.paint(ansiDim, "  <empty>"))
	} else {
		fmt.Fprintln(p.out, indentLines(p.formatBody(rec), "  "))
	}
}

// PrintNoMatches writes a message when list filters exclude all stored webhooks.
func (p *Printer) PrintNoMatches() {
	fmt.Fprintln(p.out, p.paint(ansiDim, "No webhooks match the given filters."))
}

// PrintList writes a tabular summary of captured webhooks (most recent last).
func (p *Printer) PrintList(records []WebhookRecord, limit int) {
	if len(records) == 0 {
		fmt.Fprintln(p.out, p.paint(ansiDim, "No webhooks captured yet."))
		return
	}
	if limit > 0 && len(records) > limit {
		records = records[len(records)-limit:]
	}

	tw := tabwriter.NewWriter(p.out, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tTIMESTAMP\tMETHOD\tPATH\tSIZE\tHMAC\tFORWARD")
	for _, rec := range records {
		target := rec.RequestTarget()
		if len(target) > 48 {
			target = target[:45] + "..."
		}
		hmacCol := "-"
		if rec.HMACStatus != "" {
			hmacCol = rec.HMACStatus
		}
		fwdCol := p.paint(ansiDim, "-")
		if rec.ForwardURL != "" {
			if rec.ForwardError != "" {
				fwdCol = p.paint(ansiRed, "error")
			} else {
				fwdCol = p.paint(statusColor(rec.ForwardStatus), fmt.Sprintf("%d (%dms)", rec.ForwardStatus, rec.ForwardMs))
			}
		}
		fmt.Fprintf(tw, "#%d\t%s\t%s\t%s\t%s\t%s\t%s\n",
			rec.ID,
			rec.Timestamp.Local().Format("2006-01-02 15:04:05"),
			rec.Method,
			target,
			formatBytes(rec.ContentLength),
			hmacCol,
			fwdCol,
		)
	}
	tw.Flush()
}

// PrintReplay writes the outcome of a replay operation.
func (p *Printer) PrintReplay(rec WebhookRecord, res ReplayResult) {
	fmt.Fprintf(p.out, "Replayed %s (%s %s) -> %s\n",
		p.paint(ansiBold+ansiCyan, fmt.Sprintf("#%d", rec.ID)),
		rec.Method,
		rec.Path,
		res.TargetURL,
	)
	fmt.Fprintf(p.out, "Status: %s  Latency: %dms  Size: %s\n",
		p.paint(ansiBold+statusColor(res.StatusCode), res.Status),
		res.Duration.Milliseconds(),
		formatBytes(len(res.Body)),
	)
	if len(res.Body) > 0 {
		preview := prettyJSONOrRaw(res.Body)
		if len(preview) > 1000 {
			preview = preview[:1000] + "\n... (truncated)"
		}
		fmt.Fprintln(p.out)
		fmt.Fprintln(p.out, p.paint(ansiBold, "Response preview:"))
		fmt.Fprintln(p.out, indentLines(preview, "  "))
	}
}

func (p *Printer) formatBody(rec WebhookRecord) string {
	if rec.BodyBase64 {
		return p.paint(ansiDim, fmt.Sprintf("<binary %s, base64-encoded>", formatBytes(rec.ContentLength)))
	}
	return prettyJSONOrRaw([]byte(rec.Body))
}

func prettyJSONOrRaw(data []byte) string {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
		var buf bytes.Buffer
		if err := json.Indent(&buf, trimmed, "", "  "); err == nil {
			return buf.String()
		}
	}
	return string(data)
}

func sortedHeaderKeys(h map[string][]string) []string {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func indentLines(s, prefix string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i, l := range lines {
		lines[i] = prefix + l
	}
	return strings.Join(lines, "\n")
}

func formatBytes(n int) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%dB", n)
	case n < 1024*1024:
		return fmt.Sprintf("%.1fKB", float64(n)/1024)
	default:
		return fmt.Sprintf("%.1fMB", float64(n)/(1024*1024))
	}
}

// FormatCurl renders a captured webhook as a copy-pasteable curl command.
func FormatCurl(rec WebhookRecord, targetURL string, extraHeaders []string) (string, error) {
	resolvedURL, err := resolveCurlURL(rec, targetURL)
	if err != nil {
		return "", err
	}

	method := rec.Method
	if method == "" {
		method = http.MethodPost
	}

	headers := make(http.Header)
	for k, vals := range rec.Headers {
		canon := http.CanonicalHeaderKey(k)
		if hopByHopHeaders[canon] {
			continue
		}
		for _, v := range vals {
			headers.Add(canon, v)
		}
	}
	for _, h := range extraHeaders {
		k, v, ok := strings.Cut(h, ":")
		if !ok || strings.TrimSpace(k) == "" {
			return "", fmt.Errorf("invalid header %q (expected Key:Value)", h)
		}
		headers.Set(strings.TrimSpace(k), strings.TrimSpace(v))
	}

	rawBody, err := rec.RawBody()
	if err != nil {
		return "", fmt.Errorf("decode webhook body: %w", err)
	}

	methodArg := method
	if !isSafeShellToken(methodArg) {
		methodArg = shellQuote(methodArg)
	}

	parts := []string{fmt.Sprintf("curl -X %s", methodArg)}
	for _, k := range sortedHeaderKeys(headers) {
		for _, v := range headers[k] {
			parts = append(parts, fmt.Sprintf("  -H %s", shellQuote(k+": "+v)))
		}
	}

	var prefix string
	if len(rawBody) > 0 {
		if rec.BodyBase64 {
			encoded := base64.StdEncoding.EncodeToString(rawBody)
			prefix = fmt.Sprintf("printf '%%s' %s | base64 -d | ", shellQuote(encoded))
			parts = append(parts, "  --data-binary @-")
		} else {
			parts = append(parts, fmt.Sprintf("  --data-raw %s", shellQuote(string(rawBody))))
		}
	}

	parts = append(parts, "  "+shellQuote(resolvedURL))
	return prefix + strings.Join(parts, " \\\n"), nil
}

func resolveCurlURL(rec WebhookRecord, targetURL string) (string, error) {
	if targetURL == "" {
		if rec.ForwardURL != "" {
			targetURL = rec.ForwardURL
		} else {
			path := rec.Path
			if path == "" {
				path = "/"
			} else if !strings.HasPrefix(path, "/") {
				path = "/" + path
			}
			targetURL = "http://127.0.0.1:8787" + path
		}
	}

	u, err := url.Parse(targetURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("invalid target URL %q", targetURL)
	}
	if u.RawQuery == "" && rec.Query != "" {
		u.RawQuery = rec.Query
	}
	return u.String(), nil
}

// shellQuote wraps s in POSIX single quotes, escaping embedded single quotes.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func isSafeShellToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}
