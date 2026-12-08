package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

const version = "0.2.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

type stringSliceFlag []string

func (s *stringSliceFlag) String() string     { return strings.Join(*s, ", ") }
func (s *stringSliceFlag) Set(v string) error { *s = append(*s, v); return nil }

// run executes the CLI with the given arguments and I/O streams, returning an exit code.
func run(args []string, stdout, stderr io.Writer) int {
	return runCtx(context.Background(), args, stdout, stderr)
}

func runCtx(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return cmdListen(ctx, nil, stdout, stderr)
	}

	switch args[0] {
	case "listen":
		return cmdListen(ctx, args[1:], stdout, stderr)
	case "list", "ls":
		return cmdList(args[1:], stdout, stderr)
	case "show", "inspect":
		return cmdShow(args[1:], stdout, stderr)
	case "replay":
		return cmdReplay(ctx, args[1:], stdout, stderr)
	case "curl":
		return cmdCurl(args[1:], stdout, stderr)
	case "version", "-v", "--version":
		fmt.Fprintf(stdout, "hookbox %s\n", version)
		return 0
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	default:
		if strings.HasPrefix(args[0], "-") {
			return cmdListen(ctx, args, stdout, stderr)
		}
		fmt.Fprintf(stderr, "hookbox: unknown command %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `hookbox - zero-dependency local webhook catcher, inspector, and replayer

Usage:
  hookbox [listen flags]
  hookbox <command> [flags]

Commands:
  listen   Start HTTP server to catch, inspect, store, and forward webhooks (default)
  list     List captured webhooks from the local JSONL store
  show     Display full headers and body of a captured webhook (<id|last>)
  replay   Replay a captured webhook (<id|last>) to a target URL
  curl     Export a captured webhook (<id|last>) as a copy-pasteable curl command
  version  Print hookbox version

Run 'hookbox <command> -h' for command-specific flags.
`)
}

func parseFlags(fs *flag.FlagSet, args []string) (exitCode int, ok bool) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0, false
		}
		return 2, false
	}
	return 0, true
}

func cmdListen(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("listen", flag.ContinueOnError)
	fs.SetOutput(stderr)

	host := fs.String("host", "127.0.0.1", "bind host")
	port := fs.Int("port", 8787, "bind port")
	storePath := fs.String("store", "webhooks.jsonl", "path to JSONL store file")
	forwardURL := fs.String("forward", "", "optional upstream URL to forward webhooks live")
	statusCode := fs.Int("status", http.StatusOK, "HTTP status code returned to webhook senders")
	hmacSecret := fs.String("hmac-secret", "", "shared secret for HMAC-SHA256 verification")
	hmacHeader := fs.String("hmac-header", "X-Hub-Signature-256", "header containing the HMAC-SHA256 signature")
	noColor := fs.Bool("no-color", false, "disable ANSI colors")

	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	if *statusCode < 100 || *statusCode > 599 {
		fmt.Fprintf(stderr, "hookbox listen: invalid --status %d (must be 100-599)\n", *statusCode)
		return 2
	}

	store, err := NewStore(*storePath)
	if err != nil {
		fmt.Fprintf(stderr, "hookbox listen: %v\n", err)
		return 1
	}

	handler := NewHandler(ListenConfig{
		Store:      store,
		Printer:    NewPrinter(stdout, *noColor),
		ErrOut:     stderr,
		StatusCode: *statusCode,
		ForwardURL: *forwardURL,
		HMACSecret: *hmacSecret,
		HMACHeader: *hmacHeader,
	})

	ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", *host, *port))
	if err != nil {
		fmt.Fprintf(stderr, "hookbox listen: %v\n", err)
		return 1
	}

	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second}

	fmt.Fprintf(stdout, "hookbox listening on http://%s\n", ln.Addr().String())
	fmt.Fprintf(stdout, "  store:   %s\n", *storePath)
	if *forwardURL != "" {
		fmt.Fprintf(stdout, "  forward: %s\n", *forwardURL)
	}
	if *hmacSecret != "" {
		fmt.Fprintf(stdout, "  hmac:    %s (HMAC-SHA256)\n", *hmacHeader)
	}
	fmt.Fprintln(stdout)

	sigCtx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		if err != nil {
			fmt.Fprintf(stderr, "hookbox listen: %v\n", err)
			return 1
		}
		return 0
	case <-sigCtx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		<-errCh
		fmt.Fprintln(stdout, "hookbox stopped.")
		return 0
	}
}

func cmdList(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	fs.SetOutput(stderr)

	storePath := fs.String("store", "webhooks.jsonl", "path to JSONL store file")
	limit := fs.Int("limit", 20, "maximum number of recent webhooks to show (0 for all)")
	methodFilter := fs.String("method", "", "filter by HTTP method (case-insensitive, e.g. POST)")
	pathFilter := fs.String("path", "", "filter by request path prefix (e.g. /webhooks)")
	noColor := fs.Bool("no-color", false, "disable ANSI colors")

	if code, ok := parseFlags(fs, args); !ok {
		return code
	}

	store, err := NewStore(*storePath)
	if err != nil {
		fmt.Fprintf(stderr, "hookbox list: %v\n", err)
		return 1
	}
	records, err := store.LoadAll()
	if err != nil {
		fmt.Fprintf(stderr, "hookbox list: %v\n", err)
		return 1
	}

	printer := NewPrinter(stdout, *noColor)
	filtered := FilterRecords(records, *methodFilter, *pathFilter)
	if len(records) > 0 && len(filtered) == 0 {
		printer.PrintNoMatches()
		return 0
	}

	printer.PrintList(filtered, *limit)
	return 0
}

func cmdShow(args []string, stdout, stderr io.Writer) int {
	selector, flagArgs := extractLeadingPositional(args)

	fs := flag.NewFlagSet("show", flag.ContinueOnError)
	fs.SetOutput(stderr)

	storePath := fs.String("store", "webhooks.jsonl", "path to JSONL store file")
	noColor := fs.Bool("no-color", false, "disable ANSI colors")

	if code, ok := parseFlags(fs, flagArgs); !ok {
		return code
	}
	if selector == "" {
		selector = fs.Arg(0)
	}
	if selector == "" {
		fmt.Fprintln(stderr, "hookbox show: missing webhook id (usage: hookbox show <id|last> [--store webhooks.jsonl])")
		return 2
	}

	store, err := NewStore(*storePath)
	if err != nil {
		fmt.Fprintf(stderr, "hookbox show: %v\n", err)
		return 1
	}
	rec, err := store.Get(selector)
	if err != nil {
		fmt.Fprintf(stderr, "hookbox show: %v\n", err)
		return 1
	}

	NewPrinter(stdout, *noColor).PrintShow(rec)
	return 0
}

func cmdReplay(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	selector, flagArgs := extractLeadingPositional(args)

	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	fs.SetOutput(stderr)

	toURL := fs.String("to", "", "target URL to replay the webhook to (required)")
	storePath := fs.String("store", "webhooks.jsonl", "path to JSONL store file")
	noColor := fs.Bool("no-color", false, "disable ANSI colors")
	var headers stringSliceFlag
	fs.Var(&headers, "header", "extra or override header in Key:Value format (repeatable)")

	if code, ok := parseFlags(fs, flagArgs); !ok {
		return code
	}
	if selector == "" {
		selector = fs.Arg(0)
	}
	if selector == "" {
		fmt.Fprintln(stderr, "hookbox replay: missing webhook id (usage: hookbox replay <id|last> --to <url>)")
		return 2
	}
	if *toURL == "" {
		fmt.Fprintln(stderr, "hookbox replay: --to <url> is required")
		return 2
	}

	store, err := NewStore(*storePath)
	if err != nil {
		fmt.Fprintf(stderr, "hookbox replay: %v\n", err)
		return 1
	}
	rec, err := store.Get(selector)
	if err != nil {
		fmt.Fprintf(stderr, "hookbox replay: %v\n", err)
		return 1
	}

	res, err := Replay(ctx, nil, rec, *toURL, headers)
	if err != nil {
		fmt.Fprintf(stderr, "hookbox replay: %v\n", err)
		return 1
	}

	NewPrinter(stdout, *noColor).PrintReplay(rec, res)
	return 0
}

func cmdCurl(args []string, stdout, stderr io.Writer) int {
	selector, flagArgs := extractLeadingPositional(args)

	fs := flag.NewFlagSet("curl", flag.ContinueOnError)
	fs.SetOutput(stderr)

	storePath := fs.String("store", "webhooks.jsonl", "path to JSONL store file")
	toURL := fs.String("to", "", "optional target URL (defaults to recorded forward URL or http://127.0.0.1:8787<path>)")
	var headers stringSliceFlag
	fs.Var(&headers, "header", "extra or override header in Key:Value format (repeatable)")

	if code, ok := parseFlags(fs, flagArgs); !ok {
		return code
	}
	if selector == "" {
		selector = fs.Arg(0)
	}
	if selector == "" {
		fmt.Fprintln(stderr, "hookbox curl: missing webhook id (usage: hookbox curl <id|last> [--store webhooks.jsonl] [--to <url>])")
		return 2
	}

	store, err := NewStore(*storePath)
	if err != nil {
		fmt.Fprintf(stderr, "hookbox curl: %v\n", err)
		return 1
	}
	rec, err := store.Get(selector)
	if err != nil {
		fmt.Fprintf(stderr, "hookbox curl: %v\n", err)
		return 1
	}

	cmd, err := FormatCurl(rec, *toURL, headers)
	if err != nil {
		fmt.Fprintf(stderr, "hookbox curl: %v\n", err)
		return 1
	}

	fmt.Fprintln(stdout, cmd)
	return 0
}

// extractLeadingPositional pulls out a leading non-flag argument so users can write
// both `hookbox replay 1 --to http://...` and `hookbox replay --to http://... 1`.
func extractLeadingPositional(args []string) (string, []string) {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		return args[0], args[1:]
	}
	return "", args
}
