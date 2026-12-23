// Command http-firewall protects a web application from attacks in HTTP requests, and
// withholds responses that would leak data.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/thirathawat/http-firewall/internal/policy"
	"github.com/thirathawat/http-firewall/internal/proxy"
)

const (
	readHeaderTimeout = 10 * time.Second
	idleTimeout       = 2 * time.Minute
	maxHeaderBytes    = 32 << 10
	// shutdownTimeout is how long running requests have to finish after a signal to stop.
	shutdownTimeout = 5 * time.Second
)

type options struct {
	origin     *url.URL
	listen     string
	configPath string // Empty for the default policy.
	mode       proxy.Mode
}

func main() {
	opts, err := parseOptions(os.Args[1:], os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "http-firewall:", err)
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	// The HTTP client of Go reports unexpected data with this logger, and quotes the data.
	log.SetOutput(io.Discard)
	if err := run(ctx, opts, logger); err != nil {
		logger.Error("stop", "error", err)
		os.Exit(1)
	}
}

// parseOptions reads command-line arguments. If they ask for help, it writes the usage
// to output.
func parseOptions(args []string, output io.Writer) (options, error) {
	var opts options
	flags := flag.NewFlagSet("http-firewall", flag.ContinueOnError)
	// The caller reports errors, so only a request for help prints here.
	flags.SetOutput(io.Discard)
	origin := flags.String("origin", "", "forward requests to the application at this `URL` (required)")
	flags.StringVar(&opts.listen, "listen", "127.0.0.1:8080", "accept clients on this `host:port`")
	flags.StringVar(&opts.configPath, "config", "", "read rules and limits from this JSON `file`")
	logOnly := flags.Bool("log-only", false, "log what the firewall would block, and let it through")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			flags.SetOutput(output)
			flags.Usage()
		}
		return options{}, err
	}
	if flags.NArg() > 0 {
		return options{}, fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	if *logOnly {
		opts.mode = proxy.LogOnly
	}
	var err error
	if opts.origin, err = parseOrigin(*origin); err != nil {
		return options{}, err
	}
	return opts, nil
}

// parseOrigin returns the URL of an application. Its errors don't contain rawURL, which
// might have a password.
func parseOrigin(rawURL string) (*url.URL, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, errors.New("set -origin to the URL of the application, such as http://127.0.0.1:3000")
	}
	if hostOnly := (&url.URL{Scheme: u.Scheme, Host: u.Host}).String(); rawURL != hostOnly && rawURL != hostOnly+"/" {
		return nil, errors.New("-origin must have only a scheme, a host, and a port, such as http://127.0.0.1:3000")
	}
	return u, nil
}

// run protects the application until ctx is canceled or the server fails.
func run(ctx context.Context, opts options, logger *slog.Logger) error {
	rules, err := loadPolicy(opts.configPath)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", opts.listen)
	if err != nil {
		return err
	}
	logger.Info("accept clients", "origin", opts.origin.String(), "address", listener.Addr().String())
	srv := &http.Server{
		Handler:           proxy.New(opts.origin, rules, opts.mode, logger),
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
	return serve(ctx, srv, listener, logger)
}

// loadPolicy reads the config at path. An empty path stands for a config without fields.
func loadPolicy(path string) (*policy.Policy, error) {
	if path == "" {
		return policy.Parse([]byte("{}"))
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	rules, err := policy.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	return rules, nil
}

// serve answers clients until ctx is canceled, and then gives running requests time to finish.
func serve(ctx context.Context, srv *http.Server, listener net.Listener, logger *slog.Logger) error {
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(listener) }()
	select {
	case err := <-serveErr:
		return err
	case <-ctx.Done():
	}

	logger.Info("stop after running requests finish", "timeout", shutdownTimeout)
	timeoutCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	err := srv.Shutdown(timeoutCtx)
	if errors.Is(err, context.DeadlineExceeded) {
		logger.Warn("drop requests that are still running")
		return srv.Close()
	}
	return err
}
