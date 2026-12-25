package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/rameshdharan/pwa-ssh-proxy/internal/auth"
	"github.com/rameshdharan/pwa-ssh-proxy/internal/config"
	"github.com/rameshdharan/pwa-ssh-proxy/internal/server"
	"github.com/rameshdharan/pwa-ssh-proxy/internal/sshbridge"
	"github.com/rameshdharan/pwa-ssh-proxy/internal/webui"
	"golang.org/x/crypto/bcrypt"
)

var version = "dev"

func main() {
	var (
		configPath     = flag.String("config", "", "Path to YAML configuration file")
		listenAddr     = flag.String("listen", "", "Local TCP address to listen on (e.g. 127.0.0.1:8080)")
		hostname       = flag.String("hostname", "", "Public hostname exposed via Cloudflare Tunnel (e.g. ssh.example.com)")
		publicURL      = flag.String("public-url", "", "Explicit public URL override (e.g. https://ssh.example.com)")
		authToken      = flag.String("token", "", "Built-in access token/passphrase for proxy login")
		aclFile        = flag.String("acl", "", "Path to plain-text server-side identity ACL file")
		devMode        = flag.Bool("dev", false, "Enable local development mode (relaxed localhost origins/cookies)")
		allowUnauth    = flag.Bool("allow-unauthenticated", false, "Explicitly disable proxy authentication (use only behind trusted edge auth)")
		hashPassphrase = flag.String("hash-passphrase", "", "Print bcrypt hash for the given passphrase and exit")
		showVersion    = flag.Bool("version", false, "Print version and exit")
	)
	flag.Parse()

	if *showVersion {
		fmt.Printf("pwa-ssh-proxy %s\n", version)
		return
	}

	if *hashPassphrase != "" {
		h, err := bcrypt.GenerateFromPassword([]byte(*hashPassphrase), bcrypt.DefaultCost)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error hashing passphrase: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(string(h))
		return
	}

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))

	cfg, err := config.Load(*configPath)
	if err != nil {
		logger.Error("failed to load configuration", "err", err)
		os.Exit(1)
	}

	// CLI flags override config file and env vars
	if *listenAddr != "" {
		cfg.Server.Listen = *listenAddr
	}
	if *hostname != "" {
		cfg.Server.Hostname = *hostname
	}
	if *publicURL != "" {
		cfg.Server.PublicURL = *publicURL
	}
	if *authToken != "" {
		cfg.Auth.Token = *authToken
	}
	if *aclFile != "" {
		cfg.Auth.ACLFile = *aclFile
	}
	if *devMode {
		cfg.Server.DevMode = true
	}
	if *allowUnauth {
		cfg.Auth.AllowUnauthenticated = true
	}

	ephemeralSecret, err := cfg.Finalize()
	if err != nil {
		logger.Error("invalid configuration", "err", err)
		os.Exit(1)
	}
	if ephemeralSecret {
		logger.Warn("auth.session_secret not set; generated ephemeral secret (sessions will reset on daemon restart)")
	}

	authSvc, err := auth.NewService(cfg, logger)
	if err != nil {
		logger.Error("failed to initialize auth service", "err", err)
		os.Exit(1)
	}

	bridge, err := sshbridge.NewBridge(cfg.SSH, logger)
	if err != nil {
		logger.Error("failed to initialize SSH bridge", "err", err)
		os.Exit(1)
	}

	webFS, err := webui.FS()
	if err != nil {
		logger.Error("failed to load embedded PWA assets", "err", err)
		os.Exit(1)
	}

	srv := server.New(cfg, authSvc, bridge, webFS, logger)
	httpServer := &http.Server{
		Addr:              cfg.Server.Listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	logger.Info("starting pwa-ssh-proxy daemon",
		"version", version,
		"listen", cfg.Server.Listen,
		"hostname", cfg.Server.Hostname,
		"public_url", cfg.Server.PublicURL,
		"token_auth", cfg.HasTokenAuth(),
		"google_oidc", cfg.Auth.Google.Enabled,
		"apple_oidc", cfg.Auth.Apple.Enabled,
		"acl_file", cfg.Auth.ACLFile,
	)

	errCh := make(chan error, 1)
	go func() {
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		logger.Info("shutting down gracefully", "signal", sig.String())
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(ctx); err != nil {
			logger.Error("graceful shutdown failed", "err", err)
		}
	case err := <-errCh:
		if err != nil {
			logger.Error("http server failed", "err", err)
			os.Exit(1)
		}
	}
}
