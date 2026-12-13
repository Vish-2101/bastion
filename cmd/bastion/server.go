package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Vish-2101/bastion/internal/node"
)

func runServer(args []string) error {
	fs := newFlagSet("server")
	var (
		id             = fs.String("id", "", "this node's ID (must match its peer certificate)")
		peers          = fs.String("peers", "", "all members as id=https://host:port,... (this node included)")
		peerListen     = fs.String("peer-listen", ":7000", "address of the mutual-TLS peer listener")
		apiListen      = fs.String("api-listen", ":8443", "address of the HTTPS API listener")
		dataDir        = fs.String("data-dir", "/data", "directory for the write-ahead log and snapshots")
		dataKeyFile    = fs.String("data-key-file", "", "file holding the 256-bit encryption-at-rest key")
		noEncryption   = fs.Bool("insecure-no-encryption", false, "allow storing data unencrypted (not recommended)")
		caFile         = fs.String("ca-file", "", "cluster CA certificate (PEM)")
		peerCert       = fs.String("peer-cert-file", "", "this node's peer certificate (PEM)")
		peerKey        = fs.String("peer-key-file", "", "this node's peer private key (PEM)")
		apiCert        = fs.String("api-cert-file", "", "API server certificate (PEM)")
		apiKey         = fs.String("api-key-file", "", "API server private key (PEM)")
		apiPlain       = fs.Bool("insecure-api-plaintext", false, "serve the API over plain HTTP (loopback addresses only)")
		tokensFile     = fs.String("tokens-file", "", "API token store (JSON, see \"bastion token\")")
		demoMode       = fs.Bool("demo", false, "enable the public demo: dashboard, visitor sessions, fault injection, bank workload")
		demoSecretFile = fs.String("demo-secret-file", "", "file holding the secret that signs demo sessions (shared by all nodes)")
		trusted        = fs.String("trusted-proxies", "", "comma-separated proxy CIDRs allowed to set X-Forwarded-For")
		hosts          = fs.String("allowed-hosts", "", "comma-separated Host names to serve (default: any)")
		noSync         = fs.Bool("unsafe-no-fsync", false, "skip fsync (benchmarks only: acknowledged writes can be lost on power failure)")
		snapEvery      = fs.Uint64("snapshot-entries", 10000, "take a snapshot and compact the log every this many applied entries")
		ipRate         = fs.Float64("rate-limit", 50, "requests per second allowed per client IP")
		ipBurst        = fs.Int("rate-burst", 100, "burst size of the per-IP rate limit")
		logFormat      = fs.String("log-format", "json", "log format: json or text")
		logLevel       = fs.String("log-level", "info", "log level: debug, info, warn or error")
	)
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	logger, err := newLogger(*logFormat, *logLevel, os.Stderr)
	if err != nil {
		return err
	}
	peerMap, err := node.ParsePeers(*peers)
	if err != nil {
		return err
	}
	cfg := node.Config{
		ID:               *id,
		Peers:            peerMap,
		PeerListen:       *peerListen,
		APIListen:        *apiListen,
		DataDir:          *dataDir,
		AllowUnencrypted: *noEncryption,
		CAFile:           *caFile,
		PeerCert:         *peerCert,
		PeerKey:          *peerKey,
		APICert:          *apiCert,
		APIKey:           *apiKey,
		APIPlaintext:     *apiPlain,
		TokensFile:       *tokensFile,
		Demo:             *demoMode,
		TrustedProxies:   splitList(*trusted),
		AllowedHosts:     splitList(*hosts),
		NoSync:           *noSync,
		SnapshotEntries:  *snapEvery,
		IPRate:           *ipRate,
		IPBurst:          *ipBurst,
		EphemeralTTL:     2 * time.Hour,
		Logger:           logger,
	}
	if *dataKeyFile != "" {
		if cfg.DataKey, err = readSecret(*dataKeyFile); err != nil {
			return err
		}
	}
	if *demoMode {
		if *demoSecretFile == "" {
			return fmt.Errorf("--demo requires --demo-secret-file")
		}
		if cfg.DemoSecret, err = readSecret(*demoSecretFile); err != nil {
			return err
		}
	}
	if *noSync {
		logger.Warn("fsync disabled: acknowledged writes may be lost on power failure")
	}
	if *tokensFile == "" && !*demoMode {
		logger.Warn("no tokens file and no demo mode: no client can authenticate")
	}

	n, err := node.Start(cfg)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	logger.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return n.Close(shutdownCtx)
}
