package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/Vish-2101/bastion/internal/auth"
	"github.com/Vish-2101/bastion/internal/node"
)

// runDev starts a complete demo cluster in one process, creating
// certificates, keys and an admin token on first use. It is for local
// development and demos; production nodes run "bastion server".
func runDev(args []string) error {
	fs := newFlagSet("dev")
	var (
		dir       = fs.String("dir", ".bastion-dev", "directory for certificates, secrets and data")
		count     = fs.Int("nodes", 3, "number of nodes")
		apiPort   = fs.Int("api-port", 8441, "API port of the first node (the others follow)")
		peerPort  = fs.Int("peer-port", 7441, "peer port of the first node")
		plaintext = fs.Bool("plaintext", false, "serve the API over plain HTTP on 127.0.0.1 (for browsers that do not trust the dev CA)")
		logLevel  = fs.String("log-level", "info", "log level")
		ipRate    = fs.Float64("rate-limit", 50, "requests per second allowed per client IP")
		ipBurst   = fs.Int("rate-burst", 100, "burst size of the per-IP rate limit")
		noSync    = fs.Bool("unsafe-no-fsync", false, "skip fsync (acknowledged writes can be lost on power failure)")
	)
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *count < 1 || *count > 7 {
		return errors.New("--nodes must be between 1 and 7")
	}
	logger, err := newLogger("text", *logLevel, os.Stderr)
	if err != nil {
		return err
	}
	ids := make([]string, *count)
	peers := map[string]string{}
	for i := range ids {
		ids[i] = "node" + strconv.Itoa(i+1)
		peers[ids[i]] = fmt.Sprintf("https://127.0.0.1:%d", *peerPort+i)
	}
	certs := filepath.Join(*dir, "certs")
	if _, err := os.Stat(filepath.Join(certs, "ca.pem")); err != nil {
		if err := runCerts([]string{"--out", certs, "--nodes", joinIDs(ids)}); err != nil {
			return err
		}
	}
	for _, f := range []string{"data.key", "demo.key"} {
		if _, err := os.Stat(filepath.Join(*dir, f)); err != nil {
			if err := writeNewSecret(filepath.Join(*dir, f)); err != nil {
				return err
			}
		}
	}
	tokens := filepath.Join(*dir, "tokens.json")
	if _, err := os.Stat(tokens); err != nil {
		token, hash, err := auth.NewToken()
		if err != nil {
			return err
		}
		tf := &auth.TokenFile{Version: 1, Tokens: []auth.TokenRecord{{
			ID: "tok_dev_admin", Name: "dev-admin", Role: auth.RoleAdmin, SHA256: hash, CreatedAt: time.Now().UTC().Truncate(time.Second),
		}}}
		if err := auth.SaveTokenFile(tokens, tf); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(*dir, "admin.token"), []byte(token+"\n"), 0o600); err != nil {
			return err
		}
	}
	dataKey, err := readSecret(filepath.Join(*dir, "data.key"))
	if err != nil {
		return err
	}
	demoKey, err := readSecret(filepath.Join(*dir, "demo.key"))
	if err != nil {
		return err
	}

	var nodes []*node.Node
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		for _, n := range nodes {
			_ = n.Close(ctx)
		}
	}()
	for i, id := range ids {
		n, err := node.Start(node.Config{
			ID:            id,
			Peers:         peers,
			PeerListen:    fmt.Sprintf("127.0.0.1:%d", *peerPort+i),
			APIListen:     fmt.Sprintf("127.0.0.1:%d", *apiPort+i),
			DataDir:       filepath.Join(*dir, "data", id),
			DataKey:       dataKey,
			CAFile:        filepath.Join(certs, "ca.pem"),
			PeerCert:      filepath.Join(certs, id, "peer.pem"),
			PeerKey:       filepath.Join(certs, id, "peer-key.pem"),
			APICert:       filepath.Join(certs, id, "api.pem"),
			APIKey:        filepath.Join(certs, id, "api-key.pem"),
			APIPlaintext:  *plaintext,
			TokensFile:    tokens,
			Demo:          true,
			DemoSecret:    demoKey,
			EphemeralTTL:  time.Hour,
			ChaosCooldown: 3 * time.Second,
			// Snapshot often so compaction and snapshot transfers are visible.
			SnapshotEntries: 256,
			IPRate:          *ipRate,
			IPBurst:         *ipBurst,
			NoSync:          *noSync,
			Logger:          logger,
		})
		if err != nil {
			return fmt.Errorf("starting %s: %w", id, err)
		}
		nodes = append(nodes, n)
	}
	scheme := "https"
	if *plaintext {
		scheme = "http"
	}
	fmt.Printf("\nBastion dev cluster is running (%d nodes).\n", *count)
	for i, id := range ids {
		fmt.Printf("  %s  dashboard/API %s://127.0.0.1:%d/\n", id, scheme, *apiPort+i)
	}
	if !*plaintext {
		fmt.Printf("  Trust %s to avoid browser warnings, or pass --plaintext.\n", filepath.Join(certs, "ca.pem"))
	}
	fmt.Printf("  Admin token: %s (keep it private)\n\n", filepath.Join(*dir, "admin.token"))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	return nil
}

func joinIDs(ids []string) string {
	out := ""
	for i, id := range ids {
		if i > 0 {
			out += ","
		}
		out += id
	}
	return out
}
