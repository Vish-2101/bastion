// Command bastion runs and operates Bastion, a Raft-replicated key-value
// store.
package main

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"runtime/debug"
	"strings"
)

const usage = `bastion: a Raft-replicated, encrypted key-value store

Usage:
  bastion server       run a node
  bastion dev          run a local 3-node demo cluster in one process
  bastion certs        create the cluster CA and node certificates
  bastion keygen       create a 256-bit secret (data key or demo secret)
  bastion token        create, list or revoke API tokens
  bastion kv           read and write keys (token from $BASTION_TOKEN)
  bastion bench        measure throughput and latency over the API
  bastion healthcheck  probe a node's readiness (for container health checks)
  bastion verify       check a running deployment end to end, failover included
  bastion version      print version information

Run "bastion <command> -h" for the command's flags. Every flag can also be
set through an environment variable: --data-dir is BASTION_DATA_DIR.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmds := map[string]func([]string) error{
		"server":      runServer,
		"dev":         runDev,
		"certs":       runCerts,
		"keygen":      runKeygen,
		"token":       runToken,
		"kv":          runKV,
		"bench":       runBench,
		"healthcheck": runHealthcheck,
		"verify":      runVerify,
		"version":     runVersion,
	}
	cmd, ok := cmds[os.Args[1]]
	if !ok {
		if os.Args[1] == "-h" || os.Args[1] == "--help" || os.Args[1] == "help" {
			fmt.Print(usage)
			return
		}
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
	if err := cmd(os.Args[2:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// version is set at build time with -ldflags "-X main.version=v1.2.3".
var version = "dev"

func runVersion([]string) error {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		fmt.Println("bastion", version)
		return nil
	}
	rev, modified := "unknown", ""
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			if s.Value == "true" {
				modified = " (modified)"
			}
		}
	}
	fmt.Printf("bastion %s, revision %s%s, %s\n", version, rev, modified, info.GoVersion)
	return nil
}

// newFlagSet returns a flag set whose flags fall back to BASTION_* env vars.
func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	return fs
}

// parseFlags parses args, then fills unset flags from the environment.
func parseFlags(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	var err error
	fs.VisitAll(func(f *flag.Flag) {
		if set[f.Name] || err != nil {
			return
		}
		env := "BASTION_" + strings.ToUpper(strings.ReplaceAll(f.Name, "-", "_"))
		if v, ok := os.LookupEnv(env); ok {
			if e := fs.Set(f.Name, v); e != nil {
				err = fmt.Errorf("%s: %w", env, e)
			}
		}
	})
	return err
}

func newLogger(format, level string, w io.Writer) (*slog.Logger, error) {
	var lv slog.Level
	if err := lv.UnmarshalText([]byte(level)); err != nil {
		return nil, fmt.Errorf("log level: %w", err)
	}
	opts := &slog.HandlerOptions{Level: lv}
	switch format {
	case "json":
		return slog.New(slog.NewJSONHandler(w, opts)), nil
	case "text":
		return slog.New(slog.NewTextHandler(w, opts)), nil
	}
	return nil, fmt.Errorf("log format must be json or text, got %q", format)
}

// readSecret loads a 256-bit secret from a file holding base64, hex or raw
// bytes. Secrets come from files (for example Docker secrets), never from
// command-line flags, which other local users can read in the process list.
func readSecret(path string) ([]byte, error) {
	// #nosec G304 -- the operator names the file on the command line
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) == 32 {
		return data, nil
	}
	s := strings.TrimSpace(string(data))
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) >= 32 {
		return b, nil
	}
	if b, err := hex.DecodeString(s); err == nil && len(b) >= 32 {
		return b, nil
	}
	return nil, fmt.Errorf("%s: expected a base64 or hex encoded secret of at least 32 bytes (create one with \"bastion keygen\")", path)
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
