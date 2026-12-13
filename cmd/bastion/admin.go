package main

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"text/tabwriter"
	"time"

	"github.com/Vish-2101/bastion/internal/auth"
	"github.com/Vish-2101/bastion/internal/pki"
)

func runCerts(args []string) error {
	fs := newFlagSet("certs")
	var (
		out      = fs.String("out", "certs", "output directory")
		nodes    = fs.String("nodes", "node1,node2,node3", "comma-separated node IDs (also used as DNS names)")
		dns      = fs.String("api-dns", "", "extra DNS names for the API certificates, comma-separated")
		validity = fs.Duration("validity", 365*24*time.Hour, "leaf certificate validity")
		caValid  = fs.Duration("ca-validity", 5*365*24*time.Hour, "CA validity")
	)
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	ids := splitList(*nodes)
	if len(ids) == 0 {
		return errors.New("at least one node is required")
	}
	caCertPath, caKeyPath := filepath.Join(*out, "ca.pem"), filepath.Join(*out, "ca-key.pem")
	var ca *pki.CA
	if _, err := os.Stat(caCertPath); err == nil {
		if ca, err = pki.LoadCA(caCertPath, caKeyPath); err != nil {
			return fmt.Errorf("loading existing CA: %w", err)
		}
		fmt.Println("using existing CA", caCertPath)
	} else {
		var err error
		if ca, err = pki.NewCA("Bastion cluster CA", *caValid); err != nil {
			return err
		}
		if err := pki.WriteCert(caCertPath, ca.Cert); err != nil {
			return err
		}
		if err := pki.WriteKey(caKeyPath, ca.Key); err != nil {
			return err
		}
		fmt.Println("created CA", caCertPath, "(keep ca-key.pem offline; nodes never need it)")
	}
	loopback := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	for _, id := range ids {
		dir := filepath.Join(*out, id)
		peerCert, peerKey, err := ca.Issue(pki.LeafOptions{
			CommonName: id, NodeID: id, DNSNames: []string{id, "localhost"}, IPs: loopback,
			Client: true, Server: true, Validity: *validity,
		})
		if err != nil {
			return err
		}
		apiCert, apiKey, err := ca.Issue(pki.LeafOptions{
			CommonName: id + " API", DNSNames: append([]string{id, "localhost"}, splitList(*dns)...), IPs: loopback,
			Server: true, Validity: *validity,
		})
		if err != nil {
			return err
		}
		for _, f := range []struct {
			path string
			err  func(string) error
		}{
			{filepath.Join(dir, "peer.pem"), func(p string) error { return pki.WriteCert(p, peerCert) }},
			{filepath.Join(dir, "peer-key.pem"), func(p string) error { return pki.WriteKey(p, peerKey) }},
			{filepath.Join(dir, "api.pem"), func(p string) error { return pki.WriteCert(p, apiCert) }},
			{filepath.Join(dir, "api-key.pem"), func(p string) error { return pki.WriteKey(p, apiKey) }},
		} {
			if err := f.err(f.path); err != nil {
				return err
			}
		}
		fmt.Printf("issued %s: peer identity spiffe://bastion.internal/node/%s, API names %v\n", dir, id, apiCert.DNSNames)
	}
	return nil
}

func runKeygen(args []string) error {
	fs := newFlagSet("keygen")
	out := fs.String("out", "", "file to write (mode 0600; existing files are never overwritten)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("--out is required")
	}
	return writeNewSecret(*out)
}

func writeNewSecret(path string) error {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	// #nosec G304 -- the operator names the file on the command line; O_EXCL never overwrites
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(f, base64.StdEncoding.EncodeToString(b)); err != nil {
		_ = f.Close() // the error being returned matters more
		return err
	}
	return f.Close()
}

func runToken(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: bastion token create|list|revoke [flags]")
	}
	fs := newFlagSet("token " + args[0])
	var (
		file    = fs.String("file", "tokens.json", "token store")
		name    = fs.String("name", "", "principal name (create)")
		role    = fs.String("role", "reader", "admin, writer or reader (create)")
		tenants = fs.String("tenants", "", "comma-separated tenants, or * for all (create)")
		ttl     = fs.Duration("expires-in", 0, "lifetime, for example 720h; 0 never expires (create)")
		id      = fs.String("id", "", "token ID (revoke)")
	)
	if err := parseFlags(fs, args[1:]); err != nil {
		return err
	}
	tf := &auth.TokenFile{Version: 1}
	// #nosec G703 -- the operator names the file on the command line
	if _, err := os.Stat(*file); err == nil {
		if tf, err = auth.LoadTokenFile(*file); err != nil {
			return err
		}
	}
	switch args[0] {
	case "create":
		token, hash, err := auth.NewToken()
		if err != nil {
			return err
		}
		idb := make([]byte, 6)
		if _, err := rand.Read(idb); err != nil {
			return err
		}
		rec := auth.TokenRecord{
			ID:        "tok_" + base64.RawURLEncoding.EncodeToString(idb),
			Name:      *name,
			Role:      auth.Role(*role),
			Tenants:   splitList(*tenants),
			SHA256:    hash,
			CreatedAt: time.Now().UTC().Truncate(time.Second),
		}
		if *ttl > 0 {
			exp := rec.CreatedAt.Add(*ttl)
			rec.ExpiresAt = &exp
		}
		if err := rec.Validate(); err != nil {
			return err
		}
		tf.Tokens = append(tf.Tokens, rec)
		if err := auth.SaveTokenFile(*file, tf); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "created %s for %s (%s). The token is shown once; only its hash is stored:\n", rec.ID, rec.Name, rec.Role)
		fmt.Println(token)
	case "list":
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tNAME\tROLE\tTENANTS\tCREATED\tEXPIRES")
		for _, t := range tf.Tokens {
			exp := "never"
			if t.ExpiresAt != nil {
				exp = t.ExpiresAt.Format(time.RFC3339)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%v\t%s\t%s\n", t.ID, t.Name, t.Role, t.Tenants, t.CreatedAt.Format(time.RFC3339), exp)
		}
		return w.Flush()
	case "revoke":
		i := slices.IndexFunc(tf.Tokens, func(t auth.TokenRecord) bool { return t.ID == *id })
		if i < 0 {
			return fmt.Errorf("no token with ID %q", *id)
		}
		tf.Tokens = slices.Delete(tf.Tokens, i, i+1)
		if err := auth.SaveTokenFile(*file, tf); err != nil {
			return err
		}
		fmt.Printf("revoked %s; running nodes pick up the change within seconds\n", *id)
	default:
		return fmt.Errorf("unknown token subcommand %q", args[0])
	}
	return nil
}
