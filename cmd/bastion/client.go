package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func httpClient(caFile string, timeout time.Duration) (*http.Client, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS13}
	if caFile != "" {
		// #nosec G304 G703 -- the operator names the CA file on the command line
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no certificates in %s", caFile)
		}
		cfg.RootCAs = pool
	}
	tr := &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true, MaxIdleConnsPerHost: 256}
	return &http.Client{Transport: tr, Timeout: timeout}, nil
}

func keyURL(base, tenant, key string) string {
	segs := strings.Split(key, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return fmt.Sprintf("%s/v1/tenants/%s/keys/%s", strings.TrimRight(base, "/"), url.PathEscape(tenant), strings.Join(segs, "/"))
}

func runKV(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: bastion kv get|put|delete|list [flags] <tenant> [key] [value]")
	}
	op := args[0]
	fs := newFlagSet("kv " + op)
	var (
		base   = fs.String("url", "https://localhost:8443", "API base URL")
		caFile = fs.String("ca-file", "", "CA certificate to trust (default: system roots)")
		prefix = fs.String("prefix", "", "key prefix (list)")
		stale  = fs.Bool("stale", false, "allow a stale local read instead of a linearizable one")
		ifVer  = fs.Uint64("if-version", 0, "write only if the key has this version (compare-and-swap)")
		create = fs.Bool("if-absent", false, "write only if the key does not exist")
	)
	if err := parseFlags(fs, args[1:]); err != nil {
		return err
	}
	token := os.Getenv("BASTION_TOKEN")
	if token == "" {
		return errors.New("set BASTION_TOKEN to an API token")
	}
	pos := fs.Args()
	need := map[string]int{"get": 2, "put": 2, "delete": 2, "list": 1}[op]
	if need == 0 {
		return fmt.Errorf("unknown kv operation %q", op)
	}
	if len(pos) < need {
		return fmt.Errorf("kv %s needs %d arguments", op, need)
	}
	client, err := httpClient(*caFile, 15*time.Second)
	if err != nil {
		return err
	}
	var req *http.Request
	q := url.Values{}
	if *stale {
		q.Set("consistency", "stale")
	}
	switch op {
	case "get":
		req, err = http.NewRequest(http.MethodGet, keyURL(*base, pos[0], pos[1])+"?"+q.Encode(), nil)
	case "put":
		var body []byte
		if len(pos) >= 3 {
			body = []byte(pos[2])
		} else if body, err = io.ReadAll(io.LimitReader(os.Stdin, 1<<20+1)); err != nil {
			return err
		}
		req, err = http.NewRequest(http.MethodPut, keyURL(*base, pos[0], pos[1]), bytes.NewReader(body))
	case "delete":
		req, err = http.NewRequest(http.MethodDelete, keyURL(*base, pos[0], pos[1]), nil)
	case "list":
		q.Set("prefix", *prefix)
		// #nosec G704 -- the CLI talks to the URL the operator gave it
		req, err = http.NewRequest(http.MethodGet, fmt.Sprintf("%s/v1/tenants/%s/keys?%s",
			strings.TrimRight(*base, "/"), url.PathEscape(pos[0]), q.Encode()), nil)
	}
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if *ifVer != 0 {
		req.Header.Set("If-Match", fmt.Sprintf(`"%d"`, *ifVer))
	}
	if *create {
		req.Header.Set("If-None-Match", "*")
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	if op == "get" {
		fmt.Fprintf(os.Stderr, "version %s, read at index %s\n", resp.Header.Get("Bastion-Version"), resp.Header.Get("Bastion-Index"))
	}
	_, err = os.Stdout.Write(body)
	if op == "get" && len(body) > 0 && body[len(body)-1] != '\n' {
		fmt.Println()
	}
	return err
}

func runHealthcheck(args []string) error {
	fs := newFlagSet("healthcheck")
	u := fs.String("url", "https://localhost:8443/readyz", "readiness URL")
	caFile := fs.String("ca-file", "", "CA certificate to trust")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	client, err := httpClient(*caFile, 3*time.Second)
	if err != nil {
		return err
	}
	resp, err := client.Get(*u)
	if err != nil {
		return err
	}
	_ = resp.Body.Close() // the error being returned matters more
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("not ready: %s", resp.Status)
	}
	return nil
}

type benchResult struct {
	reads, writes []time.Duration
	errors        map[string]int
}

func runBench(args []string) error {
	fs := newFlagSet("bench")
	var (
		urls      = fs.String("url", "https://localhost:8443", "API base URL(s), comma-separated (requests are spread across them)")
		caFile    = fs.String("ca-file", "", "CA certificate to trust")
		tenant    = fs.String("tenant", "bench", "tenant to use (the token needs write access)")
		clients   = fs.Int("clients", 32, "concurrent clients")
		duration  = fs.Duration("duration", 15*time.Second, "test duration")
		valueSize = fs.Int("value-size", 128, "value size in bytes")
		keys      = fs.Uint64("keys", 1000, "number of distinct keys")
		readRatio = fs.Float64("reads", 0.5, "fraction of operations that are reads")
		stale     = fs.Bool("stale", false, "use stale reads instead of linearizable reads")
	)
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *keys == 0 || *clients < 1 {
		return errors.New("--keys and --clients must be at least 1")
	}
	token := os.Getenv("BASTION_TOKEN")
	if token == "" {
		return errors.New("set BASTION_TOKEN to a token that can write the tenant")
	}
	bases := splitList(*urls)
	client, err := httpClient(*caFile, 10*time.Second)
	if err != nil {
		return err
	}
	value := bytes.Repeat([]byte("x"), *valueSize)
	ctx, cancel := context.WithTimeout(context.Background(), *duration)
	defer cancel()
	var seq atomic.Uint64
	results := make([]benchResult, *clients)
	var wg sync.WaitGroup
	start := time.Now()
	for c := range *clients {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := &results[c]
			res.errors = map[string]int{}
			for ctx.Err() == nil {
				i := seq.Add(1)
				base := bases[i%uint64(len(bases))]
				key := fmt.Sprintf("bench/k%06d", (i*2654435761)%*keys)
				read := float64(i%1000)/1000 < *readRatio
				var req *http.Request
				if read {
					u := keyURL(base, *tenant, key)
					if *stale {
						u += "?consistency=stale"
					}
					req, _ = http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
				} else {
					req, _ = http.NewRequestWithContext(ctx, http.MethodPut, keyURL(base, *tenant, key), bytes.NewReader(value))
				}
				req.Header.Set("Authorization", "Bearer "+token)
				t0 := time.Now()
				resp, err := client.Do(req)
				d := time.Since(t0)
				if err != nil {
					if ctx.Err() == nil {
						res.errors["transport"]++
					}
					continue
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close() // the error being returned matters more
				switch {
				case resp.StatusCode/100 == 2, read && resp.StatusCode == http.StatusNotFound:
					if read {
						res.reads = append(res.reads, d)
					} else {
						res.writes = append(res.writes, d)
					}
				default:
					res.errors[resp.Status]++
				}
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)
	var reads, writes []time.Duration
	errs := map[string]int{}
	for _, r := range results {
		reads = append(reads, r.reads...)
		writes = append(writes, r.writes...)
		for k, v := range r.errors {
			errs[k] += v
		}
	}
	fmt.Printf("%d clients, %s, %d-byte values, %d keys, %.0f%% reads (%s)\n",
		*clients, elapsed.Round(time.Millisecond), *valueSize, *keys, *readRatio*100,
		map[bool]string{true: "stale", false: "linearizable"}[*stale])
	report := func(name string, lat []time.Duration) {
		if len(lat) == 0 {
			return
		}
		slices.Sort(lat)
		pct := func(p float64) time.Duration { return lat[min(len(lat)-1, int(p*float64(len(lat))))] }
		fmt.Printf("  %-6s %8d ops %9.0f ops/s   p50 %-9s p90 %-9s p99 %-9s max %s\n", name, len(lat),
			float64(len(lat))/elapsed.Seconds(), pct(0.50).Round(10*time.Microsecond), pct(0.90).Round(10*time.Microsecond),
			pct(0.99).Round(10*time.Microsecond), lat[len(lat)-1].Round(10*time.Microsecond))
	}
	report("writes", writes)
	report("reads", reads)
	if len(errs) > 0 {
		b, _ := json.Marshal(errs)
		fmt.Printf("  errors: %s\n", b)
	}
	return nil
}
