package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Vish-2101/bastion/internal/auth"
	"github.com/Vish-2101/bastion/internal/demo"
	"github.com/Vish-2101/bastion/internal/kv"
	"github.com/Vish-2101/bastion/internal/ratelimit"
	"github.com/Vish-2101/bastion/web"
)

func (a *API) routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", a.healthz)
	mux.HandleFunc("GET /readyz", a.readyz)
	mux.Handle("GET /v1/whoami", a.authed(0, a.whoami))
	mux.Handle("GET /v1/cluster", a.authed(auth.PermCluster, a.clusterHandler))
	mux.Handle("GET /v1/tenants/{tenant}/keys", a.authed(0, a.list))
	mux.Handle("GET /v1/tenants/{tenant}/keys/{key...}", a.authed(0, a.get))
	mux.Handle("PUT /v1/tenants/{tenant}/keys/{key...}", a.authed(0, a.put))
	mux.Handle("DELETE /v1/tenants/{tenant}/keys/{key...}", a.authed(0, a.del))
	mux.Handle("POST /v1/tenants/{tenant}/txn", a.authed(0, a.txn))
	mux.Handle("GET /metrics", a.authed(auth.PermMetrics, a.metricsHandler))
	if a.cfg.Demo {
		mux.HandleFunc("POST /v1/demo/session", a.issueSession)
		mux.Handle("POST /v1/chaos", a.authed(auth.PermChaos, a.chaos))
		mux.Handle("GET /v1/demo/bank", a.authed(0, a.bank))
		mux.HandleFunc("GET /{$}", a.static)
		mux.HandleFunc("GET /static/{file}", a.static)
	}
	return mux
}

func (a *API) healthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// readyz reports whether this node can serve linearizable requests: its
// Raft instance runs and it knows a leader. Load balancers use it.
func (a *API) readyz(w http.ResponseWriter, r *http.Request) {
	lead, _ := a.kv.Leader()
	if !a.kv.Running() || lead == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ready": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ready": true})
}

func (a *API) whoami(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	out := map[string]any{"principal": p.Name, "role": p.Role}
	if len(p.Tenants) > 0 {
		out["tenants"] = p.Tenants
	}
	if p.Playground != "" {
		out["playground"] = p.Playground
	}
	if !p.ExpiresAt.IsZero() {
		out["expires_at"] = p.ExpiresAt.UTC().Format(time.RFC3339)
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) issueSession(w http.ResponseWriter, r *http.Request) {
	if ok, wait := a.sessionLimit.Allow(ratelimit.Key(info(r).ip)); !ok {
		a.tooMany(w, r, wait)
		return
	}
	token, p, err := a.auth.IssueSession()
	if err != nil {
		a.problem(w, r, http.StatusNotFound, "demo-disabled", "demo sessions are not enabled")
		return
	}
	info(r).principal, info(r).role = p.Name, string(p.Role)
	writeJSON(w, http.StatusCreated, map[string]any{
		"token":      token,
		"playground": p.Playground,
		"expires_at": p.ExpiresAt.UTC().Format(time.RFC3339),
	})
}

func (a *API) clusterHandler(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(a.clusterView())
}

type chaosRequest struct {
	Action kv.ChaosAction `json:"action"`
	Target string         `json:"target"`
}

func (a *API) chaos(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	if ok, wait := a.chaosLimit.Allow(ratelimit.Key(info(r).ip)); !ok {
		a.tooMany(w, r, wait)
		return
	}
	var req chaosRequest
	if err := decodeJSON(w, r, 1<<10, &req); err != nil {
		a.problem(w, r, http.StatusBadRequest, "invalid-request", err.Error())
		return
	}
	target := req.Target
	if target == "leader" {
		target, _ = a.kv.Leader()
		if target == "" {
			w.Header().Set("Retry-After", "1")
			a.problem(w, r, http.StatusServiceUnavailable, "no-leader", "there is no leader to target right now")
			return
		}
	}
	if !slices.Contains(a.kv.Peers(), target) {
		a.problem(w, r, http.StatusBadRequest, "invalid-request", `target must be "leader" or a node ID`)
		return
	}
	d := a.cfg.ChaosCrash
	if req.Action == kv.ChaosIsolate {
		d = a.cfg.ChaosIsolate
	} else if req.Action != kv.ChaosCrash {
		a.problem(w, r, http.StatusBadRequest, "invalid-request", `action must be "crash" or "isolate"`)
		return
	}
	cmd := &kv.Command{
		Op:        kv.OpChaos,
		Principal: p.Name,
		Chaos: &kv.Chaos{
			Action:     req.Action,
			Target:     target,
			DurationMS: d.Milliseconds(),
			CooldownMS: a.cfg.ChaosCooldown.Milliseconds(),
		},
	}
	res, err := a.propose(r, cmd)
	if err != nil {
		a.kvError(w, r, err)
		return
	}
	if res.Code == kv.CodeRejected {
		wait := time.Until(time.UnixMilli(a.kv.LastFaultEndMS()).Add(a.cfg.ChaosCooldown))
		w.Header().Set("Retry-After", strconv.Itoa(int(max(wait.Seconds(), 1))))
		a.problem(w, r, http.StatusConflict, "fault-active",
			"one fault at a time: wait until the current fault heals and the cooldown passes")
		return
	}
	info(r).outcome = fmt.Sprintf("chaos:%s:%s", req.Action, target)
	writeJSON(w, http.StatusAccepted, map[string]any{
		"action":   req.Action,
		"target":   target,
		"until_ms": cmd.TimeMS + d.Milliseconds(),
		"index":    res.Index,
	})
}

func (a *API) bank(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	if !p.Can(auth.PermRead, demo.Tenant) {
		a.problem(w, r, http.StatusForbidden, "forbidden", "this credential cannot read the demo data")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	v, err := demo.ReadView(ctx, a.kv)
	if err != nil {
		a.kvError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// readFSM returns the state machine to read from, after a linearizable
// barrier unless the client asked for a possibly stale local read.
func (a *API) readFSM(w http.ResponseWriter, r *http.Request) (*kv.FSM, bool) {
	var (
		fsm *kv.FSM
		err error
	)
	switch c := r.URL.Query().Get("consistency"); c {
	case "", "linearizable":
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		fsm, err = a.kv.Linearize(ctx)
	case "stale":
		fsm, err = a.kv.Local()
	default:
		a.problem(w, r, http.StatusBadRequest, "invalid-request", `consistency must be "linearizable" or "stale"`)
		return nil, false
	}
	if err != nil {
		a.kvError(w, r, err)
		return nil, false
	}
	return fsm, true
}

func (a *API) key(w http.ResponseWriter, r *http.Request, tenant string) (string, bool) {
	key := r.PathValue("key")
	if err := kv.ValidateKey(key); err != nil {
		a.problem(w, r, http.StatusBadRequest, "invalid-key",
			"keys are 1-512 bytes of UTF-8 without control characters, made of non-empty '/'-separated segments other than . and ..")
		return "", false
	}
	info(r).keyHash = keyHash(tenant, key)
	return key, true
}

func etag(version uint64) string { return `"` + strconv.FormatUint(version, 10) + `"` }

func (a *API) get(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	tenant, ok := a.tenant(w, r, p, auth.PermRead)
	if !ok {
		return
	}
	key, ok := a.key(w, r, tenant)
	if !ok {
		return
	}
	fsm, ok := a.readFSM(w, r)
	if !ok {
		return
	}
	items, index := fsm.GetMany(tenant, []string{key})
	w.Header().Set("Bastion-Index", strconv.FormatUint(index, 10))
	it, found := items[key]
	if !found {
		a.problem(w, r, http.StatusNotFound, "not-found", "no such key")
		return
	}
	w.Header().Set("ETag", etag(it.Version))
	w.Header().Set("Bastion-Version", strconv.FormatUint(it.Version, 10))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(it.Value)))
	_, _ = w.Write(it.Value)
}

// parseCond maps If-Match / If-None-Match to a write precondition.
func parseCond(r *http.Request) (kv.Cond, error) {
	im, inm := r.Header.Get("If-Match"), r.Header.Get("If-None-Match")
	switch {
	case im != "" && inm != "":
		return kv.Cond{}, errors.New("send either If-Match or If-None-Match, not both")
	case im == "*":
		return kv.Cond{Kind: kv.CondExists}, nil
	case im != "":
		if len(im) < 3 || im[0] != '"' || im[len(im)-1] != '"' {
			return kv.Cond{}, errors.New(`If-Match must be "*" or one strong ETag such as "42"`)
		}
		v, err := strconv.ParseUint(im[1:len(im)-1], 10, 64)
		if err != nil || v == 0 {
			return kv.Cond{}, errors.New(`If-Match must be "*" or one strong ETag such as "42"`)
		}
		return kv.Cond{Kind: kv.CondVersion, Version: v}, nil
	case inm == "*":
		return kv.Cond{Kind: kv.CondNotExists}, nil
	case inm != "":
		return kv.Cond{}, errors.New(`If-None-Match supports only "*"`)
	}
	return kv.Cond{}, nil
}

func validClientID(s string) bool {
	if s == "" || len(s) > kv.MaxClientIDLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == ':') {
			return false
		}
	}
	return true
}

// parseSession reads the exactly-once headers.
func parseSession(r *http.Request, cmd *kv.Command) error {
	cid, seqS := r.Header.Get("Bastion-Client-Id"), r.Header.Get("Bastion-Seq")
	if cid == "" && seqS == "" {
		return nil
	}
	if !validClientID(cid) {
		return errors.New("Bastion-Client-Id must be 1-64 characters of [A-Za-z0-9-_.:] and sent with Bastion-Seq")
	}
	seq, err := strconv.ParseUint(seqS, 10, 64)
	if err != nil || seq == 0 {
		return errors.New("Bastion-Seq must be a positive integer, sent with Bastion-Client-Id")
	}
	cmd.ClientID, cmd.Seq = cid, seq
	return nil
}

func (a *API) propose(r *http.Request, cmd *kv.Command) (kv.Result, error) {
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	return a.kv.Propose(ctx, cmd)
}

// writeResult maps a state machine result to a response.
func (a *API) writeResult(w http.ResponseWriter, r *http.Request, res kv.Result) {
	info(r).outcome = res.Code.String()
	w.Header().Set("Bastion-Index", strconv.FormatUint(res.Index, 10))
	switch res.Code {
	case kv.CodeOK:
		body := map[string]any{"index": res.Index}
		if res.Version != 0 {
			w.Header().Set("ETag", etag(res.Version))
			body["version"] = res.Version
		}
		writeJSON(w, http.StatusOK, body)
	case kv.CodeNotFound:
		a.problem(w, r, http.StatusNotFound, "not-found", "no such key")
	case kv.CodePreconditionFailed:
		v := res.Version
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusPreconditionFailed)
		doc := problemDoc{
			Type: "urn:bastion:problem:precondition-failed", Title: http.StatusText(http.StatusPreconditionFailed),
			Status: http.StatusPreconditionFailed, Detail: "the key's version did not match", RequestID: info(r).id,
			CurrentVersion: &v,
		}
		writeJSONBody(w, doc)
	case kv.CodeQuotaExceeded:
		a.problem(w, r, http.StatusInsufficientStorage, "quota-exceeded", "the tenant's key or byte quota is exhausted")
	case kv.CodeStaleSequence:
		a.problem(w, r, http.StatusConflict, "stale-sequence", "Bastion-Seq is older than this client's latest request")
	case kv.CodeInvalid:
		a.problem(w, r, http.StatusBadRequest, "invalid-request", "the state machine rejected the command")
	default:
		a.problem(w, r, http.StatusConflict, "rejected", "the command was rejected")
	}
}

func writeJSONBody(w io.Writer, v any) {
	b, _ := jsonMarshal(v)
	_, _ = w.Write(b)
}

func (a *API) put(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	tenant, ok := a.tenant(w, r, p, auth.PermWrite)
	if !ok {
		return
	}
	key, ok := a.key(w, r, tenant)
	if !ok {
		return
	}
	limits := a.limitsFor(tenant)
	maxValue := int64(kv.MaxValueLen)
	if limits.MaxValue != 0 {
		maxValue = int64(min(limits.MaxValue, kv.MaxValueLen))
	}
	value, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxValue))
	if err != nil {
		a.problem(w, r, http.StatusRequestEntityTooLarge, "value-too-large",
			fmt.Sprintf("values in this tenant are limited to %d bytes", maxValue))
		return
	}
	cond, err := parseCond(r)
	if err != nil {
		a.problem(w, r, http.StatusBadRequest, "invalid-precondition", err.Error())
		return
	}
	cmd := &kv.Command{
		Op: kv.OpPut, Principal: p.Name, Tenant: tenant, Ephemeral: isPlayground(tenant),
		Key: key, Value: value, Cond: cond, Limits: limits,
	}
	if err := parseSession(r, cmd); err != nil {
		a.problem(w, r, http.StatusBadRequest, "invalid-session", err.Error())
		return
	}
	if !a.allowWrite(w, r, p) {
		return
	}
	res, err := a.propose(r, cmd)
	if err != nil {
		a.kvError(w, r, err)
		return
	}
	a.writeResult(w, r, res)
}

func (a *API) del(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	tenant, ok := a.tenant(w, r, p, auth.PermWrite)
	if !ok {
		return
	}
	key, ok := a.key(w, r, tenant)
	if !ok {
		return
	}
	cond, err := parseCond(r)
	if err != nil {
		a.problem(w, r, http.StatusBadRequest, "invalid-precondition", err.Error())
		return
	}
	cmd := &kv.Command{
		Op: kv.OpDelete, Principal: p.Name, Tenant: tenant, Ephemeral: isPlayground(tenant),
		Key: key, Cond: cond, Limits: a.limitsFor(tenant),
	}
	if err := parseSession(r, cmd); err != nil {
		a.problem(w, r, http.StatusBadRequest, "invalid-session", err.Error())
		return
	}
	if !a.allowWrite(w, r, p) {
		return
	}
	res, err := a.propose(r, cmd)
	if err != nil {
		a.kvError(w, r, err)
		return
	}
	a.writeResult(w, r, res)
}

func (a *API) list(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	tenant, ok := a.tenant(w, r, p, auth.PermRead)
	if !ok {
		return
	}
	q := r.URL.Query()
	prefix, after := q.Get("prefix"), q.Get("after")
	if len(prefix) > kv.MaxKeyLen || len(after) > kv.MaxKeyLen || !utf8.ValidString(prefix) || !utf8.ValidString(after) {
		a.problem(w, r, http.StatusBadRequest, "invalid-request", "prefix and after must be valid UTF-8 of at most 512 bytes")
		return
	}
	limit := 100
	if s := q.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 1000 {
			a.problem(w, r, http.StatusBadRequest, "invalid-request", "limit must be between 1 and 1000")
			return
		}
		limit = n
	}
	fsm, ok := a.readFSM(w, r)
	if !ok {
		return
	}
	keys, more := fsm.List(tenant, prefix, after, limit)
	if keys == nil {
		keys = []kv.KeyInfo{}
	}
	out := map[string]any{"keys": keys, "more": more}
	if more {
		out["next_after"] = keys[len(keys)-1].Key
	}
	writeJSON(w, http.StatusOK, out)
}

type txnCondJSON struct {
	Key     string  `json:"key"`
	Version *uint64 `json:"version,omitempty"`
	Exists  *bool   `json:"exists,omitempty"`
}

type txnOpJSON struct {
	Op    string `json:"op"`
	Key   string `json:"key"`
	Value []byte `json:"value,omitempty"` // base64 in JSON
}

type txnRequest struct {
	If   []txnCondJSON `json:"if"`
	Then []txnOpJSON   `json:"then"`
}

func (a *API) txn(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	tenant, ok := a.tenant(w, r, p, auth.PermWrite)
	if !ok {
		return
	}
	var req txnRequest
	if err := decodeJSON(w, r, 2<<20, &req); err != nil {
		a.problem(w, r, http.StatusBadRequest, "invalid-request", err.Error())
		return
	}
	limits := a.limitsFor(tenant)
	txn, err := buildTxn(&req, limits)
	if err != nil {
		a.problem(w, r, http.StatusBadRequest, "invalid-request", err.Error())
		return
	}
	cmd := &kv.Command{
		Op: kv.OpTxn, Principal: p.Name, Tenant: tenant, Ephemeral: isPlayground(tenant),
		Txn: txn, Limits: limits,
	}
	if err := parseSession(r, cmd); err != nil {
		a.problem(w, r, http.StatusBadRequest, "invalid-session", err.Error())
		return
	}
	if !a.allowWrite(w, r, p) {
		return
	}
	res, err := a.propose(r, cmd)
	if err != nil {
		a.kvError(w, r, err)
		return
	}
	switch res.Code {
	case kv.CodeOK, kv.CodePreconditionFailed:
		info(r).outcome = "txn:" + strconv.FormatBool(res.Succeeded)
		w.Header().Set("Bastion-Index", strconv.FormatUint(res.Index, 10))
		writeJSON(w, http.StatusOK, map[string]any{"succeeded": res.Succeeded, "index": res.Index})
	default:
		a.writeResult(w, r, res)
	}
}

func buildTxn(req *txnRequest, limits kv.Limits) (*kv.Txn, error) {
	if len(req.Then) == 0 || len(req.Then) > kv.MaxTxnOps || len(req.If) > kv.MaxTxnOps {
		return nil, fmt.Errorf("a transaction needs 1-%d operations and at most %d conditions", kv.MaxTxnOps, kv.MaxTxnOps)
	}
	maxValue := uint64(kv.MaxValueLen)
	if limits.MaxValue != 0 {
		maxValue = min(maxValue, limits.MaxValue)
	}
	txn := &kv.Txn{}
	for _, c := range req.If {
		if err := kv.ValidateKey(c.Key); err != nil {
			return nil, fmt.Errorf("condition key %q is invalid", c.Key)
		}
		switch {
		case c.Version != nil && c.Exists == nil:
			txn.Conds = append(txn.Conds, kv.TxnCond{Key: c.Key, Cond: kv.Cond{Kind: kv.CondVersion, Version: *c.Version}})
		case c.Exists != nil && c.Version == nil && *c.Exists:
			txn.Conds = append(txn.Conds, kv.TxnCond{Key: c.Key, Cond: kv.Cond{Kind: kv.CondExists}})
		case c.Exists != nil && c.Version == nil:
			txn.Conds = append(txn.Conds, kv.TxnCond{Key: c.Key, Cond: kv.Cond{Kind: kv.CondNotExists}})
		default:
			return nil, errors.New(`each condition needs exactly one of "version" or "exists"`)
		}
	}
	var total uint64
	for _, op := range req.Then {
		if err := kv.ValidateKey(op.Key); err != nil {
			return nil, fmt.Errorf("operation key %q is invalid", op.Key)
		}
		switch op.Op {
		case "put":
			if uint64(len(op.Value)) > maxValue {
				return nil, fmt.Errorf("values in this tenant are limited to %d bytes", maxValue)
			}
			total += uint64(len(op.Value))
			txn.Ops = append(txn.Ops, kv.TxnOp{Op: kv.OpPut, Key: op.Key, Value: op.Value})
		case "delete":
			if len(op.Value) != 0 {
				return nil, errors.New("a delete carries no value")
			}
			txn.Ops = append(txn.Ops, kv.TxnOp{Op: kv.OpDelete, Key: op.Key})
		default:
			return nil, errors.New(`op must be "put" or "delete"`)
		}
	}
	if total > kv.MaxValueLen {
		return nil, fmt.Errorf("a transaction may write at most %d bytes of values", kv.MaxValueLen)
	}
	return txn, nil
}

func (a *API) metricsHandler(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	var b strings.Builder
	m := a.metrics
	m.mu.Lock()
	b.WriteString("# HELP bastion_http_requests_total HTTP requests by route and status.\n# TYPE bastion_http_requests_total counter\n")
	keys := make([]reqKey, 0, len(m.requests))
	for k := range m.requests {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(x, y reqKey) int {
		if c := strings.Compare(x.route, y.route); c != 0 {
			return c
		}
		return x.code - y.code
	})
	for _, k := range keys {
		fmt.Fprintf(&b, "bastion_http_requests_total{route=\"%s\",code=\"%d\"} %d\n", promLabel(k.route), k.code, m.requests[k])
	}
	b.WriteString("# HELP bastion_http_request_duration_seconds Request latency.\n# TYPE bastion_http_request_duration_seconds histogram\n")
	routes := make([]string, 0, len(m.latency))
	for k := range m.latency {
		routes = append(routes, k)
	}
	slices.Sort(routes)
	for _, route := range routes {
		h := m.latency[route]
		l := promLabel(route)
		for i, ub := range latencyBuckets {
			fmt.Fprintf(&b, "bastion_http_request_duration_seconds_bucket{route=\"%s\",le=\"%g\"} %d\n", l, ub, h.counts[i])
		}
		fmt.Fprintf(&b, "bastion_http_request_duration_seconds_bucket{route=\"%s\",le=\"+Inf\"} %d\n", l, h.count)
		fmt.Fprintf(&b, "bastion_http_request_duration_seconds_sum{route=\"%s\"} %g\n", l, h.sum)
		fmt.Fprintf(&b, "bastion_http_request_duration_seconds_count{route=\"%s\"} %d\n", l, h.count)
	}
	m.mu.Unlock()
	st := a.kv.NodeStatus()
	dropped, rejected := a.kv.TransportStats()
	leader := 0
	if a.kv.IsLeader() {
		leader = 1
	}
	gauges := []struct {
		name, help string
		value      float64
	}{
		{"bastion_raft_term", "Current Raft term.", float64(st.Term)},
		{"bastion_raft_is_leader", "1 if this node leads.", float64(leader)},
		{"bastion_raft_commit_index", "Highest committed log index.", float64(st.Commit)},
		{"bastion_raft_applied_index", "Highest applied log index.", float64(st.Applied)},
		{"bastion_raft_last_index", "Last log index.", float64(st.LastIndex)},
		{"bastion_raft_snapshot_index", "Index of the latest snapshot.", float64(st.SnapIndex)},
		{"bastion_kv_keys", "Keys stored.", float64(st.Keys)},
		{"bastion_kv_bytes", "Bytes stored (keys and values).", float64(st.Bytes)},
		{"bastion_transport_dropped_messages_total", "Raft messages dropped by the transport.", float64(dropped)},
		{"bastion_transport_rejected_total", "Peer requests rejected (identity or format).", float64(rejected)},
		{"bastion_auth_failures_total", "Failed authentications.", float64(m.authFailures.Load())},
		{"bastion_rate_limited_total", "Requests refused by rate limits.", float64(m.rateLimited.Load())},
	}
	for _, g := range gauges {
		typ := "gauge"
		if strings.HasSuffix(g.name, "_total") {
			typ = "counter"
		}
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n%s %g\n", g.name, g.help, g.name, typ, g.name, g.value)
	}
	_, _ = io.WriteString(w, b.String())
}

// static serves the embedded dashboard.
func (a *API) static(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("file")
	if r.URL.Path == "/" {
		name = "index.html"
	}
	asset, ok := web.Lookup(name)
	if !ok {
		a.problem(w, r, http.StatusNotFound, "not-found", "no such file")
		return
	}
	h := w.Header()
	if a.cfg.Plaintext {
		h.Set("Content-Security-Policy", dashboardCSP)
	} else {
		h.Set("Content-Security-Policy", dashboardCSP+upgradeInsecure)
	}
	h.Set("Cache-Control", "no-cache")
	h.Set("ETag", asset.ETag)
	if r.Header.Get("If-None-Match") == asset.ETag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	h.Set("Content-Type", asset.ContentType)
	h.Set("Content-Length", strconv.Itoa(len(asset.Body)))
	// #nosec G705 -- an embedded static asset, not request data
	_, _ = w.Write(asset.Body)
}
