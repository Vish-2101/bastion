// Package demo runs the public demo's workload: a bank that moves money
// between accounts with atomic compare-and-swap transactions. The total
// balance is an invariant that a single lost, duplicated or torn write would
// break, so the dashboard can show, live, that failovers lose nothing.
package demo

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/Vish-2101/bastion/internal/auth"
	"github.com/Vish-2101/bastion/internal/kv"
)

// Bank parameters.
const (
	Tenant         = auth.DemoTenant
	Accounts       = 8
	InitialBalance = 1000
	CounterKey     = "bank/transfers"
	maxTransfer    = 50
)

// Limits are the quotas of the demo tenant.
var Limits = kv.Limits{MaxKeys: 1000, MaxBytes: 1 << 20, MaxValue: 1024, MaxSessions: 100_000}

// AccountKey returns the key of account i.
func AccountKey(i int) string { return fmt.Sprintf("bank/acct-%02d", i) }

func keys() []string {
	out := make([]string, 0, Accounts+1)
	for i := range Accounts {
		out = append(out, AccountKey(i))
	}
	return append(out, CounterKey)
}

// randN returns a uniform integer in [0, n) from the system CSPRNG.
func randN(n int) int {
	var b [8]byte
	_, _ = rand.Read(b[:])
	// #nosec G115 -- n > 0, so the result is below n and fits an int
	return int(binary.LittleEndian.Uint64(b[:]) % uint64(n))
}

// Bank is the background workload. It runs on every node and acts only
// while the node leads, so exactly one generator is normally active.
type Bank struct {
	s        *kv.Server
	logger   *slog.Logger
	interval time.Duration
	clientID string
	seq      uint64
	stopc    chan struct{}
	done     chan struct{}

	committed atomic.Uint64
	conflicts atomic.Uint64
	failed    atomic.Uint64
}

// Start launches the workload.
func Start(s *kv.Server, interval time.Duration, logger *slog.Logger) *Bank {
	var nonce [6]byte
	_, _ = rand.Read(nonce[:])
	b := &Bank{
		s:        s,
		logger:   logger.With("component", "bank"),
		interval: interval,
		// A per-process client ID keeps sequence numbers monotonic for the
		// session even across restarts.
		clientID: fmt.Sprintf("bank-%s-%x", s.ID(), nonce),
		stopc:    make(chan struct{}),
		done:     make(chan struct{}),
	}
	go b.run()
	return b
}

// Stop stops the workload.
func (b *Bank) Stop() {
	close(b.stopc)
	<-b.done
}

func (b *Bank) run() {
	defer close(b.done)
	t := time.NewTicker(b.interval)
	defer t.Stop()
	for {
		select {
		case <-b.stopc:
			return
		case <-t.C:
		}
		if b.s.IsLeader() {
			b.step()
		}
	}
}

func parse(v []byte) int64 {
	n, _ := strconv.ParseInt(string(v), 10, 64)
	return n
}

func (b *Bank) propose(ctx context.Context, txn *kv.Txn) (kv.Result, error) {
	b.seq++
	return b.s.Propose(ctx, &kv.Command{
		Op:        kv.OpTxn,
		Principal: "system:bank",
		Tenant:    Tenant,
		ClientID:  b.clientID,
		Seq:       b.seq,
		Txn:       txn,
		Limits:    Limits,
	})
}

func (b *Bank) step() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	fsm, err := b.s.Linearize(ctx)
	if err != nil {
		return
	}
	items, _ := fsm.GetMany(Tenant, keys())
	counter, ok := items[CounterKey]
	if !ok {
		b.initialize(ctx)
		return
	}
	from := randN(Accounts)
	to := randN(Accounts - 1)
	if to >= from {
		to++
	}
	fa, ta := items[AccountKey(from)], items[AccountKey(to)]
	balance := parse(fa.Value)
	if balance <= 0 {
		return
	}
	limit := maxTransfer
	if balance < maxTransfer {
		limit = int(balance)
	}
	amount := 1 + int64(randN(limit))
	txn := &kv.Txn{
		// Compare-and-swap on every key read: if anything changed since the
		// read, nothing is written.
		Conds: []kv.TxnCond{
			{Key: AccountKey(from), Cond: kv.Cond{Kind: kv.CondVersion, Version: fa.Version}},
			{Key: AccountKey(to), Cond: kv.Cond{Kind: kv.CondVersion, Version: ta.Version}},
			{Key: CounterKey, Cond: kv.Cond{Kind: kv.CondVersion, Version: counter.Version}},
		},
		Ops: []kv.TxnOp{
			{Op: kv.OpPut, Key: AccountKey(from), Value: strconv.AppendInt(nil, balance-amount, 10)},
			{Op: kv.OpPut, Key: AccountKey(to), Value: strconv.AppendInt(nil, parse(ta.Value)+amount, 10)},
			{Op: kv.OpPut, Key: CounterKey, Value: strconv.AppendInt(nil, parse(counter.Value)+1, 10)},
		},
	}
	res, err := b.propose(ctx, txn)
	switch {
	case err != nil:
		b.failed.Add(1)
	case res.Succeeded:
		b.committed.Add(1)
	default:
		b.conflicts.Add(1)
	}
}

func (b *Bank) initialize(ctx context.Context) {
	txn := &kv.Txn{Conds: []kv.TxnCond{{Key: CounterKey, Cond: kv.Cond{Kind: kv.CondNotExists}}}}
	for i := range Accounts {
		txn.Ops = append(txn.Ops, kv.TxnOp{Op: kv.OpPut, Key: AccountKey(i), Value: []byte(strconv.Itoa(InitialBalance))})
	}
	txn.Ops = append(txn.Ops, kv.TxnOp{Op: kv.OpPut, Key: CounterKey, Value: []byte("0")})
	if res, err := b.propose(ctx, txn); err == nil && res.Succeeded {
		b.logger.Info("demo bank initialized", "accounts", Accounts, "balance", InitialBalance)
	}
}

// Account is one account in a View.
type Account struct {
	Key     string `json:"key"`
	Balance int64  `json:"balance"`
	Version uint64 `json:"version"`
}

// View is a consistent snapshot of the bank.
type View struct {
	Initialized bool      `json:"initialized"`
	Accounts    []Account `json:"accounts"`
	Total       int64     `json:"total"`
	Expected    int64     `json:"expected"`
	Transfers   int64     `json:"transfers"`
	Consistent  bool      `json:"consistent"`
	Index       uint64    `json:"index"`
}

// ErrNotReady is returned before the bank is initialized.
var ErrNotReady = errors.New("demo: bank not initialized yet")

// ReadView reads every account at a single applied index, after a
// linearizable barrier, and checks the invariant.
func ReadView(ctx context.Context, s *kv.Server) (View, error) {
	fsm, err := s.Linearize(ctx)
	if err != nil {
		return View{}, err
	}
	items, index := fsm.GetMany(Tenant, keys())
	v := View{Expected: Accounts * InitialBalance, Index: index}
	counter, ok := items[CounterKey]
	if !ok {
		return v, nil
	}
	v.Initialized = true
	v.Transfers = parse(counter.Value)
	for i := range Accounts {
		it := items[AccountKey(i)]
		bal := parse(it.Value)
		v.Accounts = append(v.Accounts, Account{Key: AccountKey(i), Balance: bal, Version: it.Version})
		v.Total += bal
	}
	v.Consistent = v.Total == v.Expected
	return v, nil
}

// Stats returns this node's workload counters.
func (b *Bank) Stats() (committed, conflicts, failed uint64) {
	return b.committed.Load(), b.conflicts.Load(), b.failed.Load()
}
