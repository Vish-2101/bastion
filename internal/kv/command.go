// Package kv implements Bastion's replicated key-value state machine and the
// server that drives it through Raft.
package kv

import (
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/Vish-2101/bastion/internal/wire"
)

// Op is a state machine operation.
type Op uint8

// Operations. Values are part of the on-disk format: never renumber.
const (
	OpPut           Op = 1
	OpDelete        Op = 2
	OpTxn           Op = 3
	OpExpireTenants Op = 4
	OpChaos         Op = 5
	opMax           Op = 6
)

func (o Op) String() string {
	switch o {
	case OpPut:
		return "put"
	case OpDelete:
		return "delete"
	case OpTxn:
		return "txn"
	case OpExpireTenants:
		return "expire-tenants"
	case OpChaos:
		return "chaos"
	}
	return fmt.Sprintf("op(%d)", uint8(o))
}

// CondKind is the kind of precondition on a key.
type CondKind uint8

// Precondition kinds.
const (
	CondNone      CondKind = 0 // always true
	CondVersion   CondKind = 1 // key exists with exactly Version
	CondNotExists CondKind = 2 // key does not exist
	CondExists    CondKind = 3 // key exists
	condMax       CondKind = 4
)

// Cond is a precondition used for optimistic concurrency (compare-and-swap).
type Cond struct {
	Kind    CondKind
	Version uint64
}

// Validation limits. They are enforced when a request is built and again
// when a command is decoded from the log.
const (
	MaxKeyLen       = 512
	MaxTenantLen    = 128
	MaxPrincipalLen = 128
	MaxClientIDLen  = 64
	MaxValueLen     = 1 << 20
	MaxTxnOps       = 64
)

// Limits are quota limits carried inside each command, so every replica
// enforces exactly the limits the proposer saw. Zero means unlimited.
type Limits struct {
	MaxKeys            uint64 // per tenant
	MaxBytes           uint64 // per tenant (keys + values)
	MaxValue           uint64 // per value
	MaxSessions        uint64 // cluster-wide client sessions
	MaxEphemeralTenant uint64 // cluster-wide playground tenants (LRU-evicted)
}

// TxnCond is a precondition inside a transaction.
type TxnCond struct {
	Key  string
	Cond Cond
}

// TxnOp is a write inside a transaction.
type TxnOp struct {
	Op    Op // OpPut or OpDelete
	Key   string
	Value []byte
}

// Txn atomically applies Ops if every condition holds.
type Txn struct {
	Conds []TxnCond
	Ops   []TxnOp
}

// ChaosAction is a fault the demo can inject.
type ChaosAction uint8

// Chaos actions.
const (
	ChaosCrash   ChaosAction = 1 // stop the node's Raft instance, then recover it from disk
	ChaosIsolate ChaosAction = 2 // drop all of the node's Raft traffic
	chaosMax     ChaosAction = 3
)

func (a ChaosAction) String() string {
	switch a {
	case ChaosCrash:
		return "crash"
	case ChaosIsolate:
		return "isolate"
	}
	return "unknown"
}

// MarshalText encodes the action by name (for JSON).
func (a ChaosAction) MarshalText() ([]byte, error) { return []byte(a.String()), nil }

// UnmarshalText parses an action name.
func (a *ChaosAction) UnmarshalText(b []byte) error {
	switch string(b) {
	case "crash":
		*a = ChaosCrash
	case "isolate":
		*a = ChaosIsolate
	default:
		return fmt.Errorf("unknown chaos action %q", b)
	}
	return nil
}

// Chaos asks one node to inject a fault until a deadline. Chaos goes through
// the log so that every replica agrees on which faults are active, which
// lets the state machine enforce "at most one faulty node at a time".
type Chaos struct {
	Action     ChaosAction
	Target     string
	DurationMS int64
	CooldownMS int64
}

// Command is one replicated operation.
type Command struct {
	// ID identifies the proposal so the proposing node can match the applied
	// entry to the waiting request. Random, never reused.
	ID uint64
	Op Op
	// TimeMS is the proposer's wall clock. The state machine uses it as its
	// notion of "now", which keeps expiry deterministic across replicas.
	TimeMS    int64
	Principal string
	Tenant    string
	Ephemeral bool // tenant is a playground tenant subject to TTL and LRU eviction
	// ClientID and Seq give exactly-once semantics to retried requests.
	ClientID string
	Seq      uint64
	Key      string
	Value    []byte
	Cond     Cond
	Txn      *Txn
	Limits   Limits
	// CutoffMS is used by OpExpireTenants.
	CutoffMS int64
	Chaos    *Chaos
}

const commandVersion = 1

// Encode serializes the command.
func (c *Command) Encode() []byte {
	e := wire.NewEncoder(64 + len(c.Key) + len(c.Value))
	e.Uint8(commandVersion)
	e.Uint64(c.ID)
	e.Uint8(uint8(c.Op))
	e.Varint(c.TimeMS)
	e.String(c.Principal)
	e.String(c.Tenant)
	e.Bool(c.Ephemeral)
	e.String(c.ClientID)
	e.Uvarint(c.Seq)
	e.String(c.Key)
	e.Blob(c.Value)
	e.Uint8(uint8(c.Cond.Kind))
	e.Uvarint(c.Cond.Version)
	e.Uvarint(c.Limits.MaxKeys)
	e.Uvarint(c.Limits.MaxBytes)
	e.Uvarint(c.Limits.MaxValue)
	e.Uvarint(c.Limits.MaxSessions)
	e.Uvarint(c.Limits.MaxEphemeralTenant)
	e.Varint(c.CutoffMS)
	if c.Txn == nil {
		e.Bool(false)
	} else {
		e.Bool(true)
		e.Uvarint(uint64(len(c.Txn.Conds)))
		for _, tc := range c.Txn.Conds {
			e.String(tc.Key)
			e.Uint8(uint8(tc.Cond.Kind))
			e.Uvarint(tc.Cond.Version)
		}
		e.Uvarint(uint64(len(c.Txn.Ops)))
		for _, op := range c.Txn.Ops {
			e.Uint8(uint8(op.Op))
			e.String(op.Key)
			e.Blob(op.Value)
		}
	}
	if c.Chaos == nil {
		e.Bool(false)
	} else {
		e.Bool(true)
		e.Uint8(uint8(c.Chaos.Action))
		e.String(c.Chaos.Target)
		e.Varint(c.Chaos.DurationMS)
		e.Varint(c.Chaos.CooldownMS)
	}
	return e.Bytes()
}

// DecodeCommand parses and validates a command.
func DecodeCommand(b []byte) (*Command, error) {
	d := wire.NewDecoder(b)
	if v := d.Uint8(); d.Err() == nil && v != commandVersion {
		return nil, fmt.Errorf("kv: unsupported command version %d", v)
	}
	c := &Command{}
	c.ID = d.Uint64()
	c.Op = Op(d.Uint8())
	c.TimeMS = d.Varint()
	c.Principal = d.String(MaxPrincipalLen)
	c.Tenant = d.String(MaxTenantLen)
	c.Ephemeral = d.Bool()
	c.ClientID = d.String(MaxClientIDLen)
	c.Seq = d.Uvarint()
	c.Key = d.String(MaxKeyLen)
	c.Value = d.Blob(MaxValueLen)
	c.Cond.Kind = CondKind(d.Uint8())
	c.Cond.Version = d.Uvarint()
	c.Limits.MaxKeys = d.Uvarint()
	c.Limits.MaxBytes = d.Uvarint()
	c.Limits.MaxValue = d.Uvarint()
	c.Limits.MaxSessions = d.Uvarint()
	c.Limits.MaxEphemeralTenant = d.Uvarint()
	c.CutoffMS = d.Varint()
	if d.Bool() {
		t := &Txn{}
		if n := d.Count(MaxTxnOps); n > 0 {
			t.Conds = make([]TxnCond, n)
			for i := range t.Conds {
				t.Conds[i].Key = d.String(MaxKeyLen)
				t.Conds[i].Cond.Kind = CondKind(d.Uint8())
				t.Conds[i].Cond.Version = d.Uvarint()
			}
		}
		if n := d.Count(MaxTxnOps); n > 0 {
			t.Ops = make([]TxnOp, n)
			for i := range t.Ops {
				t.Ops[i].Op = Op(d.Uint8())
				t.Ops[i].Key = d.String(MaxKeyLen)
				t.Ops[i].Value = d.Blob(MaxValueLen)
			}
		}
		c.Txn = t
	}
	if d.Bool() {
		ch := &Chaos{}
		ch.Action = ChaosAction(d.Uint8())
		ch.Target = d.String(MaxPrincipalLen)
		ch.DurationMS = d.Varint()
		ch.CooldownMS = d.Varint()
		c.Chaos = ch
	}
	if err := d.Finish(); err != nil {
		return nil, fmt.Errorf("kv: malformed command: %w", err)
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// Validation errors.
var (
	ErrInvalidKey    = errors.New("invalid key")
	ErrInvalidTenant = errors.New("invalid tenant")
	ErrInvalidOp     = errors.New("invalid operation")
)

// Validate checks structural invariants. It does not check authorization.
func (c *Command) Validate() error {
	if c.Op == 0 || c.Op >= opMax {
		return ErrInvalidOp
	}
	if c.Cond.Kind >= condMax {
		return ErrInvalidOp
	}
	switch c.Op {
	case OpPut, OpDelete:
		if err := ValidateTenant(c.Tenant); err != nil {
			return err
		}
		if err := ValidateKey(c.Key); err != nil {
			return err
		}
		if c.Op == OpDelete && len(c.Value) != 0 {
			return ErrInvalidOp
		}
	case OpTxn:
		if err := ValidateTenant(c.Tenant); err != nil {
			return err
		}
		if c.Txn == nil || len(c.Txn.Ops) == 0 || len(c.Txn.Conds) > MaxTxnOps || len(c.Txn.Ops) > MaxTxnOps {
			return ErrInvalidOp
		}
		for _, tc := range c.Txn.Conds {
			if err := ValidateKey(tc.Key); err != nil {
				return err
			}
			if tc.Cond.Kind >= condMax {
				return ErrInvalidOp
			}
		}
		for _, op := range c.Txn.Ops {
			if op.Op != OpPut && op.Op != OpDelete {
				return ErrInvalidOp
			}
			if err := ValidateKey(op.Key); err != nil {
				return err
			}
		}
	case OpChaos:
		if c.Chaos == nil || c.Chaos.Action == 0 || c.Chaos.Action >= chaosMax || c.Chaos.Target == "" ||
			c.Chaos.DurationMS <= 0 || c.Chaos.DurationMS > 120_000 || c.Chaos.CooldownMS < 0 {
			return ErrInvalidOp
		}
	}
	// A session needs both a client ID and a positive sequence number: a
	// zero sequence would make the first request look like a retry.
	if (c.ClientID == "") != (c.Seq == 0) {
		return ErrInvalidOp
	}
	return nil
}

// ValidateKey enforces the key grammar: 1..MaxKeyLen bytes of valid UTF-8,
// no control characters, and path segments separated by '/' that are
// non-empty and not "." or "..". Keys appear in URLs and logs, so the
// grammar rules out ambiguity and log injection.
func ValidateKey(k string) error {
	if len(k) == 0 || len(k) > MaxKeyLen || !utf8.ValidString(k) {
		return ErrInvalidKey
	}
	segStart := 0
	for i, r := range k {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == '\\' {
			return ErrInvalidKey
		}
		if r == '/' {
			if !validSegment(k[segStart:i]) {
				return ErrInvalidKey
			}
			segStart = i + 1
		}
	}
	if !validSegment(k[segStart:]) {
		return ErrInvalidKey
	}
	return nil
}

func validSegment(s string) bool { return s != "" && s != "." && s != ".." }

// ValidateTenant allows letters, digits, '-', '_', '.' and ':'.
func ValidateTenant(t string) error {
	if len(t) == 0 || len(t) > MaxTenantLen {
		return ErrInvalidTenant
	}
	for i := 0; i < len(t); i++ {
		ch := t[i]
		switch {
		case ch >= 'a' && ch <= 'z', ch >= 'A' && ch <= 'Z', ch >= '0' && ch <= '9':
		case ch == '-' || ch == '_' || ch == '.' || ch == ':':
		default:
			return ErrInvalidTenant
		}
	}
	return nil
}
