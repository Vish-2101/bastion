package linearizability

// KVInput is an operation on a versioned key-value register.
type KVInput struct {
	Op    string // "get", "put", "delete" or "cas"
	Key   string
	Value string
	// Expect is the version a "cas" requires; 0 means "key must not exist".
	Expect uint64
}

// KVOutput is the observed result.
type KVOutput struct {
	Found   bool   // get: key existed
	Value   string // get
	Version uint64 // get: current version; writes: new version
	OK      bool   // delete/cas: whether the write happened
}

type kvState struct {
	exists  bool
	value   string
	version uint64
}

// KVModel specifies a versioned register per key, where every successful
// write assigns a strictly larger version (in Bastion, the log index).
// Checking versions as well as values catches duplicated writes: a write
// applied twice would bump the version without any client observing it.
var KVModel = Model{
	Partition: func(h []Operation) [][]Operation {
		byKey := map[string][]Operation{}
		var order []string
		for _, op := range h {
			k := op.Input.(KVInput).Key
			if _, ok := byKey[k]; !ok {
				order = append(order, k)
			}
			byKey[k] = append(byKey[k], op)
		}
		out := make([][]Operation, 0, len(order))
		for _, k := range order {
			out = append(out, byKey[k])
		}
		return out
	},
	Init: func() any { return kvState{} },
	Step: func(st, in, out any) (bool, any) {
		s := st.(kvState)
		i := in.(KVInput)
		o := out.(KVOutput)
		switch i.Op {
		case "get":
			if o.Found != s.exists {
				return false, s
			}
			if s.exists && (o.Value != s.value || o.Version != s.version) {
				return false, s
			}
			return true, s
		case "put":
			if o.Version <= s.version {
				return false, s
			}
			return true, kvState{exists: true, value: i.Value, version: o.Version}
		case "delete":
			if !s.exists {
				return !o.OK, s
			}
			if !o.OK || o.Version <= s.version {
				return false, s
			}
			return true, kvState{version: o.Version}
		case "cas":
			holds := (i.Expect == 0 && !s.exists) || (s.exists && s.version == i.Expect)
			if !holds {
				return !o.OK, s
			}
			if !o.OK || o.Version <= s.version {
				return false, s
			}
			return true, kvState{exists: true, value: i.Value, version: o.Version}
		}
		return false, s
	},
	Equal: func(a, b any) bool { return a.(kvState) == b.(kvState) },
}
