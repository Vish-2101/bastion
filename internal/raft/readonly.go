package raft

// readIndexStatus is one pending ReadIndex request on the leader.
type readIndexStatus struct {
	req   Message
	index uint64
	acks  map[string]bool
}

// readOnly tracks ReadIndex requests waiting for a quorum of heartbeat
// acknowledgements (Raft thesis §6.4). An acknowledgement for a request also
// confirms every request queued before it, because the leader was still the
// leader when it sent the later heartbeat.
type readOnly struct {
	pending map[string]*readIndexStatus
	queue   []string
}

func newReadOnly() *readOnly {
	return &readOnly{pending: make(map[string]*readIndexStatus)}
}

func (ro *readOnly) addRequest(index uint64, m Message) {
	key := string(m.Context)
	if _, ok := ro.pending[key]; ok {
		return
	}
	ro.pending[key] = &readIndexStatus{index: index, req: m, acks: make(map[string]bool)}
	ro.queue = append(ro.queue, key)
}

// recvAck records an acknowledgement and returns the acks so far.
func (ro *readOnly) recvAck(id string, ctx []byte) map[string]bool {
	rs, ok := ro.pending[string(ctx)]
	if !ok {
		return nil
	}
	rs.acks[id] = true
	return rs.acks
}

// advance dequeues every request up to and including the one identified by
// ctx and returns them.
func (ro *readOnly) advance(ctx []byte) []*readIndexStatus {
	key := string(ctx)
	idx := -1
	for i, k := range ro.queue {
		if k == key {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil
	}
	out := make([]*readIndexStatus, 0, idx+1)
	for _, k := range ro.queue[:idx+1] {
		out = append(out, ro.pending[k])
		delete(ro.pending, k)
	}
	ro.queue = ro.queue[idx+1:]
	return out
}

func (ro *readOnly) lastPendingRequestCtx() []byte {
	if len(ro.queue) == 0 {
		return nil
	}
	return []byte(ro.queue[len(ro.queue)-1])
}
