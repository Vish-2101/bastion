// Bastion dashboard. Plain DOM APIs only: no innerHTML or other string-to-
// markup sinks, so it runs under a strict CSP with Trusted Types enforced.
'use strict';

(() => {
  const $ = (id) => document.getElementById(id);

  function el(tag, props, ...kids) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) {
      if (k === 'class') e.className = v;
      else if (k === 'text') e.textContent = v;
      else e.setAttribute(k, v);
    }
    for (const k of kids) if (k !== null && k !== undefined) e.append(k);
    return e;
  }

  const state = { token: null, playground: null, cluster: null, lastBank: null, failures: 0 };
  const SESSION_KEY = 'bastion.session';

  // ---- session and API -------------------------------------------------

  async function newSession() {
    const r = await fetch('/v1/demo/session', { method: 'POST' });
    if (!r.ok) throw new Error(r.status === 429 ? 'rate limited, retrying' : `session failed (${r.status})`);
    const s = await r.json();
    sessionStorage.setItem(SESSION_KEY, JSON.stringify(s));
    return s;
  }

  async function ensureSession() {
    if (state.token) return;
    let s = null;
    try {
      s = JSON.parse(sessionStorage.getItem(SESSION_KEY) || 'null');
    } catch { s = null; }
    if (!s || !s.token || Date.parse(s.expires_at) < Date.now() + 60_000) s = await newSession();
    state.token = s.token;
    state.playground = s.playground;
    $('playground').textContent = `your tenant: ${s.playground}`;
  }

  async function api(method, path, opts = {}) {
    await ensureSession();
    const send = () => fetch(path, {
      method,
      body: opts.body,
      headers: { ...(opts.headers || {}), Authorization: `Bearer ${state.token}` },
    });
    let r = await send();
    if (r.status === 401) {
      sessionStorage.removeItem(SESSION_KEY);
      state.token = null;
      await ensureSession();
      r = await send();
    }
    return r;
  }

  async function problemText(r) {
    try {
      const p = await r.json();
      return p.detail || p.title || `HTTP ${r.status}`;
    } catch {
      return `HTTP ${r.status}`;
    }
  }

  // ---- formatting ------------------------------------------------------

  const fmt = new Intl.NumberFormat('en-US');
  const n = (x) => fmt.format(x || 0);

  function ago(ms) {
    const s = Math.max(0, Math.round((Date.now() - ms) / 1000));
    if (s < 60) return `${s}s ago`;
    const m = Math.floor(s / 60);
    return m < 60 ? `${m}m ago` : `${Math.floor(m / 60)}h ago`;
  }

  function secondsLeft(untilMs) {
    return Math.max(0, Math.ceil((untilMs - Date.now()) / 1000));
  }

  function setConn(kind, text) {
    const c = $('conn');
    c.className = `conn conn-${kind}`;
    c.textContent = text;
  }

  // ---- cluster ---------------------------------------------------------

  function roleOf(node) {
    if (node.state === 'unreachable') return 'unreachable';
    if (!node.running) return 'down';
    if (node.isolated) return 'isolated';
    return node.state;
  }

  function nodeCard(node, view) {
    const role = roleOf(node);
    const card = el('article', { class: `node ${role}`, 'aria-label': `${node.id}: ${role}` });
    const badgeText = role === 'isolated' && node.state ? `isolated · ${node.state}` : role;
    card.append(el('div', { class: 'node-head' },
      el('span', { class: 'node-id', text: node.id + (node.id === view.self ? ' (serving you)' : '') }),
      el('span', { class: `badge ${role}`, text: badgeText })));

    if (role === 'unreachable') {
      card.append(el('p', { class: 'muted', text: 'not answering status requests' }));
      return card;
    }
    if (role === 'down') {
      card.append(el('p', { class: 'muted', text: 'Raft instance stopped (simulated crash).' }));
      if (node.down_until_ms) {
        card.append(el('div', { class: 'countdown', text: `restarts from disk in ${secondsLeft(node.down_until_ms)}s` }));
      }
      return card;
    }

    const dl = el('dl', { class: 'kv' });
    const row = (k, v) => dl.append(el('dt', { text: k }), el('dd', { text: v }));
    row('term', n(node.term));
    row('commit index', n(node.commit));
    row('applied index', n(node.applied));
    row('log', `${n(node.snap_index)} … ${n(node.last_index)}`);
    row('state digest', node.digest || '-');
    row('at rest', node.encrypted_at_rest ? 'AES-256-GCM' : 'unencrypted');
    card.append(dl);

    if (node.isolated && node.isolated_until_ms) {
      card.append(el('div', { class: 'countdown', text: `partition heals in ${secondsLeft(node.isolated_until_ms)}s` }));
    }
    if (role === 'leader' && Array.isArray(node.peers)) {
      const peers = el('div', { class: 'peers' }, 'replication: ');
      node.peers.filter((p) => p.id !== node.id).forEach((p, i) => {
        if (i > 0) peers.append(' · ');
        peers.append(el('span', { text: p.recent_active ? `${p.id} ${p.state} @${n(p.match)}` : `${p.id} unreachable` }));
      });
      card.append(peers);
    }
    return card;
  }

  // The highest checkpoint index that every running replica has passed,
  // and whether their state digests agree there.
  function agreement(nodes) {
    const live = nodes.filter((x) => x.running && Array.isArray(x.checkpoints) && x.checkpoints.length);
    if (live.length < 2) return null;
    const maps = live.map((x) => new Map(x.checkpoints.map((c) => [c.index, c.digest])));
    const indexes = [...maps[0].keys()].filter((i) => maps.every((m) => m.has(i))).sort((a, b) => b - a);
    if (!indexes.length) return null;
    const idx = indexes[0];
    const digests = new Set(maps.map((m) => m.get(idx)));
    return { index: idx, count: live.length, ok: digests.size === 1, digest: maps[0].get(idx) };
  }

  function renderCluster(view) {
    state.cluster = view;
    const nodes = view.nodes || [];
    $('nodes').replaceChildren(...nodes.map((x) => nodeCard(x, view)));
    $('term').textContent = view.leader
      ? `leader ${view.leader} · term ${n(view.term)}`
      : `no leader known · term ${n(view.term)}`;

    const ag = agreement(nodes);
    const a = $('agreement');
    if (!ag) {
      a.className = 'agreement muted';
      a.textContent = 'Waiting for replicas to reach a common checkpoint…';
    } else if (ag.ok) {
      a.className = 'agreement ok';
      a.textContent = `✓ ${ag.count} replicas hold byte-identical state at log index ${n(ag.index)} (SHA-256 digest ${ag.digest}…)`;
    } else {
      a.className = 'agreement bad';
      a.textContent = `✗ replicas disagree at log index ${n(ag.index)}`;
    }
    renderEvents(nodes);
    renderChaosState(view);
  }

  // ---- events ----------------------------------------------------------

  function renderEvents(nodes) {
    const seen = new Set();
    const all = [];
    for (const node of nodes) {
      for (const ev of node.events || []) {
        const k = `${ev.kind}|${ev.detail}|${ev.kind === 'chaos' ? '' : ev.node}|${Math.round(ev.time_ms / 1000)}`;
        if (seen.has(k)) continue;
        seen.add(k);
        all.push(ev);
      }
    }
    all.sort((x, y) => y.time_ms - x.time_ms);
    const items = all.slice(0, 40).map((ev) => {
      const cls = ev.kind === 'chaos' ? 'chaos-ev' : (ev.kind === 'leader' ? 'leader-ev' : '');
      return el('li', null,
        el('span', { class: 'when', text: ago(ev.time_ms) }),
        el('span', { class: 'who', text: ev.node }),
        el('span', { class: cls, text: ev.detail }));
    });
    if (!items.length) items.push(el('li', { class: 'muted', text: 'No events yet.' }));
    $('events').replaceChildren(...items);
  }

  // ---- chaos -----------------------------------------------------------

  let chaosBusy = false;

  function activeFault(view) {
    const now = Date.now();
    let fault = null;
    let lastEnd = 0;
    for (const node of view.nodes || []) {
      for (const f of node.faults || []) {
        lastEnd = Math.max(lastEnd, f.until_ms);
        if (f.until_ms > now) fault = f;
      }
    }
    return { fault, cooldownEnd: lastEnd ? lastEnd + (view.chaos_cooldown_ms || 0) : 0 };
  }

  function renderChaosState(view) {
    const { fault, cooldownEnd } = activeFault(view);
    const s = $('chaos-state');
    let blocked = chaosBusy || !view.demo;
    if (fault) {
      s.textContent = `${fault.action} on ${fault.target}: ${secondsLeft(fault.until_ms)}s left`;
      blocked = true;
    } else if (cooldownEnd > Date.now()) {
      s.textContent = `cooling down: ${secondsLeft(cooldownEnd)}s`;
      blocked = true;
    } else {
      s.textContent = 'ready';
    }
    const follower = (view.nodes || []).find((x) => x.running && !x.isolated && x.state === 'follower');
    $('crash-leader').disabled = blocked || !view.leader;
    $('isolate-leader').disabled = blocked || !view.leader;
    $('crash-follower').disabled = blocked || !follower;
  }

  async function chaos(action, target) {
    const msg = $('chaos-msg');
    chaosBusy = true;
    if (state.cluster) renderChaosState(state.cluster);
    msg.className = 'msg';
    msg.textContent = 'Replicating the fault through the log…';
    try {
      const r = await api('POST', '/v1/chaos', {
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action, target }),
      });
      if (r.ok) {
        const res = await r.json();
        msg.className = 'msg ok';
        msg.textContent = action === 'crash'
          ? `Crashed ${res.target} (committed at log index ${n(res.index)}). Watch a new leader take over and the bank keep its total.`
          : `Partitioned ${res.target} (committed at log index ${n(res.index)}). Thanks to PreVote it cannot disrupt the majority, and it rejoins cleanly.`;
      } else {
        msg.className = 'msg bad';
        msg.textContent = await problemText(r);
      }
    } catch (e) {
      msg.className = 'msg bad';
      msg.textContent = `Request failed: ${e.message}`;
    } finally {
      chaosBusy = false;
    }
  }

  $('crash-leader').addEventListener('click', () => chaos('crash', 'leader'));
  $('isolate-leader').addEventListener('click', () => chaos('isolate', 'leader'));
  $('crash-follower').addEventListener('click', () => {
    const f = (state.cluster?.nodes || []).find((x) => x.running && !x.isolated && x.state === 'follower');
    if (f) chaos('crash', f.id);
  });

  // ---- bank ------------------------------------------------------------

  function renderBank(b) {
    const total = $('bank-total');
    if (!b.initialized) {
      total.className = 'invariant';
      total.textContent = 'Waiting for the bank to open…';
      return;
    }
    total.className = `invariant ${b.consistent ? 'ok' : 'bad'}`;
    total.textContent = b.consistent
      ? `✓ total ${n(b.total)} of ${n(b.expected)} after ${n(b.transfers)} transfers`
      : `✗ total ${n(b.total)}, expected ${n(b.expected)}`;

    const prev = state.lastBank;
    if (prev && prev.transfers <= b.transfers && b.at > prev.at) {
      const rate = (b.transfers - prev.transfers) / ((b.at - prev.at) / 1000);
      $('bank-rate').textContent = `${rate.toFixed(1)} transfers/s · log index ${n(b.index)}`;
    }
    state.lastBank = b;

    const maxBal = Math.max(1, ...b.accounts.map((x) => x.balance));
    $('accounts').replaceChildren(...b.accounts.map((acct) => {
      const fill = el('div', { class: 'fill' });
      fill.style.width = `${(100 * acct.balance) / maxBal}%`; // CSSOM, allowed by the CSP
      return el('li', { class: 'account' },
        el('span', { class: 'name', text: acct.key.replace('bank/', '') }),
        el('div', { class: 'bar' }, fill),
        el('span', { class: 'amt', text: n(acct.balance) }));
    }));
  }

  // ---- polling ---------------------------------------------------------

  async function poll() {
    if (document.hidden) return;
    try {
      const [c, b] = await Promise.all([api('GET', '/v1/cluster'), api('GET', '/v1/demo/bank')]);
      if (c.ok) renderCluster(await c.json());
      if (b.ok) {
        const bank = await b.json();
        bank.at = Date.now();
        renderBank(bank);
      }
      if (c.ok && b.ok) {
        state.failures = 0;
        setConn('ok', 'live');
      } else {
        // The node serving us may be the one that just crashed: a
        // load balancer moves us to a healthy node within seconds.
        state.failures++;
        setConn('wait', `${c.ok ? 'bank' : 'cluster'} unavailable from this node (HTTP ${c.ok ? b.status : c.status}); retrying`);
      }
    } catch (e) {
      state.failures++;
      setConn('bad', `disconnected: ${e.message}`);
    }
  }

  async function loop() {
    await poll();
    setTimeout(loop, state.failures > 5 ? 3000 : 1000);
  }

  // ---- playground ------------------------------------------------------

  function keyPath(key) {
    return key.split('/').map(encodeURIComponent).join('/');
  }

  async function play(op) {
    const out = $('play-out');
    const key = $('key').value.trim();
    const value = $('value').value;
    const consistency = $('stale').checked ? '?consistency=stale' : '';
    const base = `/v1/tenants/${encodeURIComponent(state.playground || '')}`;
    try {
      await ensureSession();
      let r;
      if (op === 'list') {
        r = await api('GET', `/v1/tenants/${encodeURIComponent(state.playground)}/keys${consistency}`);
        if (r.ok) {
          const body = await r.json();
          out.textContent = body.keys.length
            ? body.keys.map((k) => `${k.key}  (version ${k.version}, ${k.size} bytes)`).join('\n')
            : '(no keys yet)';
          return;
        }
      } else if (!key) {
        out.textContent = 'Enter a key.';
        return;
      } else if (op === 'put') {
        r = await api('PUT', `${base}/keys/${keyPath(key)}`, {
          body: value,
          headers: { 'Content-Type': 'application/octet-stream' },
        });
        if (r.ok) {
          const body = await r.json();
          out.textContent = `PUT ${key}\n→ committed by a majority at log index ${n(body.index)}, version ${body.version}`;
          return;
        }
      } else if (op === 'get') {
        r = await api('GET', `${base}/keys/${keyPath(key)}${consistency}`);
        if (r.ok) {
          const text = await r.text();
          out.textContent = `GET ${key} (${consistency ? 'stale' : 'linearizable'} read)\n→ ${JSON.stringify(text)}\n  version ${r.headers.get('Bastion-Version')}, read at log index ${n(Number(r.headers.get('Bastion-Index')))}`;
          return;
        }
      } else if (op === 'delete') {
        r = await api('DELETE', `${base}/keys/${keyPath(key)}`);
        if (r.ok) {
          const body = await r.json();
          out.textContent = `DELETE ${key}\n→ committed at log index ${n(body.index)}`;
          return;
        }
      }
      out.textContent = `${op.toUpperCase()} failed: HTTP ${r.status}: ${await problemText(r)}`;
    } catch (e) {
      out.textContent = `Request failed: ${e.message}`;
    }
  }

  $('play').addEventListener('submit', (ev) => {
    ev.preventDefault();
    play('put');
  });
  for (const b of document.querySelectorAll('.play-actions button[type=button]')) {
    b.addEventListener('click', () => play(b.dataset.op));
  }

  // ---- start -----------------------------------------------------------

  ensureSession().catch((e) => setConn('bad', e.message)).finally(loop);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) poll(); });
})();
