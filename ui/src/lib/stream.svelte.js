// Reactive session state + SSE client.
// MUST be named *.svelte.js — runes do not work in a plain .js file.

import {
  upsertHalt, applyResolved, applyAdvice, stalePending, pendingCount
} from './events.js';

/** Reconnect backoff, in ms. */
const BACKOFF_MIN = 500;
const BACKOFF_MAX = 10_000;

export const store = $state({
  connection: 'idle',   // idle | connecting | live | retrying | closed
  sessions: [],         // ordered by first appearance
  activeId: null,       // session of the visible tab
  error: null
});

let es = null;
let gen = 0;                  // connection generation, bumped on every open
let backoff = BACKOFF_MIN;

/* ---------------------------------------------------------------- sessions */

function blankSession(id) {
  return {
    id,
    root_pid: null,
    policy: null,
    cwd: null,
    argv: [],
    startedTs: null,
    endedTs: null,
    exit: null,
    halts: []
  };
}

/**
 * The protocol has no session_started event: a session exists because an event
 * named it. Every frame carries `session`, so the first one to mention an id
 * opens the tab; metadata (argv, root_pid, policy) is fetched from /sessions.
 */
function ensureSession(id, fetchMeta = false) {
  let s = store.sessions.find((x) => x.id === id);
  if (!s) {
    s = blankSession(id);
    store.sessions.push(s);
    if (store.activeId === null) store.activeId = id;
    if (fetchMeta) syncSessions();
  }
  return s;
}

let syncingSessions = false;

export async function syncSessions() {
  if (syncingSessions) return;
  syncingSessions = true;
  try {
    const res = await fetch('/sessions');
    if (!res.ok) return;
    const payload = await res.json();
    const list = Array.isArray(payload?.sessions) ? payload.sessions : [];
    for (const info of list) {
      const s = ensureSession(info.session, false);
      s.root_pid = info.root_pid ?? s.root_pid;
      s.policy = info.policy ?? s.policy;
      s.cwd = info.cwd ?? s.cwd;
      s.argv = Array.isArray(info.argv) ? info.argv : s.argv;
      s.startedTs = info.started_ms ?? s.startedTs;
      s.endedTs = info.ended_ms ?? null;
      s.exit = info.exit ?? null;
    }
  } catch {
    // Session list is enrichment; live halts still arrive on the stream.
  } finally {
    syncingSessions = false;
  }
}

export function selectSession(id) {
  store.activeId = id;
}

export const activeSession = () =>
  store.sessions.find((s) => s.id === store.activeId) ?? null;

/* ------------------------------------------------------------------ ingest */

/**
 * The single entry point for every event, real or mocked. Exported so the mock
 * driver exercises this exact path — a mock with its own reducer drifts from
 * the real one and integration fails late.
 *
 * One envelope, discriminated by `verdict`. A continued call emits `cont`; a
 * halted call emits `halt`, then optionally `advice`, then `allow` or `deny`,
 * all sharing session, notif_id, pid and syscall.
 */
export function ingest(ev) {
  if (!ev || typeof ev !== 'object' || ev.session == null) return;

  // Continued calls are dropped here rather than filtered at render time. This
  // UI is a decision surface: every row it shows is a call that stopped and
  // needs, or needed, a human. Passing calls belong in the session log.
  if (ev.verdict === 'cont') return;

  const s = ensureSession(ev.session, true);

  switch (ev.verdict) {
    case 'halt':
      upsertHalt(s.halts, ev, gen);
      break;

    case 'advice':
      applyAdvice(s.halts, ev);
      break;

    case 'allow':
    case 'deny':
      applyResolved(s.halts, ev);
      break;
  }
}

/* --------------------------------------------------------------- reconcile */

/**
 * Reconcile the local pending set against the daemon's.
 *
 * The connect-time replay resends every currently-pending halt, but the
 * protocol defines no end-of-replay marker, so there is no moment at which the
 * replay is known to be over. /pending answers the same question directly and
 * authoritatively, which is why this asks rather than infers.
 *
 * Racing the replay is harmless in both directions: a halt that arrives after
 * this ran is upserted and revives itself out of stale, and a halt this marked
 * stale in error comes back the moment the replay reaches it.
 */
export async function reconcile() {
  let live;
  try {
    const res = await fetch('/pending');
    if (!res.ok) return;
    const payload = await res.json();
    live = Array.isArray(payload?.pending) ? payload.pending : [];
  } catch {
    // No answer is not the same as "nothing is pending". Marking every frozen
    // call stale because a poll failed would be the worst possible guess.
    return;
  }

  for (const s of store.sessions) {
    const ids = new Set(
      live.filter((p) => p.session === s.id).map((p) => p.notif_id)
    );
    for (const h of stalePending(s.halts, ids)) h.state = 'stale';
  }
}

/* -------------------------------------------------------------------- SSE  */

export function connect(url = '/events') {
  closeSocket();
  store.connection = 'connecting';
  es = new EventSource(url);

  es.onopen = () => {
    gen += 1;                 // everything replayed from here is current
    store.connection = 'live';
    store.error = null;
    backoff = BACKOFF_MIN;
    reconcile();
    syncSessions();
  };

  // Frames are plain `data:` lines with no event name, so onmessage is the
  // only listener the protocol calls for.
  es.onmessage = (e) => {
    try { ingest(JSON.parse(e.data)); } catch { /* malformed frame */ }
  };

  es.onerror = () => {
    if (!es) return;
    store.connection = 'retrying';
    closeSocket();
    setTimeout(() => connect(url), backoff);
    backoff = Math.min(backoff * 2, BACKOFF_MAX);
  };
}

function closeSocket() {
  if (!es) return;
  es.onerror = null;          // close() must not re-enter the retry path
  es.close();
  es = null;
}

export function disconnect() {
  closeSocket();
  store.connection = 'closed';
}

/* ------------------------------------------------------------------- POSTs */

async function post(path, body) {
  try {
    const res = await fetch(path, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body)
    });
    const payload = await res.json().catch(() => ({}));
    return { status: res.status, ok: res.ok, payload };
  } catch {
    return { status: 0, ok: false, payload: { error: 'unreachable' } };
  }
}

/**
 * Resolve a frozen call. (session, notif_id) names it; `action` is allow or
 * deny; `reason` is optional operator text recorded in the session log.
 *
 * A 404 / applied:false means no such call is waiting — another operator got
 * there first, or it was never halted. The protocol is explicit that this is a
 * stale click rather than an error, and that the fix is to re-read /pending.
 */
export async function sendVerdict(halt, action, reason) {
  const body = { session: halt.session, notif_id: halt.notif_id, action };
  const note = (reason ?? '').trim();
  if (note) body.reason = note;

  const { status, ok, payload } = await post('/decision', body);

  if (status === 404 || payload?.applied === false) {
    reconcile();
    return { ok: true, raced: true };
  }
  if (!ok) {
    store.error = payload.error ?? `decision failed (http ${status})`;
    return { ok: false, error: store.error };
  }
  store.error = null;
  return { ok: true };
}

/**
 * Ask for AI advice on a frozen call. Explicit operator action, never
 * automatic, and NOT a verdict — the call stays frozen and the human still
 * chooses. Nothing about the call leaves for the AI endpoint until this runs.
 *
 * The advice arrives as an `advice` event on the stream, not in this response,
 * so all this does is mark the request in flight.
 */
export async function requestAnalyze(halt) {
  halt.analyzing = true;
  const { ok, status, payload } = await post('/analyze', {
    session: halt.session,
    notif_id: halt.notif_id
  });
  if (!ok) {
    halt.analyzing = false;
    // 404 here means the call stopped being pending under us.
    if (status === 404) { reconcile(); return { ok: true, raced: true }; }
    store.error = payload.error ?? `analyze failed (http ${status})`;
    return { ok: false, error: store.error };
  }
  return { ok: true };
}

/* ------------------------------------------------------------------ totals */

export const totalPending = () =>
  store.sessions.reduce((n, s) => n + pendingCount(s.halts), 0);

export function reset() {
  gen = 0;
  Object.assign(store, { sessions: [], activeId: null, error: null });
}
