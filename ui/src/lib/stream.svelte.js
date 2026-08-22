// Reactive session state + SSE client.
// MUST be named *.svelte.js — runes do not work in a plain .js file.

import {
  toMs, upsertHalt, applyResolved, applyAdvice, stalePending, pendingCount
} from './events.js';

/**
 * How long after a (re)connect to keep accepting the replay before treating
 * the pending set as settled.
 *
 * The contract has the daemon replay every currently-pending halt on connect
 * and then resume live, but it defines no end-of-replay marker, so the UI has
 * to infer the boundary. The window re-arms on each incoming halt, so a slow
 * or large replay extends it rather than being cut in half. Guessing late is
 * harmless (a stale row is marked a beat later); guessing early is not, so
 * this is deliberately generous.
 */
const REPLAY_WINDOW_MS = 750;

/** Reconnect backoff, in ms. */
const BACKOFF_MIN = 500;
const BACKOFF_MAX = 10_000;

export const store = $state({
  connection: 'idle',   // idle | connecting | live | retrying | closed
  sessions: [],         // ordered by first appearance
  activeId: null,       // session_id of the visible tab
  error: null
});

let es = null;
let gen = 0;                  // connection generation, bumped on every open
let reconcileTimer = null;
let backoff = BACKOFF_MIN;

/* ---------------------------------------------------------------- sessions */

function blankSession(id) {
  return {
    id,
    root_pid: null,
    argv: [],
    startedTs: null,
    endedTs: null,
    exit: null,
    ended: false,
    halts: []
  };
}

/**
 * A halt can arrive for a session this tab never saw open: the reconnect
 * replay resends pending halts but says nothing about resending
 * session_started. A stub keeps the halt addressable — a frozen process must
 * never be unreachable because its opening frame was missed.
 */
function ensureSession(id) {
  let s = store.sessions.find((x) => x.id === id);
  if (!s) {
    s = blankSession(id);
    store.sessions.push(s);
    if (store.activeId === null) store.activeId = id;
  }
  return s;
}

export function selectSession(id) {
  store.activeId = id;
}

export const activeSession = () =>
  store.sessions.find((s) => s.id === store.activeId) ?? null;

/* ------------------------------------------------------------------ ingest */

/**
 * The single entry point for every frame, real or mocked. Exported so the
 * mock driver exercises this exact path — a mock with its own reducer drifts
 * from the real one and integration fails late.
 */
export function ingest(ev) {
  if (!ev || typeof ev !== 'object' || !ev.session_id) return;
  const s = ensureSession(ev.session_id);

  switch (ev.type) {
    case 'session_started':
      s.root_pid = ev.root_pid ?? null;
      s.argv = Array.isArray(ev.argv) ? ev.argv : [];
      s.startedTs = toMs(ev.ts);
      break;

    case 'halt':
      upsertHalt(s.halts, ev, gen);
      armReconcile();     // a live replay keeps the window open
      break;

    case 'resolved':
      applyResolved(s.halts, ev);
      break;

    case 'advice':
      applyAdvice(s.halts, ev);
      break;

    case 'session_ended':
      s.ended = true;
      s.exit = ev.exit ?? null;
      s.endedTs = toMs(ev.ts);
      // The process is gone, so nothing is frozen any more. Any halt still
      // marked pending was resolved without this tab seeing the broadcast.
      for (const h of s.halts) if (h.state === 'pending') h.state = 'stale';
      break;
  }
}

/* --------------------------------------------------------------- reconcile */

function armReconcile() {
  clearTimeout(reconcileTimer);
  reconcileTimer = setTimeout(reconcile, REPLAY_WINDOW_MS);
}

/**
 * The post-connect replay is authoritative. Every pending halt the daemon
 * still holds has just been re-sent and re-stamped with the current
 * generation; anything left carrying an older one was decided while this
 * browser was away. Mark it, do not delete it.
 */
function reconcile() {
  reconcileTimer = null;
  for (const s of store.sessions) {
    for (const h of stalePending(s.halts, gen)) h.state = 'stale';
  }
}

/* -------------------------------------------------------------------- SSE  */

const TYPES = ['session_started', 'halt', 'resolved', 'advice', 'session_ended'];

export function connect(url = '/api/stream') {
  closeSocket();
  store.connection = 'connecting';
  es = new EventSource(url);

  es.onopen = () => {
    gen += 1;                 // everything replayed from here is current
    store.connection = 'live';
    store.error = null;
    backoff = BACKOFF_MIN;
    armReconcile();           // fires even if the replay is empty
  };

  const handle = (raw) => {
    try { ingest(JSON.parse(raw)); } catch { /* malformed frame */ }
  };

  // The frame carries `type`, and the daemon may also set the SSE event name
  // to it. Named events never reach onmessage, so listening both ways is not
  // double handling — it is the only way to work against either choice.
  es.onmessage = (e) => handle(e.data);
  for (const t of TYPES) es.addEventListener(t, (e) => handle(e.data));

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
  clearTimeout(reconcileTimer);
  reconcileTimer = null;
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
 * Resolve a pending halt. `notif_id` must echo the halt or the daemon cannot
 * match it to the frozen call.
 *
 * A 409 `already_resolved` means another tab or operator got there first.
 * That is a benign race, not a failure: the `resolved` broadcast is the
 * source of truth and reconciles this tab either way.
 */
export async function sendVerdict(halt, verdict, human_reason) {
  const body = {
    session_id: halt.session_id,
    notif_id: halt.notif_id,
    verdict
  };
  const note = (human_reason ?? '').trim();
  if (note) body.human_reason = note;

  const { status, ok, payload } = await post('/api/verdict', body);
  if (status === 409) return { ok: true, raced: true };
  if (!ok) {
    store.error = payload.error ?? `verdict failed (http ${status})`;
    return { ok: false, error: store.error };
  }
  store.error = null;
  return { ok: true };
}

/**
 * Ask for AI advice on a pending halt. Explicit operator action, never
 * automatic, and NOT a verdict — the halt stays frozen and the human still
 * chooses. The advice arrives as an `advice` frame on the stream, not in
 * this response, so all this does is mark the request in flight.
 */
export async function requestAnalyze(halt) {
  halt.analyzing = true;
  const { ok, status, payload } = await post('/api/analyze', {
    session_id: halt.session_id,
    notif_id: halt.notif_id
  });
  if (!ok) {
    halt.analyzing = false;
    store.error = payload.error ?? `analyze failed (http ${status})`;
    return { ok: false, error: store.error };
  }
  return { ok: true };
}

/* ------------------------------------------------------------------ totals */

export const totalPending = () =>
  store.sessions.reduce((n, s) => n + pendingCount(s.halts), 0);

export function reset() {
  clearTimeout(reconcileTimer);
  reconcileTimer = null;
  gen = 0;
  Object.assign(store, { sessions: [], activeId: null, error: null });
}
