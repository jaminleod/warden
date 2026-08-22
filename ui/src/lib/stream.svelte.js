// Reactive session state + SSE client.
// MUST be named *.svelte.js — runes do not work in a plain .js file.

import { seqGap } from './events.js';

/** Hard cap on retained events. Bounds memory regardless of process volume. */
const MAX_EVENTS = 2000;
/** Flush interval for batched renders. One paint per frame-ish, not per event. */
const FLUSH_MS = 60;

export const store = $state({
  connection: 'idle',      // idle | connecting | live | retrying | closed
  session: null,           // session_start detail
  events: [],
  counts: {},              // cumulative rollup counters
  suppressed: 0,
  tainted: false,
  taintSource: null,
  activeHalt: null,        // { ...haltDetail, seq, ts, ai }
  dropped: 0,              // events lost to seq gaps
  summary: null,           // AI debrief text
  error: null
});

let es = null;
let lastSeq = null;
let pending = [];
let flushTimer = null;
let backoff = 500;

function flush() {
  flushTimer = null;
  if (!pending.length) return;
  const batch = pending;
  pending = [];
  store.events.push(...batch);
  if (store.events.length > MAX_EVENTS) {
    store.events.splice(0, store.events.length - MAX_EVENTS);
  }
}

function schedule() {
  if (flushTimer === null) flushTimer = setTimeout(flush, FLUSH_MS);
}

/**
 * The single entry point for every event, real or mocked. Exported so the
 * mock driver exercises the exact same path as the SSE client — if the mock
 * had its own reducer, the two would drift and integration would fail late.
 */
export function ingest(ev) {
  const gap = seqGap(lastSeq, ev);
  if (gap > 0) store.dropped += gap;
  lastSeq = ev.seq;

  switch (ev.type) {
    case 'session_start':
      store.session = ev.detail;
      break;

    case 'rollup':
      store.counts = ev.detail.counts ?? {};
      store.suppressed = ev.detail.suppressed ?? 0;
      return; // never enters the event list

    case 'halt':
      store.activeHalt = { ...ev.detail, seq: ev.seq, ts: ev.ts, ai: null };
      break;

    case 'ai_advice':
      if (store.activeHalt?.halt_id === ev.detail.halt_id) {
        store.activeHalt.ai = ev.detail;
      }
      break;

    case 'decision':
      if (store.activeHalt?.halt_id === ev.detail.halt_id) {
        store.activeHalt = null;
      }
      break;
  }

  // Taint is a property of the event that caused it, not of every event.
  if (ev.tainted && !store.tainted) {
    store.tainted = true;
    store.taintSource = ev.detail?.path ?? null;
  }

  pending.push(ev);
  schedule();
}

const TYPES = [
  'session_start', 'session_end', 'exec', 'open',
  'connect', 'halt', 'ai_advice', 'decision', 'rollup'
];

export function connect(url = '/api/stream') {
  disconnect();
  store.connection = 'connecting';
  const qs = lastSeq === null ? '' : `?since=${lastSeq}`;
  es = new EventSource(url + qs);

  es.onopen = () => {
    store.connection = 'live';
    store.error = null;
    backoff = 500;
  };

  // Server sets the SSE event name to the event `type`, so subscribe per type
  // rather than parsing and switching on every frame.
  for (const t of TYPES) {
    es.addEventListener(t, (e) => {
      try { ingest(JSON.parse(e.data)); } catch { /* malformed frame */ }
    });
  }

  es.onerror = () => {
    store.connection = 'retrying';
    es?.close();
    es = null;
    setTimeout(() => connect(url), backoff);
    backoff = Math.min(backoff * 2, 10000);
  };
}

export function disconnect() {
  es?.close();
  es = null;
  if (flushTimer !== null) { clearTimeout(flushTimer); flushTimer = null; }
  store.connection = 'closed';
}

/**
 * Resolve a halt. Returns { ok, error }.
 * A 409 means another client won the race — not a failure to surface as one.
 */
export async function decide(haltId, action) {
  try {
    const res = await fetch('/api/decision', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ halt_id: haltId, action })
    });
    const body = await res.json().catch(() => ({}));
    if (res.status === 409) {
      store.activeHalt = null;
      return { ok: true, raced: true, action: body.action };
    }
    if (!res.ok) return { ok: false, error: body.error ?? `http_${res.status}` };
    return { ok: true };
  } catch (e) {
    return { ok: false, error: 'unreachable' };
  }
}

/**
 * Transient write-contents preview. In-memory on the server only; never
 * persisted to the session file, 404s once the halt resolves.
 */
export async function fetchPreview(haltId) {
  const res = await fetch(`/api/halt/${haltId}/preview`);
  if (!res.ok) return null;
  return res.json();
}

/** Opt-in, per-halt: send this one payload to the AI provider. */
export async function escalate(haltId) {
  const res = await fetch(`/api/halt/${haltId}/escalate`, { method: 'POST' });
  return res.ok ? res.json() : null;
}

export function reset() {
  lastSeq = null;
  pending = [];
  Object.assign(store, {
    session: null, events: [], counts: {}, suppressed: 0,
    tainted: false, taintSource: null, activeHalt: null, dropped: 0,
    summary: null, error: null
  });
}

/** Ask the server for the plain-English session summary. */
export async function requestDebrief() {
  try {
    const res = await fetch('/api/ai', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ scope: 'debrief' })
    });
    const body = await res.json();
    if (body.ok) store.summary = body.summary;
    return body;
  } catch {
    return { ok: false, error: 'unreachable' };
  }
}

/**
 * Clear the retained view only. The session file on disk is untouched and
 * remains the authoritative record — this is a display convenience, not a
 * delete. seq continues from where it was so gap detection still works.
 */
export function clearView() {
  store.events.length = 0;
  store.dropped = 0;
}
