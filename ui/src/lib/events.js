// Pure functions over the halt stream. No state, no DOM, no Svelte.
// Kept plain .js (not .svelte.js) so it is trivially unit-testable.
//
// Wire shape is in ../../../protocol. Two things drive every decision here:
//
//   · A frozen call is named by (session, notif_id). notif_id is unique only
//     WITHIN a session, so every lookup is scoped by session. There is no
//     daemon-wide sequence, no gap counter, and nothing to refetch by offset.
//
//   · One flat event type carries everything, discriminated by `verdict`:
//     cont | halt | advice | allow | deny. It is not five frame types with a
//     `type` field — the same envelope is reused for the whole life of a call.

/** What the list can be narrowed to. Not syscall types — every row is a halt. */
export const SCOPES = ['all', 'pending', 'resolved'];

/**
 * `time_ms` is unix milliseconds. This scales a seconds value up rather than
 * trusting that blindly: a daemon that ever sends seconds would otherwise
 * render every halt as 1970, and silently. Nothing below the threshold can
 * plausibly be a millisecond timestamp.
 */
export function toMs(ts) {
  if (typeof ts !== 'number' || !Number.isFinite(ts)) return Date.now();
  return ts < 1e12 ? ts * 1000 : ts;
}

/** Build the UI's record for a frozen call from a `halt` event. */
export function haltFrom(ev, gen = 0) {
  return {
    session: ev.session,
    notif_id: ev.notif_id,
    pid: ev.pid ?? null,
    nr: ev.nr ?? null,
    syscall: ev.syscall ?? '?',
    // path_unread distinguishes "rule asked for a path and failed to read it"
    // from "this syscall has no path argument".
    path: ev.path ?? null,
    path_unread: Boolean(ev.path_unread),
    reason: ev.reason ?? null,
    ts: toMs(ev.time_ms),

    state: 'pending',        // pending | resolved | stale
    verdict: null,           // allow | deny, once resolved
    human_reason: null,
    ai_reason: null,
    analyzing: false,        // analyze posted, advice not back yet
    resolvedTs: null,
    gen                      // connection generation, for replay reconcile
  };
}

/**
 * Idempotent insert. The daemon replays the whole pending set on every
 * (re)connect, so the same halt arrives again and again; re-stamping the
 * generation is the point of the replay, overwriting the row is not — that
 * would wipe locally-held state like a pending analyze.
 *
 * A halt marked stale by an earlier reconcile and then seen again is
 * genuinely still frozen, so it comes back to pending.
 */
export function upsertHalt(halts, ev, gen = 0) {
  const found = halts.find((h) => h.notif_id === ev.notif_id);
  if (!found) {
    halts.push(haltFrom(ev, gen));
    return halts;
  }
  found.gen = gen;
  if (found.state === 'stale') found.state = 'pending';
  return halts;
}

/**
 * Apply a terminal event (verdict allow or deny). The broadcast is the source
 * of truth: it lands whether this tab issued the decision, another operator
 * did, or a POST from here raced and lost. A resolution for a halt we never
 * saw still records — resolved history is not replayed, so the event may be
 * all we ever get.
 */
export function applyResolved(halts, ev) {
  let h = halts.find((x) => x.notif_id === ev.notif_id);
  if (!h) {
    h = haltFrom(ev);
    halts.push(h);
  }
  h.state = 'resolved';
  h.verdict = ev.verdict ?? null;
  h.human_reason = ev.human_reason ?? null;
  // ai_reason is null on a resolution unless analyze ran; an advice event that
  // already arrived is not contradicted by that null.
  h.ai_reason = ev.ai_reason ?? h.ai_reason ?? null;
  h.analyzing = false;
  h.resolvedTs = toMs(ev.time_ms);
  return halts;
}

/** Apply an `advice` event. Non-terminal: the halt stays frozen and pending. */
export function applyAdvice(halts, ev) {
  const h = halts.find((x) => x.notif_id === ev.notif_id);
  if (!h) return halts;
  h.ai_reason = ev.ai_reason ?? null;
  h.analyzing = false;
  return halts;
}

/**
 * Pending halts the daemon no longer holds.
 *
 * /pending is authoritative: anything still marked pending here that is absent
 * from it was resolved while this browser was away, and the terminal event for
 * it is gone. Stale rows are marked, not deleted — a frozen process silently
 * vanishing from the list is worse than one labelled as decided elsewhere.
 */
export function stalePending(halts, liveIds) {
  return halts.filter((h) => h.state === 'pending' && !liveIds.has(h.notif_id));
}

export function pendingCount(halts) {
  let n = 0;
  for (const h of halts) if (h.state === 'pending') n += 1;
  return n;
}

/**
 * One-line rendering of the call. The syscall name, then its resolved path —
 * `nr` is deliberately never shown, since the same number is a different call
 * on another ABI.
 */
export function describeHalt(h) {
  return h.path ? `${h.syscall} ${h.path}` : h.syscall;
}

/** True when the daemon asked for a path/addr argument and could not read it. */
export function pathUnreadable(h) {
  return Boolean(h?.path_unread);
}

/**
 * Sidebar label. argv arrives with the attachment HELLO frame, which is not
 * implemented yet, so today this is the session number — but the moment the
 * daemon sends a command it is what the operator recognises, not the number.
 */
export function sessionLabel(s) {
  const argv = s?.argv ?? [];
  if (!argv.length) return `Session ${s?.id ?? '?'}`;
  const bin = String(argv[0]).split('/').pop();
  return [bin, ...argv.slice(1)].join(' ');
}

export function matchesQuery(h, query) {
  if (!query) return true;
  const q = query.toLowerCase();
  return (
    h.syscall.toLowerCase().includes(q) ||
    String(h.path ?? '').toLowerCase().includes(q) ||
    String(h.reason ?? '').toLowerCase().includes(q) ||
    String(h.verdict ?? '').includes(q) ||
    String(h.human_reason ?? '').toLowerCase().includes(q) ||
    String(h.ai_reason ?? '').toLowerCase().includes(q) ||
    String(h.pid ?? '').includes(q) ||
    String(h.notif_id).includes(q)
  );
}

export function matchesScope(h, scope) {
  if (scope === 'pending') return h.state === 'pending';
  if (scope === 'resolved') return h.state !== 'pending';
  return true;
}

export function formatTs(ms) {
  const d = new Date(ms);
  return (
    String(d.getHours()).padStart(2, '0') + ':' +
    String(d.getMinutes()).padStart(2, '0') + ':' +
    String(d.getSeconds()).padStart(2, '0')
  );
}

export function formatDuration(ms) {
  if (ms < 1000) return `${Math.max(0, ms | 0)}ms`;
  const s = ms / 1000;
  if (s < 60) return `${s.toFixed(1)}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ${Math.round(s % 60)}s`;
  return `${Math.floor(m / 60)}h ${m % 60}m`;
}
