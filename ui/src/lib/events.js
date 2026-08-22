// Pure functions over the halt stream. No state, no DOM, no Svelte.
// Kept plain .js (not .svelte.js) so it is trivially unit-testable.
//
// The contract is halts-only. There is no seq, no gap arithmetic and no
// per-syscall feed — see ../../readme and context/warden_ui_contract.txt.
// `notif_id` is the correlation key for everything, and it is unique only
// WITHIN a session, so every lookup here is scoped by session.

/** Verdicts a human can issue. Analyze is deliberately not one of these. */
export const VERDICTS = {
  allow: { glyph: '✓', label: 'allowed' },
  deny:  { glyph: '✕', label: 'denied' }
};

/** What the list can be narrowed to. Not syscall types — every row is a halt. */
export const SCOPES = ['all', 'pending', 'resolved'];

/**
 * `ts` arrives as unix SECONDS: the contract's 1712345678 is April 2024,
 * read as milliseconds it would be 1970. Nothing below this threshold can
 * plausibly be a millisecond timestamp, so treat it as seconds and scale.
 * Accepting both means a daemon that later switches units cannot silently
 * render every halt as 1970.
 */
export function toMs(ts) {
  if (typeof ts !== 'number' || !Number.isFinite(ts)) return Date.now();
  return ts < 1e12 ? ts * 1000 : ts;
}

/** Build the UI's record for a halt from a `halt` frame. */
export function haltFrom(ev, gen = 0) {
  return {
    session_id: ev.session_id,
    notif_id: ev.notif_id,
    pid: ev.pid,
    syscall: ev.syscall ?? '?',
    args: Array.isArray(ev.args) ? ev.args : [],
    reason: ev.reason ?? null,
    ts: toMs(ev.ts),

    state: 'pending',        // pending | resolved | stale
    verdict: null,           // allow | deny, once resolved
    human_reason: null,
    ai_reason: null,
    analyzing: false,        // Analyze posted, advice not back yet
    resolvedTs: null,
    gen                      // connection generation, for replay reconcile
  };
}

/**
 * Idempotent insert. The daemon replays the whole pending set on every
 * (re)connect, so the same halt arrives again and again; re-stamping the
 * generation is the point of the replay, overwriting the row is not — that
 * would wipe locally-held state like a pending Analyze.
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
 * Apply a `resolved` frame. The broadcast is the source of truth: it lands
 * whether this tab issued the verdict, another operator did, or a POST from
 * here raced and lost. A resolved for a halt we never saw still records —
 * resolved history is not replayed, so the frame may be all we ever get.
 */
export function applyResolved(halts, ev) {
  let h = halts.find((x) => x.notif_id === ev.notif_id);
  if (!h) {
    h = haltFrom({ ...ev, syscall: ev.syscall ?? '—', args: [] });
    halts.push(h);
  }
  h.state = 'resolved';
  h.verdict = ev.verdict ?? null;
  h.human_reason = ev.human_reason ?? null;
  // ai_reason is null on resolved unless Analyze ran; an advice frame that
  // already arrived is not contradicted by that null.
  h.ai_reason = ev.ai_reason ?? h.ai_reason ?? null;
  h.analyzing = false;
  h.resolvedTs = toMs(ev.ts);
  return halts;
}

/** Apply an `advice` frame. Non-terminal: the halt stays pending. */
export function applyAdvice(halts, ev) {
  const h = halts.find((x) => x.notif_id === ev.notif_id);
  if (!h) return halts;
  h.ai_reason = ev.ai_reason ?? null;
  h.analyzing = false;
  return halts;
}

/**
 * Pending halts left over from a previous connection.
 *
 * The reconnect replay is authoritative: anything still marked pending that
 * the replay did not re-send was resolved while this browser was away, and
 * the `resolved` broadcast for it is gone. Stale rows are marked, not
 * deleted — a frozen process silently vanishing from the list is worse than
 * one labelled as decided elsewhere.
 */
export function stalePending(halts, gen) {
  return halts.filter((h) => h.state === 'pending' && h.gen !== gen);
}

export function pendingCount(halts) {
  let n = 0;
  for (const h of halts) if (h.state === 'pending') n += 1;
  return n;
}

/** One-line rendering of the frozen call. `args` are pre-decoded by the daemon. */
export function describeHalt(h) {
  return `${h.syscall}(${h.args.join(', ')})`;
}

/** Tab label. The command is what an operator recognises, not the session id. */
export function sessionLabel(s) {
  const argv = s?.argv ?? [];
  if (!argv.length) return s?.id ?? 'session';
  const bin = argv[0].split('/').pop();
  return [bin, ...argv.slice(1)].join(' ');
}

export function matchesQuery(h, query) {
  if (!query) return true;
  const q = query.toLowerCase();
  return (
    h.syscall.toLowerCase().includes(q) ||
    h.args.some((a) => String(a).toLowerCase().includes(q)) ||
    String(h.reason ?? '').toLowerCase().includes(q) ||
    String(h.verdict ?? '').includes(q) ||
    String(h.human_reason ?? '').toLowerCase().includes(q) ||
    String(h.ai_reason ?? '').toLowerCase().includes(q) ||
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
