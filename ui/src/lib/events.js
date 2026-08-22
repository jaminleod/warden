// Pure functions over events. No state, no DOM, no Svelte.
// Kept plain .js (not .svelte.js) so it is trivially unit-testable.

/** Types that must never be collapsed or hidden. */
export const SECURITY_TYPES = new Set(['halt', 'connect', 'exec', 'decision']);

/** Types the user can toggle in the filter bar. */
export const FILTERABLE = ['halt', 'connect', 'exec', 'open', 'read', 'write', 'decision'];

/**
 * The salient argument for an event — the thing that makes two events
 * meaningfully different. Collapsing keys on type + this value, so
 * `openat /app/.env` never hides inside a bucket of harmless reads.
 */
export function salient(ev) {
  const d = ev.detail ?? {};
  switch (ev.type) {
    case 'open': return d.path ?? '';
    case 'read': return d.path ?? `fd ${d.fd ?? '?'}`;
    case 'write': return d.path ?? `fd ${d.fd ?? '?'}`;
    case 'exec': return d.path ?? '';
    case 'connect': return d.host ?? d.dst ?? '';
    case 'halt': return d.syscall ?? '';
    case 'decision': return d.halt_id ?? '';
    default: return '';
  }
}

export function collapseKey(ev) {
  return `${ev.type}\u0000${salient(ev)}`;
}

/**
 * Merge runs of identical adjacent events into one row with a count.
 * Security-relevant types are never merged, even when repeated: three
 * connects to three hosts stay three rows.
 *
 * Only merges ADJACENT events, so ordering is preserved and the output
 * is a pure function of the input slice.
 */
export function collapse(events) {
  const out = [];
  for (const ev of events) {
    const prev = out[out.length - 1];
    const mergeable =
      prev &&
      !SECURITY_TYPES.has(ev.type) &&
      !SECURITY_TYPES.has(prev.type) &&
      collapseKey(prev) === collapseKey(ev);

    if (mergeable) {
      prev.count += 1;
      prev.lastSeq = ev.seq;
      prev.ts = ev.ts;
    } else {
      out.push({ ...ev, count: 1, lastSeq: ev.seq });
    }
  }
  return out;
}

/** @param {Set<string>} enabled type names currently checked */
export function matchesFilter(ev, enabled, query) {
  if (enabled.size && !enabled.has(ev.type)) return false;
  if (!query) return true;
  const q = query.toLowerCase();
  return (
    ev.type.includes(q) ||
    String(salient(ev)).toLowerCase().includes(q) ||
    String(ev.verdict ?? '').includes(q)
  );
}

/**
 * Detect dropped events. seq is contiguous from 1, so any jump means the
 * stream lost data and the UI is no longer showing a complete picture.
 */
export function seqGap(prevSeq, ev) {
  if (prevSeq === null) return 0;
  return ev.seq > prevSeq + 1 ? ev.seq - prevSeq - 1 : 0;
}

export function formatTs(ms) {
  const d = new Date(ms);
  return (
    String(d.getHours()).padStart(2, '0') + ':' +
    String(d.getMinutes()).padStart(2, '0') + ':' +
    String(d.getSeconds()).padStart(2, '0') + '.' +
    String(d.getMilliseconds()).padStart(3, '0')
  );
}

export function formatDuration(ms) {
  if (ms < 1000) return `${ms}ms`;
  const s = ms / 1000;
  if (s < 60) return `${s.toFixed(1)}s`;
  return `${Math.floor(s / 60)}m ${Math.round(s % 60)}s`;
}

/** Human-readable one-liner for a row. */
export function describe(ev) {
  const d = ev.detail ?? {};
  switch (ev.type) {
    case 'session_start': return `started ${(d.cmd ?? []).join(' ')}`;
    case 'session_end': return `exited ${d.exit_code}`;
    case 'exec': return d.path ?? '';
    case 'open': return d.path ?? '';
    case 'read': return d.path ?? `fd ${d.fd ?? '?'}`;
    case 'write': return d.path ?? `fd ${d.fd ?? '?'}${d.bytes ? ` · ${d.bytes}B` : ''}`;
    case 'connect': return d.host ? `${d.host} (${d.dst})` : (d.dst ?? '');
    case 'halt': return `${d.syscall} — ${d.reason ?? 'unruled'}`;
    case 'decision': return `${d.action} by ${d.by}`;
    case 'ai_advice': return d.status === 'ok' ? d.reason : `AI ${d.status}`;
    case 'rollup': return '';
    default: return '';
  }
}

export const VERDICTS = {
  allow: { glyph: '✓', label: 'allow' },
  deny: { glyph: '✕', label: 'deny' },
  halt: { glyph: '⏸', label: 'halt' }
};

/** Plain-English "why" line for the debrief, one per security event. */
export function explain(e) {
  const d = e.detail ?? {};
  switch (e.type) {
    case 'halt':
      return `Stopped in the kernel. ${d.reason ?? ''}`.trim();
    case 'decision':
      return `Resolved by ${d.by} after ${(d.latency_ms / 1000).toFixed(1)}s \u2014 ${d.action}.`;
    case 'connect':
      return e.verdict === 'deny'
        ? 'Outbound connection refused; the syscall returned an error.'
        : 'Outbound connection permitted by policy.';
    case 'exec':
      return 'Spawned a new program under the same supervision.';
    default:
      return d.sensitive
        ? 'Matched a sensitive path. Allowed, and marked the session tainted.'
        : '';
  }
}
