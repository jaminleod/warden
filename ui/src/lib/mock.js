// Mock driver. Enable with ?mock — runs a two-session demo end to end with no
// daemon, feeding the same ingest path as real SSE events.
//
// This exists so the UI is never blocked on the kernel work. It must stay
// faithful to ../../../protocol: if the mock is more forgiving than the real
// daemon, integration fails late. In particular `time_ms` is unix
// MILLISECONDS, `session` is an integer, and every event is the one flat
// envelope discriminated by `verdict` — not five frame types.
//
// notif_ids are FIXED, not drawn from a counter. A halt is identified by its
// notif_id, so starting the mock twice must look like the daemon's reconnect
// replay — the same halts arriving again, deduped — and not like a second set
// of frozen calls. A counter would mint new ids and manufacture ghosts.

const now = () => Date.now();

const S1 = 1;
const S2 = 2;

/** Advice the mock daemon would return for each halt, keyed by notif_id. */
const ADVICE = {
  90422:
    'The session read /app/.env and is now connecting to a host that appears in ' +
    'no lockfile. That sequence is consistent with credential exfiltration, and ' +
    'the policy states this program opens no sockets.',
  90501:
    'Writing outside the declared build tree. Nothing in the policy covers /etc, ' +
    'and ld.so.preload is loaded into every process that starts afterwards.',
  90502: null
};

/** Cleanup for the mock currently running, if any. */
let live = null;

export function startMock(ingest, { degraded = false } = {}) {
  // A second start replaces the first rather than racing it. Without this a
  // remount (hot reload, a re-run effect) leaves two sets of timers firing.
  if (live) live();

  const timers = [];
  const at = (ms, fn) => timers.push(setTimeout(fn, ms));

  // A continued call. The UI drops these on ingest — they are here so that
  // behaviour is actually exercised rather than assumed.
  at(1200, () => ingest({
    session: S1, notif_id: 90410, time_ms: now(), pid: 4821, nr: 56,
    syscall: 'openat', verdict: 'cont', path: '/app/package.json',
    reason: 'reads only its own tree', ai_reason: null, human_reason: null
  }));

  // Beat 1: the exfil attempt freezes. Until this lands the feed is empty,
  // which is the healthy state.
  //
  // path is null here: connect carries an address, not a path, so there is no
  // path argument for the daemon to resolve.
  at(3500, () => ingest({
    session: S1, notif_id: 90422, time_ms: now(), pid: 4830, nr: 42,
    syscall: 'connect', verdict: 'halt', path: null, path_unread: false,
    reason: 'outbound network is not expected', ai_reason: null, human_reason: null
  }));

  // Beat 2: a second session opens while the first is still frozen, so the two
  // tabs carry independent pending sets. There is no session_started event —
  // a session exists because an event named it.
  //
  // Beat 3: two threads of the same target freeze at once. Concurrently
  // pending halts always carry DIFFERENT pids: seccomp reports the thread id,
  // and a frozen thread cannot issue a second syscall while it is frozen. One
  // pid can appear twice only in sequence, never at once.
  at(6000, () => ingest({
    session: S2, notif_id: 90501, time_ms: now(), pid: 5119, nr: 56,
    syscall: 'openat', verdict: 'halt', path: '/etc/ld.so.preload',
    reason: 'writes are confined to the build tree', ai_reason: null, human_reason: null
  }));

  at(8200, () => ingest({
    session: S2, notif_id: 90502, time_ms: now(), pid: 5124, nr: 221,
    syscall: 'execve', verdict: 'halt', path: '/usr/bin/curl',
    reason: 'only the declared toolchain should exec', ai_reason: null, human_reason: null
  }));

  live = () => { timers.forEach(clearTimeout); live = null; };
  return live;
}

/** Mock POST /decision, including the event every tab converges on. */
export function mockVerdict(ingest, halt, action, reason) {
  ingest({
    session: halt.session,
    notif_id: halt.notif_id,
    time_ms: now(),
    pid: halt.pid,
    nr: halt.nr,
    syscall: halt.syscall,
    verdict: action,
    path: halt.path,
    reason: halt.reason,
    ai_reason: halt.ai_reason ?? null,
    human_reason: (reason ?? '').trim() || null
  });
}

/**
 * Mock POST /analyze. Non-terminal: advice arrives on the stream a beat later
 * and the call stays frozen throughout.
 */
export function mockAnalyze(ingest, halt, { degraded = false } = {}) {
  if (degraded) return;   // advice never returns; the human decides alone
  setTimeout(() => ingest({
    session: halt.session,
    notif_id: halt.notif_id,
    time_ms: now(),
    pid: halt.pid,
    nr: halt.nr,
    syscall: halt.syscall,
    verdict: 'advice',
    path: halt.path,
    reason: halt.reason,
    ai_reason: ADVICE[halt.notif_id]
      ?? 'No prior halt in this session bears on the call. Judge it on the arguments alone.',
    human_reason: null
  }), 1100);
}

/* ------------------------------------------------------------- policy API  */

// A stand-in compiler. It is deliberately strict about the few things it can
// check, because the mock's job is to prove the UI paints backend errors onto
// the right lines — and it can only do that if it produces some.

const SYSCALLS = [
  'execve', 'execveat', 'openat', 'openat2', 'connect', 'socket', 'bind',
  'ptrace', 'mkdirat', 'unlinkat', 'renameat', 'mount', 'chmod', 'fchmodat'
];

const OPS = {
  scalar: ['eq', 'ne', 'lt', 'le', 'gt', 'ge', 'in'],
  fd:     ['eq', 'ne', 'lt', 'le', 'gt', 'ge', 'in'],
  flags:  ['has_all', 'has_any', 'has_none'],
  path:   ['eq', 'prefix', 'glob', 'under', 'not_under']
};

const store = new Map([
  ['frontend', {
    name: 'frontend',
    describe: 'HTTP frontend. Reads its own tree, listens, no outbound network.',
    watchlist: [
      { syscall: 'execve', reason: 'a frontend should not spawn programs' },
      {
        syscall: 'openat', filter: 'allow', reason: 'reads only its own tree',
        rules: [{ args: [{ arg: 1, kind: 'path', op: 'under', value: '/srv/app' }] }]
      },
      { syscall: 'connect', reason: 'no outbound network expected' }
    ]
  }],
  ['log-rotate', {
    name: 'log-rotate',
    describe: 'Rotates logs. Only touches files under /var/log, execs only gzip.',
    watchlist: [
      {
        syscall: 'openat', filter: 'allow', reason: 'log files only',
        rules: [{ args: [
          { arg: 1, kind: 'path', op: 'under', value: '/var/log' },
          { arg: 2, kind: 'flags', op: 'has_any', value: ['O_WRONLY', 'O_APPEND'] }
        ] }]
      },
      { syscall: 'connect', reason: 'no network expected' }
    ]
  }]
]);

/** Everything the real backend refuses, to the extent the mock can tell. */
function compile(doc) {
  const errors = [];
  const add = (path, message) => errors.push({ path, message });

  if (typeof doc?.describe !== 'string' || !doc.describe.trim()) {
    add('describe', 'describe is required and must be non-empty');
  }
  if (!Array.isArray(doc?.watchlist) || !doc.watchlist.length) {
    add('watchlist', 'watchlist is required and must be non-empty');
    return { errors };
  }

  const seen = new Map();
  doc.watchlist.forEach((e, i) => {
    const at = `watchlist[${i}]`;

    if (typeof e?.syscall !== 'string' || !e.syscall) {
      add(`${at}.syscall`, 'syscall is required');
    } else if (!SYSCALLS.includes(e.syscall)) {
      const near = SYSCALLS.find((s) => s.startsWith(e.syscall.slice(0, 3)));
      add(`${at}.syscall`,
        `unknown syscall '${e.syscall}'${near ? ` — did you mean '${near}'?` : ''}`);
    } else if (seen.has(e.syscall)) {
      add(`${at}.syscall`,
        `duplicate entry for '${e.syscall}', already at watchlist[${seen.get(e.syscall)}]`);
    } else {
      seen.set(e.syscall, i);
    }

    if (e?.filter !== undefined && e.filter !== 'allow' && e.filter !== 'deny') {
      add(`${at}.filter`, `filter must be 'allow' or 'deny', got '${e.filter}'`);
    }
    // deny with no rules never matches, so it could never halt.
    if (e?.filter === 'deny' && !(e.rules ?? []).length) {
      add(`${at}.rules`, "filter 'deny' with no rules can never halt");
    }

    (e?.rules ?? []).forEach((r, j) => {
      const rAt = `${at}.rules[${j}]`;
      if (!Array.isArray(r?.args) || !r.args.length) {
        add(`${rAt}.args`, 'a rule with no predicates would match every call');
        return;
      }
      r.args.forEach((p, k) => {
        const pAt = `${rAt}.args[${k}]`;
        if (!Number.isInteger(p?.arg) || p.arg < 0 || p.arg > 5) {
          add(`${pAt}.arg`, 'arg must be an integer 0-5');
        }
        if (!OPS[p?.kind]) {
          add(`${pAt}.kind`, `kind must be scalar, flags, path or fd, got '${p?.kind}'`);
          return;
        }
        if (!OPS[p.kind].includes(p?.op)) {
          add(`${pAt}.op`, `op '${p?.op}' not valid for kind '${p.kind}'`);
        }
        if (p.kind === 'path' && (p.op === 'under' || p.op === 'not_under')
            && typeof p.value === 'string' && !p.value.startsWith('/')) {
          add(`${pAt}.value`, `'${p.op}' takes an absolute path`);
        }
      });
    });
  });

  return { errors, watched: [...seen.keys()] };
}

const reply = (status, payload) => ({
  ok: status >= 200 && status < 300,
  status,
  json: async () => payload
});

/**
 * Stands in for fetch against /api/policies. Same status codes and body shapes
 * as the protocol, including the 409s — those are the cases most likely to be
 * got wrong, so the mock has to be able to produce them.
 */
export async function mockPolicyFetch(path, init = {}) {
  const method = (init.method ?? 'GET').toUpperCase();
  const rest = path.replace(/^\/api\/policies\/?/, '');
  const name = rest ? decodeURIComponent(rest) : null;
  const body = init.body ? JSON.parse(init.body) : null;

  await new Promise((r) => setTimeout(r, 180));   // a visible round trip

  if (method === 'GET' && !name) {
    return reply(200, [...store.values()].map((p) => {
      const { watched } = compile(p);
      return { name: p.name, status: 'ok', watched_syscalls: watched };
    }));
  }

  if (method === 'GET') {
    const p = store.get(name);
    return p ? reply(200, p) : reply(404, { status: 'error', errors: [{ message: 'not found' }] });
  }

  if (method === 'DELETE') {
    if (!store.has(name)) return reply(404, { status: 'error', errors: [{ message: 'not found' }] });
    // 'frontend' is pinned as the policy of a running session, so the 409 path
    // is reachable in the demo.
    if (name === 'frontend') {
      return reply(409, { status: 'error',
        errors: [{ path: 'name', message: "session 1 is running under 'frontend'" }] });
    }
    store.delete(name);
    return reply(200, { status: 'ok' });
  }

  if (method === 'POST' || method === 'PUT') {
    const target = method === 'PUT' ? name : body?.name;

    if (method === 'PUT' && !store.has(name)) {
      return reply(404, { status: 'error', errors: [{ message: 'not found' }] });
    }
    if (method === 'POST') {
      if (typeof target !== 'string' || !/^[a-z0-9-]+$/.test(target)) {
        return reply(400, { status: 'error', errors: [
          { path: 'name', message: 'name is required and must match [a-z0-9-]' }] });
      }
      if (!body?.dry_run && store.has(target)) {
        return reply(409, { status: 'error', errors: [
          { path: 'name', message: `policy '${target}' already exists` }] });
      }
    }

    const { describe, watchlist } = body ?? {};
    const { errors, watched } = compile({ describe, watchlist });
    if (errors.length) return reply(400, { name: target, status: 'error', errors });

    if (!body?.dry_run) {
      store.set(target, { name: target, describe, watchlist });
    }
    return reply(200, {
      name: target, status: 'ok',
      watched_syscalls: watched,
      // Roughly what the assembler emits: a load, a compare and a jump per
      // watched call, around a common prologue and the two return paths.
      filter_instructions: 5 + watched.length * 2
    });
  }

  return reply(405, { status: 'error', errors: [{ message: 'method not allowed' }] });
}
