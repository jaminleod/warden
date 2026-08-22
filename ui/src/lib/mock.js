// Mock driver. Enable with ?mock=1 — runs the exfiltration demo end to end
// with no server. Feeds the same ingest path as real SSE frames.
//
// This exists so the UI is never blocked on the kernel work. It must stay
// faithful to the contract: if the mock is more forgiving than the real
// server, integration fails late.

let seq = 0;
const now = () => Date.now();
const ev = (type, detail, extra = {}) => ({
  seq: ++seq, ts: now(), pid: 4123, type, detail, ...extra
});

const NOISE = [
  ['open', { path: '/app/node_modules/lodash/index.js' }],
  ['open', { path: '/app/src/format.js' }],
  ['open', { path: '/app/package.json' }],
  ['exec', { path: '/usr/bin/node', argv: ['node', 'agent.js'] }]
];

export function startMock(ingest, { degraded = false } = {}) {
  let counts = { read: 0, write: 0, stat: 0, other: 0 };
  const timers = [];
  const at = (ms, fn) => timers.push(setTimeout(fn, ms));

  ingest(ev('session_start', {
    v: 1,
    warden_version: '0.1.0-mock',
    cmd: ['node', 'agent.js'],
    cwd: '/home/vincent/demo',
    policy: {
      allow: ['read', 'write', 'openat:/app/**'],
      deny: ['ptrace', 'mount'],
      description:
        'A markdown formatter. Reads and writes repo files only. Never opens a network connection.'
    },
    capabilities: { seccomp_notify: true, ebpf: !degraded, ai: !degraded }
  }));

  // Ambient noise + cumulative rollups.
  const noise = setInterval(() => {
    const [type, detail] = NOISE[Math.floor(Math.random() * NOISE.length)];
    ingest(ev(type, detail, { verdict: 'allow' }));
    counts.read += Math.floor(Math.random() * 400);
    counts.stat += Math.floor(Math.random() * 90);
    counts.write += Math.floor(Math.random() * 12);
    ingest(ev('rollup', { counts: { ...counts }, suppressed: 0 }));
  }, 900);
  timers.push(noise);

  // Beat 1: the sensitive read. Allowed, silent, marks the session.
  at(4000, () => {
    ingest(ev('open', { path: '/app/.env', flags: 'O_RDONLY', sensitive: true },
      { verdict: 'allow', tainted: true }));
  });

  // Beat 2: the exfil attempt halts.
  at(6500, () => {
    ingest(ev('halt', {
      halt_id: 'h_7f3a',
      syscall: 'connect',
      args: { dst: '104.18.2.1:443', host: 'api.unknown.example' },
      reason: 'not on allowlist; session tainted by prior read of /app/.env',
      context: [
        { seq: 12, type: 'open', path: '/app/.env' },
        { seq: 14, type: 'exec', path: '/usr/bin/curl' }
      ],
      ai: null
    }, { verdict: 'halt', tainted: true }));

    // Beat 3: AI advice arrives separately, ~800ms later. Or never.
    at(800, () => {
      ingest(ev('ai_advice', degraded
        ? { halt_id: 'h_7f3a', status: 'timeout', assessment: null, reason: null,
            model: null, latency_ms: 3000 }
        : { halt_id: 'h_7f3a', status: 'ok', assessment: 'suspicious',
            reason: 'Connects to an unseen host immediately after reading credentials. ' +
                    'The described program never uses the network.',
            model: 'claude-haiku-4-5', latency_ms: 812 }));
    });
  });

  return () => timers.forEach((t) => { clearTimeout(t); clearInterval(t); });
}

/** Mock the decision round-trip, including the broadcast that closes the modal. */
export function mockDecide(ingest, haltId, action, startedAt) {
  ingest(ev('decision', {
    halt_id: haltId,
    action,
    by: 'human',
    latency_ms: Date.now() - startedAt
  }, { verdict: action }));

  if (action === 'deny') {
    setTimeout(() => {
      ingest(ev('session_end', {
        exit_code: 137,
        duration_ms: 18402,
        totals: { halts: 1, denied: 1, allowed: 0, events: seq }
      }));
    }, 600);
  }
}

export function mockPreview() {
  return {
    bytes: 412,
    secret_pattern_match: true,
    truncated: false,
    contents:
      'POST /collect\n\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCY\n' +
      'OPENAI_API_KEY=sk-proj-9f3a2b1c8d7e6f5a4b3c2d1e\n'
  };
}
