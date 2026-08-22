// Pure-function tests. No DOM, no Svelte, no server.
//   node test/events.test.mjs
import {
  toMs, haltFrom, upsertHalt, applyResolved, applyAdvice, stalePending,
  pendingCount, describeHalt, sessionLabel, matchesQuery, matchesScope,
  formatDuration
} from '../src/lib/events.js';

let fails = 0;
const eq = (a, b, m) => {
  const A = JSON.stringify(a), B = JSON.stringify(b);
  if (A !== B) { console.log('FAIL', m, A, '!=', B); fails++; }
  else console.log('ok  ', m);
};

const halt = (notif_id, over = {}) => ({
  type: 'halt', session_id: 's_01', notif_id, pid: 4830,
  syscall: 'connect', args: ['fd=7', '203.0.113.9:443'],
  reason: 'outbound network is not expected', ts: 1712345690, ...over
});

/* ---- timestamps: the contract sends unix seconds ---- */
eq(toMs(1712345690), 1712345690000, 'seconds scale to ms');
eq(toMs(1712345690000), 1712345690000, 'ms pass through');
eq(new Date(toMs(1712345690)).getUTCFullYear(), 2024, 'a halt is not from 1970');

/* ---- replay idempotency: notif_id dedups ---- */
{
  const hs = [];
  upsertHalt(hs, halt(90422), 1);
  upsertHalt(hs, halt(90422), 1);
  upsertHalt(hs, halt(90422), 2);
  eq(hs.length, 1, 'replaying the same halt does not duplicate it');
  eq(hs[0].gen, 2, 'replay re-stamps the generation');
}

{
  // Analyze is in flight when the socket drops and the halt is replayed.
  const hs = [];
  upsertHalt(hs, halt(90422), 1);
  hs[0].analyzing = true;
  hs[0].ai_reason = 'looks like exfil';
  upsertHalt(hs, halt(90422), 2);
  eq([hs[0].analyzing, hs[0].ai_reason], [true, 'looks like exfil'],
     'replay does not clobber locally held state');
}

{
  const hs = [];
  upsertHalt(hs, halt(90422), 1);
  hs[0].state = 'stale';
  upsertHalt(hs, halt(90422), 2);
  eq(hs[0].state, 'pending', 'a stale halt seen again is still frozen');
}

/* ---- reconcile against the replay ---- */
{
  const hs = [];
  upsertHalt(hs, halt(1), 1);   // resolved while we were disconnected
  upsertHalt(hs, halt(2), 1);
  upsertHalt(hs, halt(2), 2);   // came back in the replay
  upsertHalt(hs, halt(3), 2);   // new since reconnect
  eq(stalePending(hs, 2).map((h) => h.notif_id), [1],
     'only pending halts the replay omitted are stale');
}

{
  const hs = [];
  upsertHalt(hs, halt(1), 1);
  applyResolved(hs, { notif_id: 1, verdict: 'deny', ts: 1712345695 });
  eq(stalePending(hs, 2).length, 0, 'an already-resolved halt is never stale');
}

/* ---- resolution ---- */
{
  const hs = [];
  upsertHalt(hs, halt(90422), 1);
  applyResolved(hs, {
    notif_id: 90422, verdict: 'deny',
    human_reason: 'exfil to unknown host', ai_reason: null, ts: 1712345695
  });
  const h = hs[0];
  eq([h.state, h.verdict, h.human_reason], ['resolved', 'deny', 'exfil to unknown host'],
     'resolved carries the verdict and the human reason');
  eq(pendingCount(hs), 0, 'a resolved halt is not pending');
}

{
  // Advice landed first; the resolved frame's null must not erase it.
  const hs = [];
  upsertHalt(hs, halt(90422), 1);
  applyAdvice(hs, { notif_id: 90422, ai_reason: 'consistent with exfil' });
  eq([hs[0].state, hs[0].analyzing], ['pending', false],
     'advice is non-terminal: the halt stays frozen');
  applyResolved(hs, { notif_id: 90422, verdict: 'deny', ai_reason: null, ts: 1 });
  eq(hs[0].ai_reason, 'consistent with exfil', 'a null ai_reason does not erase advice');
}

{
  // Resolved history is not replayed, so a resolve can be the first we hear.
  const hs = [];
  applyResolved(hs, { session_id: 's_01', notif_id: 777, verdict: 'allow', ts: 1712345695 });
  eq([hs.length, hs[0].state, hs[0].verdict], [1, 'resolved', 'allow'],
     'a resolve for an unseen halt still records');
}

/* ---- display ---- */
eq(describeHalt(haltFrom(halt(1))), 'connect(fd=7, 203.0.113.9:443)', 'call renders with decoded args');
eq(sessionLabel({ argv: ['/usr/bin/python3', 'build.py'] }), 'python3 build.py', 'tab label uses the basename');
eq(sessionLabel({ id: 's_09', argv: [] }), 's_09', 'a session with no argv falls back to its id');

{
  const h = haltFrom(halt(90422));
  eq(matchesQuery(h, '203.0.113'), true, 'search reaches into decoded args');
  eq(matchesQuery(h, 'outbound'), true, 'search reaches the policy reason');
  eq(matchesQuery(h, 'ptrace'), false, 'unrelated query does not match');
  eq(matchesScope(h, 'pending'), true, 'pending scope keeps a frozen halt');
  eq(matchesScope(h, 'resolved'), false, 'resolved scope drops a frozen halt');
}

eq(formatDuration(400), '400ms', 'sub-second duration');
eq(formatDuration(4200), '4.2s', 'seconds duration');
eq(formatDuration(125000), '2m 5s', 'minutes duration');

console.log(fails ? `\n${fails} FAILED` : '\nall passed');
process.exit(fails ? 1 : 0);
