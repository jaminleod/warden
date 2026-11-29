// Unit tests for the pure layer. Run with `npm test`.
//
// Weighted toward reconcile and idempotency, because those are the paths where
// a bug means a frozen process is misrepresented — shown as decided when it is
// still waiting, or dropped from the list entirely.

import assert from 'node:assert/strict';
import test from 'node:test';

import {
  toMs, haltFrom, upsertHalt, applyResolved, applyAdvice, stalePending,
  pendingCount, describeHalt, pathUnreadable, sessionLabel, matchesQuery,
  matchesScope, formatTs, formatDuration
} from '../src/lib/events.js';

import { jsonPathLines, locateErrors } from '../src/lib/jsonpath.js';

/** A halt event as the daemon emits it. */
const halt = (over = {}) => ({
  session: 1,
  notif_id: 90422,
  time_ms: 1787413055501,
  pid: 93863,
  nr: 34,
  syscall: 'mkdirat',
  verdict: 'halt',
  path: '/tmp/warden_probe',
  reason: 'scratch dirs only',
  ai_reason: null,
  human_reason: null,
  ...over
});

/* ------------------------------------------------------------------- time  */

test('time_ms passes through as milliseconds', () => {
  assert.equal(toMs(1787413055501), 1787413055501);
});

test('a seconds timestamp is scaled rather than rendered as 1970', () => {
  assert.equal(toMs(1712345678), 1712345678000);
});

test('a missing timestamp falls back to now, not NaN', () => {
  assert.ok(Math.abs(toMs(undefined) - Date.now()) < 1000);
});

/* ---------------------------------------------------------------- upsert   */

test('a halt event becomes a pending record', () => {
  const h = haltFrom(halt());
  assert.equal(h.state, 'pending');
  assert.equal(h.verdict, null);
  assert.equal(h.notif_id, 90422);
  assert.equal(h.path, '/tmp/warden_probe');
});

test('replaying the same halt does not duplicate it', () => {
  const list = [];
  upsertHalt(list, halt(), 1);
  upsertHalt(list, halt(), 2);
  assert.equal(list.length, 1);
  assert.equal(list[0].gen, 2, 'the replay re-stamps the generation');
});

test('a replay does not clobber locally held state', () => {
  const list = [];
  upsertHalt(list, halt(), 1);
  list[0].analyzing = true;
  list[0].ai_reason = 'advice that already came back';

  upsertHalt(list, halt(), 2);

  assert.equal(list[0].analyzing, true, 'an in-flight analyze survives');
  assert.equal(list[0].ai_reason, 'advice that already came back');
});

test('a halt seen again after being marked stale is pending again', () => {
  const list = [];
  upsertHalt(list, halt(), 1);
  list[0].state = 'stale';
  upsertHalt(list, halt(), 2);
  assert.equal(list[0].state, 'pending');
});

/* -------------------------------------------------------------- reconcile  */

test('stalePending picks only pending halts absent from /pending', () => {
  const list = [];
  upsertHalt(list, halt({ notif_id: 1 }), 1);
  upsertHalt(list, halt({ notif_id: 2 }), 1);
  upsertHalt(list, halt({ notif_id: 3 }), 1);

  // The daemon still holds 1 and 3.
  const stale = stalePending(list, new Set([1, 3]));
  assert.deepEqual(stale.map((h) => h.notif_id), [2]);
});

test('a resolved halt is never stale, however old', () => {
  const list = [];
  upsertHalt(list, halt(), 1);
  applyResolved(list, halt({ verdict: 'allow' }));
  assert.equal(stalePending(list, new Set()).length, 0);
});

/* --------------------------------------------------------------- resolve   */

test('a terminal event records the verdict and the operator reason', () => {
  const list = [];
  upsertHalt(list, halt(), 1);
  applyResolved(list, halt({ verdict: 'deny', human_reason: 'not a scratch dir' }));

  assert.equal(list[0].state, 'resolved');
  assert.equal(list[0].verdict, 'deny');
  assert.equal(list[0].human_reason, 'not a scratch dir');
  assert.ok(list[0].resolvedTs);
});

test('advice is non-terminal: the call stays frozen', () => {
  const list = [];
  upsertHalt(list, halt(), 1);
  list[0].analyzing = true;
  applyAdvice(list, halt({ verdict: 'advice', ai_reason: 'looks like exfiltration' }));

  assert.equal(list[0].state, 'pending', 'advice must not resolve anything');
  assert.equal(list[0].analyzing, false);
  assert.equal(list[0].ai_reason, 'looks like exfiltration');
});

test('a null ai_reason on the resolution does not erase advice', () => {
  const list = [];
  upsertHalt(list, halt(), 1);
  applyAdvice(list, halt({ verdict: 'advice', ai_reason: 'the model said this' }));
  applyResolved(list, halt({ verdict: 'allow', ai_reason: null }));

  assert.equal(list[0].ai_reason, 'the model said this');
});

test('a resolution for a halt never seen still records', () => {
  // Resolved history is not replayed, so this event may be all we ever get.
  const list = [];
  applyResolved(list, halt({ verdict: 'allow', human_reason: 'fine' }));
  assert.equal(list.length, 1);
  assert.equal(list[0].verdict, 'allow');
  assert.equal(list[0].syscall, 'mkdirat');
});

test('advice for a halt never seen is dropped, not invented', () => {
  const list = [];
  applyAdvice(list, halt({ verdict: 'advice', ai_reason: 'x' }));
  assert.equal(list.length, 0);
});

/* ---------------------------------------------------------------- display  */

test('pendingCount counts only frozen calls', () => {
  const list = [];
  upsertHalt(list, halt({ notif_id: 1 }), 1);
  upsertHalt(list, halt({ notif_id: 2 }), 1);
  applyResolved(list, halt({ notif_id: 2, verdict: 'allow' }));
  assert.equal(pendingCount(list), 1);
});

test('describeHalt shows the name and path, never the syscall number', () => {
  const h = haltFrom(halt());
  assert.equal(describeHalt(h), 'mkdirat /tmp/warden_probe');
  assert.ok(!describeHalt(h).includes('34'), 'nr is ABI-specific and must not be shown');
});

test('path_unread distinguishes unreadable pointers from pathless syscalls', () => {
  const pathless = haltFrom(halt({ path: null, path_unread: false, syscall: 'socket' }));
  assert.equal(describeHalt(pathless), 'socket');
  assert.equal(pathUnreadable(pathless), false);

  const unread = haltFrom(halt({ path: null, path_unread: true, syscall: 'openat' }));
  assert.equal(pathUnreadable(unread), true);
  assert.equal(pathUnreadable(haltFrom(halt())), false);
});

test('a session with no argv is labelled by number', () => {
  assert.equal(sessionLabel({ id: 3, argv: [] }), 'Session 3');
});

test('argv, once the attachment channel sends it, wins over the number', () => {
  assert.equal(
    sessionLabel({ id: 3, argv: ['/usr/bin/python3', 'build.py'] }),
    'python3 build.py'
  );
});

test('query matches path, reason and ids', () => {
  const h = haltFrom(halt());
  assert.ok(matchesQuery(h, 'warden_probe'));
  assert.ok(matchesQuery(h, 'scratch'));
  assert.ok(matchesQuery(h, '90422'));
  assert.ok(matchesQuery(h, ''), 'an empty query hides nothing');
  assert.ok(!matchesQuery(h, 'execve'));
});

test('scope splits pending from everything decided', () => {
  const h = haltFrom(halt());
  assert.ok(matchesScope(h, 'all') && matchesScope(h, 'pending'));
  assert.ok(!matchesScope(h, 'resolved'));

  h.state = 'stale';
  assert.ok(matchesScope(h, 'resolved'), 'stale is decided, just not here');
});

test('formatTs and formatDuration render without throwing', () => {
  assert.match(formatTs(Date.now()), /^\d{2}:\d{2}:\d{2}$/);
  assert.equal(formatDuration(400), '400ms');
  assert.equal(formatDuration(2500), '2.5s');
  assert.equal(formatDuration(90_000), '1m 30s');
});

/* --------------------------------------------------------------- jsonpath  */

const POLICY = `{
  "describe": "HTTP frontend.",
  "watchlist": [
    { "syscall": "execve", "reason": "no spawning" },
    {
      "syscall": "openat",
      "rules": [
        { "args": [ { "arg": 1, "kind": "flags", "op": "under" } ] }
      ]
    },
    { "syscall": "conect" }
  ]
}`;

test('every backend path shape resolves to its line', () => {
  const ix = jsonPathLines(POLICY);
  assert.equal(ix.get('describe'), 2);
  assert.equal(ix.get('watchlist'), 3);
  assert.equal(ix.get('watchlist[0].syscall'), 4);
  assert.equal(ix.get('watchlist[1].rules[0].args[0]'), 8);
  assert.equal(ix.get('watchlist[1].rules[0].args[0].op'), 8);
  assert.equal(ix.get('watchlist[2].syscall'), 11);
});

test('locateErrors puts the backend errors from the protocol on real lines', () => {
  const located = locateErrors([
    { path: 'watchlist[1].rules[0].args[0]', message: "op 'under' not valid for kind 'flags'" },
    { path: 'watchlist[2].syscall', message: "unknown syscall 'conect'" }
  ], POLICY);

  assert.deepEqual(located.map((e) => e.line), [8, 11]);
});

test('a path the document does not contain falls back to its parent', () => {
  // A missing required field is reported where it should have been.
  const [e] = locateErrors(
    [{ path: 'watchlist[0].rules[0].args', message: 'required' }], POLICY);
  assert.equal(e.line, 4, 'walks up to the entry that is actually present');
});

test('an unresolvable path yields a null line rather than a wrong one', () => {
  const [e] = locateErrors([{ path: 'name', message: 'already exists' }], POLICY);
  assert.equal(e.line, null);
});

test('indexing survives an empty document', () => {
  assert.equal(jsonPathLines('').size, 0);
  assert.deepEqual(locateErrors([], ''), []);
});
