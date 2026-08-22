// Policy authoring state + the /api/policies calls behind it.
//
// The division of labour is fixed by the protocol and it is not negotiable:
// the backend validates, compiles to cBPF, and persists; the UI checks that
// the payload is valid JSON and renders whatever errors come back. One
// implementation of the rules, no drift. So there is no syscall table here,
// no op/kind matrix, and no shape checking of any kind — a policy this UI
// thinks is wrong still goes to the daemon, because the daemon is right.

import { locateErrors } from './jsonpath.js';

/** Body of a new policy. `name` lives in its own field, not in the JSON. */
const TEMPLATE = `{
  "describe": "",
  "watchlist": [
    { "syscall": "execve", "reason": "" }
  ]
}`;

export const policies = $state({
  open: false,

  list: [],             // [{name, status, watched_syscalls?, errors?}]
  loading: false,
  listError: null,

  // editor
  name: '',
  body: '',
  original: null,       // name as loaded; null means this is a new policy
  dirty: false,

  // last response
  status: null,         // 'ok' | 'error' | null
  errors: [],           // [{path, message, line}]
  summary: null,        // {watched_syscalls, filter_instructions}
  notice: null,
  busy: false
});

/**
 * Swappable transport, so ?mock drives the same state machine without a
 * daemon. Signature matches fetch.
 */
let transport = (...args) => fetch(...args);
export function setPolicyTransport(fn) { transport = fn; }

async function call(path, init) {
  try {
    const res = await transport(path, init);
    const payload = await res.json().catch(() => ({}));
    return { ok: res.ok, status: res.status, payload };
  } catch {
    return { ok: false, status: 0, payload: { errors: [{ message: 'daemon unreachable' }] } };
  }
}

const json = (body) => ({
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify(body)
});

/* -------------------------------------------------------------------- list */

export async function refreshList() {
  policies.loading = true;
  policies.listError = null;
  const { ok, payload } = await call('/api/policies');
  policies.loading = false;
  if (!ok) { policies.listError = 'could not read policies'; return; }
  policies.list = Array.isArray(payload) ? payload : [];
}

export function openPolicies() {
  policies.open = true;
  if (!policies.body) newPolicy();
  refreshList();
}

export function closePolicies() {
  policies.open = false;
}

/* ------------------------------------------------------------------ editor */

function clearResult() {
  policies.status = null;
  policies.errors = [];
  policies.summary = null;
  policies.notice = null;
}

export function newPolicy() {
  policies.name = '';
  policies.body = TEMPLATE;
  policies.original = null;
  policies.dirty = false;
  clearResult();
}

/** Load a stored policy back into the editor. */
export async function editPolicy(name) {
  clearResult();
  policies.busy = true;
  const { ok, payload } = await call(`/api/policies/${encodeURIComponent(name)}`);
  policies.busy = false;
  if (!ok) {
    policies.status = 'error';
    policies.errors = [{ path: '', message: `could not load '${name}'`, line: null }];
    return;
  }
  // The stored document carries its own name; the editor keeps that in a
  // separate field, so it comes out of the body rather than being shown twice.
  const { name: stored, ...doc } = payload ?? {};
  policies.name = stored ?? name;
  policies.original = stored ?? name;
  policies.body = JSON.stringify(doc, null, 2);
  policies.dirty = false;
}

/**
 * The one client-side check the protocol allows. A parse failure never reaches
 * the daemon, because there is nothing to send.
 */
function parseBody() {
  try {
    const value = JSON.parse(policies.body);
    return { ok: true, value };
  } catch (e) {
    // V8 reports "... at position N"; turning that into a line puts the marker
    // in the gutter where every other error appears.
    const at = /position (\d+)/.exec(e.message);
    let line = null;
    if (at) {
      line = 1;
      for (let k = 0; k < Number(at[1]) && k < policies.body.length; k++) {
        if (policies.body[k] === '\n') line += 1;
      }
    }
    policies.status = 'error';
    policies.errors = [{ path: '', message: e.message, line }];
    return { ok: false };
  }
}

/** Apply a backend response to the editor's result state. */
function absorb(status, payload) {
  if (payload?.status === 'ok') {
    policies.status = 'ok';
    policies.errors = [];
    policies.summary = {
      watched_syscalls: payload.watched_syscalls ?? [],
      filter_instructions: payload.filter_instructions ?? null
    };
    return true;
  }
  policies.status = 'error';
  policies.summary = null;
  const errs = Array.isArray(payload?.errors) && payload.errors.length
    ? payload.errors
    : [{ message: `request failed (http ${status})` }];
  policies.errors = locateErrors(errs, policies.body);
  return false;
}

/**
 * Compile without storing. dry_run for an existing policy goes through PUT
 * rather than POST: POST treats an existing name as a 409 conflict, and the
 * protocol does not say dry_run exempts it, so the route that has no conflict
 * rule is the safe one.
 */
export async function checkPolicy() {
  clearResult();
  const parsed = parseBody();
  if (!parsed.ok) return false;

  policies.busy = true;
  const existing = policies.original && policies.name === policies.original;
  const { status, payload } = existing
    ? await call(`/api/policies/${encodeURIComponent(policies.original)}`,
        { ...json({ ...parsed.value, dry_run: true }), method: 'PUT' })
    : await call('/api/policies',
        json({ name: policies.name, ...parsed.value, dry_run: true }));
  policies.busy = false;

  const ok = absorb(status, payload);
  if (ok) policies.notice = 'compiles — nothing stored';
  return ok;
}

/**
 * Compile, store, persist. A rename is a create: the policy is addressed by
 * name, so changing it cannot be an overwrite of something else.
 */
export async function savePolicy() {
  clearResult();
  const parsed = parseBody();
  if (!parsed.ok) return false;

  policies.busy = true;
  const overwrite = policies.original && policies.name === policies.original;
  const { status, payload } = overwrite
    ? await call(`/api/policies/${encodeURIComponent(policies.original)}`,
        { ...json(parsed.value), method: 'PUT' })
    : await call('/api/policies',
        json({ name: policies.name, ...parsed.value }));
  policies.busy = false;

  if (!absorb(status, payload)) return false;

  // A live run's filter is baked in at exec and immutable, so an overwrite
  // cannot reach the session already using it.
  policies.notice = overwrite ? 'saved — applies to new runs' : 'saved';
  policies.original = policies.name;
  policies.dirty = false;
  refreshList();
  return true;
}

export async function removePolicy(name) {
  clearResult();
  policies.busy = true;
  const { ok, status, payload } = await call(
    `/api/policies/${encodeURIComponent(name)}`, { method: 'DELETE' });
  policies.busy = false;

  if (!ok) {
    policies.status = 'error';
    const errs = Array.isArray(payload?.errors) && payload.errors.length
      ? payload.errors
      : [{ message: status === 409
            ? 'a running session is using this policy'
            : `could not delete (http ${status})` }];
    policies.errors = locateErrors(errs, policies.body);
    return false;
  }

  // newPolicy() clears the result state, so the notice is set after it.
  if (policies.original === name) newPolicy();
  policies.notice = `deleted '${name}'`;
  refreshList();
  return true;
}
