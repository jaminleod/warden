<script>
  import logo from './assets/warden.webp';
  import faviconUrl from './assets/warden_icon.webp';
  import { store, ingest, connect, decide, fetchPreview, escalate, clearView }
    from './lib/stream.svelte.js';
  import { startMock, mockDecide, mockPreview } from './lib/mock.js';
  import {
    collapse, matchesFilter, describe, formatTs, formatDuration,
    FILTERABLE, VERDICTS, explain
  } from './lib/events.js';

  // The favicon is set from JS, not from index.html. Assets referenced in
  // index.html are always emitted as separate files, which would break the
  // single-file @embedFile build; importing it puts it in the JS bundle,
  // which vite-plugin-singlefile inlines as a data URI.
  $effect(() => {
    const link = document.querySelector("link[rel='icon']")
      ?? document.head.appendChild(
           Object.assign(document.createElement('link'), { rel: 'icon' }));
    link.type = 'image/webp';
    link.href = faviconUrl;
  });

  const params = new URLSearchParams(location.search);
  const MOCK = params.has('mock');
  const DEGRADED = params.has('degraded');
  const RENDER_LIMIT = 300;

  // 16x16 stroke icons, drawn inline so the single-file build stays offline.
  // One geometry set, one stroke weight — see .i in app.css.
  const ICONS = {
    halt:     'M6 4v8M10 4v8',
    connect:  'M2 8h8M7 5l3 3-3 3M13 3v10',
    exec:     'M3 5l3 3-3 3M8 12h5',
    open:     'M4 2h5l3 3v9H4zM9 2v3h3',
    read:     'M8 2v7M5 6l3 3 3-3M3 13h10',
    write:    'M8 11V4M5 7l3-3 3 3M3 13h10',
    decision: 'M3 8l3 3 6-6',
    allow:    'M3 8l3 3 6-6',
    deny:     'M4 4l8 8M12 4l-8 8'
  };

  let enabled = $state(new Set(FILTERABLE));
  let query = $state('');
  let follow = $state(true);
  let listEl = $state(null);

  let elapsed = $state(0);
  let busy = $state(false);
  let preview = $state(null);
  let previewOpen = $state(false);
  let escalated = $state(false);

  $effect(() => {
    if (MOCK) {
      store.connection = 'live';
      return startMock(ingest, { degraded: DEGRADED });
    }
    connect();
  });

  $effect(() => {
    const h = store.activeHalt;
    preview = null; previewOpen = false; escalated = false; busy = false;
    if (!h) { elapsed = 0; return; }
    elapsed = Date.now() - h.ts;
    const id = setInterval(() => { elapsed = Date.now() - h.ts; }, 100);
    return () => clearInterval(id);
  });

  const visible = $derived.by(() => {
    const f = store.events.filter((e) => matchesFilter(e, enabled, query));
    return collapse(f).slice(-RENDER_LIMIT);
  });

  const hidden  = $derived(Math.max(0, store.events.length - visible.length));
  const noise   = $derived(Object.values(store.counts).reduce((a, n) => a + n, 0));
  const caps    = $derived(store.session?.capabilities ?? {});
  const policy  = $derived(store.session?.policy ?? null);
  const ended   = $derived(store.events.some((e) => e.type === 'session_end'));
  const halt    = $derived(store.activeHalt);
  const isWrite = $derived(halt?.syscall === 'openat' || halt?.syscall === 'write');

  const debrief = $derived.by(() => {
    const out = [];
    const seenExec = new Set();
    for (const e of store.events) {
      if (e.type === 'decision') {
        const target = out.find((i) => i.ev.detail?.halt_id === e.detail.halt_id);
        if (target) { target.decision = e; continue; }
      }
      const path = e.detail?.path;
      const notable =
        e.type === 'halt' || e.type === 'connect' || e.detail?.sensitive ||
        (e.type === 'exec' && !seenExec.has(path));
      if (!notable) continue;
      if (e.type === 'exec') seenExec.add(path);
      out.push({ ev: e, decision: null, why: explain(e) });
    }
    return out;
  });

  function toggle(t) {
    const next = new Set(enabled);
    next.has(t) ? next.delete(t) : next.add(t);
    enabled = next;
  }

  async function act(action) {
    busy = true;
    if (MOCK) mockDecide(ingest, halt.halt_id, action, halt.ts);
    else await decide(halt.halt_id, action);
    busy = false;
  }

  async function togglePreview() {
    previewOpen = !previewOpen;
    if (previewOpen && !preview) {
      preview = MOCK ? mockPreview() : await fetchPreview(halt.halt_id);
    }
  }

  async function doEscalate() {
    escalated = true;
    if (!MOCK) await escalate(halt.halt_id);
  }

  // Follow-the-tail.
  //
  // The `scroll` event cannot tell a user gesture from our own scrollTop
  // write, so using it to decide whether to keep following makes the handler
  // and the effect race over one ambiguous signal. Instead:
  //
  //   wheel / touch / keys  -> unambiguously the user. Only these release.
  //   scroll                -> only ever RE-ARMS at the bottom, never releases.
  //
  // Because nothing can turn follow off except a deliberate gesture, the
  // one-way latch that broke this is structurally impossible.
  let lastTop = 0;

  $effect(() => {
    visible.length;
    store.events.length;
    if (!follow || !listEl) return;
    listEl.scrollTop = listEl.scrollHeight;
    lastTop = listEl.scrollTop;
  });

  // A halt must not scroll off screen while the human is deciding — but the
  // old fix guarded the follow effect on `store.activeHalt`, which meant a
  // halt (which never times out) disabled following permanently and silently.
  // Instead: release follow once, visibly, and pin the frozen row. The
  // checkbox unticks itself so the user can see why the stream stopped, and
  // re-ticking it resumes normally.
  $effect(() => {
    if (!store.activeHalt) return;
    follow = false;
    queueMicrotask(() => {
      listEl?.querySelector('.row.frozen')?.scrollIntoView({ block: 'nearest' });
    });
  });

  function atBottom() {
    return listEl
      ? listEl.scrollHeight - listEl.scrollTop - listEl.clientHeight < 40
      : true;
  }

  function onScroll() {
    if (!listEl) return;
    lastTop = listEl.scrollTop;
    if (atBottom()) follow = true;   // re-arm only
  }

  function onWheel(e) {
    if (e.deltaY < 0) follow = false;
  }

  function onTouchMove() {
    if (listEl && listEl.scrollTop < lastTop - 2) follow = false;
  }

  function onKeyDown(e) {
    if (['ArrowUp', 'PageUp', 'Home'].includes(e.key)) follow = false;
  }
</script>

{#snippet icon(name)}
  <svg class="i" viewBox="0 0 16 16" aria-hidden="true"><path d={ICONS[name]} /></svg>
{/snippet}

<header class="topbar">
  <div class="bar">
    <img class="logo" src={logo} alt="" />
    <h1 class="wordmark">Warden</h1>
    <span class="spacer"></span>
    <span class="conn" data-state={store.connection}>
      <span class="dot"></span>{store.connection}
    </span>
  </div>
</header>

<main class="column">
  {#if caps.ebpf === false}
    <p class="notice">eBPF unavailable — observation limited to gated syscalls.</p>
  {/if}
  {#if caps.ai === false}
    <p class="notice">AI advisory disabled. Halts still enforce; you decide alone.</p>
  {/if}
  {#if store.dropped > 0}
    <p class="notice warn">{store.dropped} events lost in transit — the session file is authoritative.</p>
  {/if}
  {#if store.suppressed > 0}
    <p class="notice warn">{store.suppressed} events suppressed by backpressure.</p>
  {/if}

  {#if policy}
    <section>
      <h2 class="label">Session</h2>
      <p class="cmd"><span>supervising</span> {store.session.cmd.join(' ')}</p>
      <p class="desc">{policy.description}</p>
      <ul class="facts">
        <li><b>{policy.allow.length}</b> allowed</li>
        <li><b>{policy.deny.length}</b> denied</li>
        <li>everything else <b>halts</b></li>
        {#if store.tainted}
          <li class="taint">tainted by <b>{store.taintSource ?? 'a sensitive read'}</b></li>
        {/if}
      </ul>
    </section>
  {/if}

  <section>
    <h2 class="label">Output</h2>
    <div class="controls">
      <div class="chips">
        {#each FILTERABLE as t}
          <button class="btn" class:is-on={enabled.has(t)} aria-pressed={enabled.has(t)}
                  onclick={() => toggle(t)}>
            {@render icon(t)}{t}
          </button>
        {/each}
      </div>
      <div class="controls-row">
        <input class="search" type="search" placeholder="filter paths, hosts, syscalls…"
               bind:value={query} />
        <label class="follow"><input type="checkbox" bind:checked={follow} />follow</label>
        <button class="btn" onclick={clearView} disabled={!store.events.length}>clear</button>
      </div>
    </div>

    <div class="stream" class:has-rows={visible.length} bind:this={listEl}
         onscroll={onScroll} onwheel={onWheel} ontouchmove={onTouchMove}
         onkeydown={onKeyDown} tabindex="-1">
      {#if !visible.length && store.connection === 'live'}
        <p class="empty">No events match the current filter.</p>
      {/if}
      {#each visible as ev (ev.seq)}
        <div class="row" class:tainted={ev.tainted} class:frozen={ev.seq === halt?.seq}>
          <span class="seq">#{ev.seq}</span>
          <span class="ts">{formatTs(ev.ts)}</span>
          <span class="type">{@render icon(ev.type)}{ev.type}</span>
          <span class="desc">{describe(ev)}</span>
          {#if ev.count > 1}<span class="count">×{ev.count}</span>
          {:else if ev.verdict}
            <span class="v v-{ev.verdict}">{@render icon(ev.verdict)}{ev.verdict}</span>
          {/if}
        </div>
      {/each}
    </div>

    {#if store.events.length}
      <p class="streambar">
        {store.events.length} retained
        {#if hidden}· {hidden} filtered out{/if}
        · {noise.toLocaleString()} routine syscalls counted
      </p>
    {/if}
  </section>

  {#if halt}
    <section aria-live="assertive">
      <div class="decide-head">
        <h2>{@render icon('halt')}Halted — {halt.syscall}</h2>
        <span class="frozen-for">frozen {formatDuration(elapsed)}</span>
      </div>

      <p class="field inline">
        {#each Object.entries(halt.args ?? {}) as [k, v]}
          <span><span class="k">{k}</span><b>{v}</b></span>
        {/each}
      </p>

      <p class="field prose"><span class="k">Why it stopped</span>{halt.reason}</p>

      {#if halt.context?.length}
        <p class="field trail">
          <span class="k">Leading up to this</span>
          {#each halt.context.slice(0, 6) as c, i}
            {#if i}<span class="arrow">→</span>{/if}{c.type} {c.path ?? c.dst ?? ''}
          {/each}
        </p>
      {/if}

      {#if isWrite}
        <div class="inspect">
          <button class="link" onclick={togglePreview}>
            {previewOpen ? 'Hide' : 'Inspect'} write contents
          </button>
          {#if previewOpen && preview}
            <p class="meta">
              {preview.bytes} bytes · secret pattern match:
              {preview.secret_pattern_match ? 'yes' : 'no'}
            </p>
            <pre class="payload">{preview.contents}</pre>
            <p class="note">Read from memory on this machine. Never written to the session file.</p>
            <button class="link danger" disabled={escalated} onclick={doEscalate}>
              {escalated ? 'Sent to AI provider' : 'Send contents to the AI provider'}
            </button>
            <p class="note">Once sent, the contents leave this machine and the provider controls retention.</p>
          {/if}
        </div>
      {/if}

      <div class="ai">
        {#if !halt.ai}
          <p class="pending">Waiting for the AI advisory…</p>
        {:else if halt.ai.status === 'ok'}
          <p class="verdict-line {halt.ai.assessment}">AI assessment — {halt.ai.assessment}</p>
          <p class="reason">{halt.ai.reason}</p>
          <p class="meta">{halt.ai.model} · {halt.ai.latency_ms}ms · advisory only</p>
        {:else}
          <p class="pending">AI {halt.ai.status} — you decide. Enforcement is unaffected.</p>
        {/if}
      </div>

      <div class="actions">
        <button class="btn btn--action deny" disabled={busy} onclick={() => act('deny')}>Deny</button>
        <button class="btn btn--action allow" disabled={busy} onclick={() => act('allow')}>Allow</button>
        <span class="hint">The process stays frozen until you choose. There is no timeout.</span>
      </div>
    </section>
  {/if}

  {#if store.summary || ended}
    <section>
      <h2 class="label">AI summary</h2>
      {#if store.summary}
        <p class="summary">{store.summary}</p>
        <p class="meta">Generated once, at session end. Advisory only — it enforced nothing.</p>
      {:else}
        <p class="summary muted">No AI summary. Enforcement and the record below are unaffected.</p>
      {/if}
    </section>
  {/if}

  <section>
    <h2 class="label">Security record</h2>
    {#if !debrief.length}
      <p class="empty">Nothing security-relevant yet.</p>
    {/if}
    {#each debrief as item (item.ev.seq)}
      <div class="ditem">
        <div class="row">
          <span class="seq">#{item.ev.seq}</span>
          <span class="ts">{formatTs(item.ev.ts)}</span>
          <span class="type">{@render icon(item.ev.type)}{item.ev.type}</span>
          <span class="desc">{describe(item.ev)}</span>
          {#if item.ev.verdict}
            <span class="v v-{item.ev.verdict}">{@render icon(item.ev.verdict)}{item.ev.verdict}</span>
          {/if}
        </div>
        {#if item.why}<p class="dwhy">{item.why}</p>{/if}
        {#if item.decision}
          <p class="dwhy resolved">
            <b>{item.decision.detail.halt_id}</b>
            resolved at #{item.decision.seq} by {item.decision.detail.by} —
            {item.decision.detail.action}
            after {(item.decision.detail.latency_ms / 1000).toFixed(1)}s
          </p>
        {/if}
      </div>
    {/each}
  </section>
</main>
