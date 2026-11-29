<script>
  import logo from './assets/warden.webp';
  import faviconUrl from './assets/warden_icon.webp';
  import Policies from './Policies.svelte';
  import {
    store, ingest, connect, sendVerdict, requestAnalyze, selectSession
  } from './lib/stream.svelte.js';
  import { policies, openPolicies, setPolicyTransport } from './lib/policies.svelte.js';
  import { startMock, mockVerdict, mockAnalyze, mockPolicyFetch } from './lib/mock.js';
  import {
    describeHalt, pathUnreadable, sessionLabel, matchesQuery,
    pendingCount, formatTs, formatDuration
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

  // 16x16 stroke icons, drawn inline so the single-file build stays offline.
  // One geometry set, one stroke weight — see .i in app.css.
  const ICONS = {
    halt:    'M6 4v8M10 4v8',
    allow:   'M3 8l3 3 6-6',
    deny:    'M4 4l8 8M12 4l-8 8',
    close:   'M4 4l8 8M12 4l-8 8',
    stale:   'M3 8h10',
    analyze: 'M8 2.5l1.4 3.6L13 7.5l-3.6 1.4L8 12.5 6.6 8.9 3 7.5l3.6-1.4z',
    panel:   'M2.5 3h11v10h-11zM6.5 3v10',
    policy:  'M4 2h5l3 3v9H4zM9 2v3h3M6 8h4M6 11h4'
  };

  const SIDEBAR_MIN = 160;
  const SIDEBAR_MAX = 460;

  let query = $state('');
  let sidebarOpen = $state(true);
  let sidebarW = $state(248);

  // Which halt the dock is showing. Held by notif_id rather than by index,
  // because the list reorders as halts resolve underneath it. Any halt can be
  // selected, resolved ones included — the dock is also the detail view.
  let selectedId = $state(null);
  let note = $state('');
  let noteEl = $state(null);
  let busy = $state(false);
  let elapsed = $state(0);

  $effect(() => {
    if (MOCK) {
      store.connection = 'live';
      setPolicyTransport(mockPolicyFetch);
      return startMock(ingest, { degraded: DEGRADED });
    }
    connect();
  });

  const session = $derived(store.sessions.find((s) => s.id === store.activeId) ?? null);
  const halts   = $derived(session?.halts ?? []);
  const pending = $derived(halts.filter((h) => h.state === 'pending'));

  const visible = $derived(
    halts
      .filter((h) => matchesQuery(h, query))
      .slice()
      .reverse()          // newest first: a frozen process is the live concern
  );

  const hidden = $derived(halts.length - visible.length);

  /**
   * The bottom strip. A failed action outranks a lost connection, because the
   * operator just did that and is waiting on it. Neither is a toast: both
   * describe a state that is still true, so it stays until it is not.
   */
  const banner = $derived.by(() => {
    if (store.error) {
      return { tone: 'bad', msg: store.error, hint: 'the call is still frozen' };
    }
    if (store.connection === 'retrying') {
      return {
        tone: 'warn',
        msg: 'No connection to the daemon — retrying.',
        hint: 'halts raised while it is down are replayed on reconnect'
      };
    }
    if (store.connection === 'closed') {
      return { tone: 'bad', msg: 'Disconnected from the daemon.', hint: null };
    }
    return null;
  });

  /**
   * The halt in the dock. An explicit selection wins, so a resolved halt can
   * be opened and read; otherwise it falls back to the oldest frozen one, so
   * the dock is never empty while something is waiting on a human.
   */
  const focused = $derived(
    halts.find((h) => h.notif_id === selectedId) ?? pending[0] ?? null
  );

  const isFrozen = $derived(focused?.state === 'pending');

  // Frozen calls the operator is not currently looking at, anywhere.
  const elsewhere = $derived(
    store.sessions.reduce((n, s) => n + pendingCount(s.halts), 0)
      - (isFrozen ? 1 : 0)
  );

  // Switching halts must not carry a half-typed reason onto another frozen
  // call, and must not leave the buttons disabled from the previous verdict.
  $effect(() => {
    focused?.notif_id;
    note = '';
    busy = false;
  });

  // Auto-size the reason box. Reading `note` means a programmatic reset
  // shrinks it back, not just typing.
  $effect(() => {
    note;
    if (!noteEl) return;
    noteEl.style.height = 'auto';
    noteEl.style.height = `${noteEl.scrollHeight}px`;
  });

  $effect(() => {
    const h = focused;
    if (!h || h.state !== 'pending') { elapsed = 0; return; }
    const tick = () => { elapsed = Date.now() - h.ts; };
    tick();
    const id = setInterval(tick, 200);
    return () => clearInterval(id);
  });

  function pickSession(id) {
    selectSession(id);
    selectedId = null;
  }

  // There is no session_ended event in the protocol, so a session is either
  // holding something frozen or it is not. Exit status would come from the
  // attachment channel, which does not exist yet.
  function sessionState(s) {
    return pendingCount(s.halts) ? 'pending' : 'running';
  }

  /** Jump to the oldest frozen call anywhere, across sessions. */
  function toFrozen() {
    const s = store.sessions.find((x) => pendingCount(x.halts));
    if (!s) return;
    selectSession(s.id);
    selectedId = s.halts.find((h) => h.state === 'pending').notif_id;
  }

  async function act(action) {
    const h = focused;
    if (!h || busy) return;
    busy = true;
    if (MOCK) mockVerdict(ingest, h, action, note);
    else await sendVerdict(h, action, note);
    busy = false;
  }

  async function analyze() {
    const h = focused;
    if (!h || h.analyzing) return;
    if (MOCK) { h.analyzing = true; mockAnalyze(ingest, h, { degraded: DEGRADED }); }
    else await requestAnalyze(h);
  }

  // Sidebar resize. Pointer events rather than mouse, so a trackpad drag and a
  // touch drag take the same path, and capture so the drag survives the
  // pointer leaving the handle.
  function startResize(e) {
    e.preventDefault();
    const move = (ev) => {
      sidebarW = Math.min(SIDEBAR_MAX, Math.max(SIDEBAR_MIN, ev.clientX));
    };
    const stop = () => {
      window.removeEventListener('pointermove', move);
      window.removeEventListener('pointerup', stop);
      document.body.classList.remove('resizing');
    };
    document.body.classList.add('resizing');
    window.addEventListener('pointermove', move);
    window.addEventListener('pointerup', stop);
  }

  function resizeKey(e) {
    const step = e.shiftKey ? 40 : 12;
    if (e.key === 'ArrowLeft') sidebarW = Math.max(SIDEBAR_MIN, sidebarW - step);
    else if (e.key === 'ArrowRight') sidebarW = Math.min(SIDEBAR_MAX, sidebarW + step);
    else return;
    e.preventDefault();
  }
</script>

{#snippet icon(name)}
  <svg class="i" viewBox="0 0 16 16" aria-hidden="true"><path d={ICONS[name]} /></svg>
{/snippet}

{#snippet stateMark(h)}
  {#if h.state === 'pending'}
    <span class="mark m-halt">{@render icon('halt')}frozen</span>
  {:else if h.state === 'stale'}
    <span class="mark m-stale">{@render icon('stale')}elsewhere</span>
  {:else}
    <span class="mark m-{h.verdict}">{@render icon(h.verdict ?? 'stale')}{h.verdict}</span>
  {/if}
{/snippet}

<div class="shell">
  <header class="topbar">
    <button class="icon-btn" aria-pressed={sidebarOpen}
            title={sidebarOpen ? 'Hide sessions' : 'Show sessions'}
            onclick={() => (sidebarOpen = !sidebarOpen)}>
      {@render icon('panel')}
    </button>
    <img class="logo" src={logo} alt="" />
    <h1 class="wordmark">Warden</h1>
    <span class="spacer"></span>

    <button class="btn topbtn" aria-haspopup="dialog"
            aria-expanded={policies.open} onclick={openPolicies}>
      {@render icon('policy')}Policies
    </button>
  </header>

  <div class="body">
    {#if sidebarOpen}
      <aside class="sidebar" style="width: {sidebarW}px">
        <p class="side-label">Sessions</p>
        <div class="side-list">
          {#each store.sessions as s (s.id)}
            {@const n = pendingCount(s.halts)}
            <button class="sess" class:is-on={s.id === store.activeId}
                    data-state={sessionState(s)}
                    aria-current={s.id === store.activeId}
                    onclick={() => pickSession(s.id)}>
              <span class="sess-top">
                <span class="sess-dot"></span>
                <span class="sess-name">{sessionLabel(s)}</span>
                {#if n}<span class="sess-badge">{n}</span>{/if}
              </span>
              <span class="sess-meta">
                {s.halts.length} halt{s.halts.length === 1 ? '' : 's'}
              </span>
            </button>
          {/each}
          {#if !store.sessions.length}
            <p class="side-empty">No sessions yet.</p>
          {/if}
        </div>
      </aside>

      <div class="resizer" role="separator" aria-orientation="vertical"
           aria-label="Resize sessions panel" tabindex="0"
           aria-valuenow={sidebarW} aria-valuemin={SIDEBAR_MIN} aria-valuemax={SIDEBAR_MAX}
           onpointerdown={startResize} onkeydown={resizeKey}></div>
    {/if}

    <main class="main">
      <div class="column">
        {#if !session}
          <div class="pane">
            <p class="empty big">
              Waiting for a session. Run <code>warden run &lt;policy&gt; &lt;cmd&gt;</code>
              and its halts appear here.
            </p>
          </div>
        {:else}
          <section class="meta-head">
            <p class="cmd">{sessionLabel(session)}</p>
            <ul class="facts">
              {#if session.root_pid}<li>root pid <b>{session.root_pid}</b></li>{/if}
              <li><b>{halts.length}</b> halt{halts.length === 1 ? '' : 's'}</li>
              <li><b>{pendingCount(halts)}</b> frozen</li>
            </ul>
            <ul class="facts">
              {#if session.policy}<li>policy <b>{session.policy}</b></li>{/if}
              {#if session.root_pid}<li>root pid <b>{session.root_pid}</b></li>{/if}
              {#if session.exit !== null && session.exit !== undefined}<li>exit <b>{session.exit}</b></li>{/if}
              <li><b>{halts.length}</b> halt{halts.length === 1 ? '' : 's'}</li>
              <li><b>{pendingCount(halts)}</b> frozen</li>
            </ul>
          </section>

          <section class="pane">
            <div class="controls">
              <input class="search" type="search" bind:value={query}
                     placeholder="filter syscalls, paths, reasons…" />
            </div>

            <div class="stream">
              {#if !visible.length && halts.length}
                <p class="empty">No halts match the current filter.</p>
              {:else if !visible.length}
                <!-- Quiet is the healthy state, not a stall. Say so. -->
                <p class="empty big">
                  No halts. The process is running clean — every watched call so
                  far matched policy, and everything else passed in the kernel.
                </p>
              {/if}

              {#each visible as h (h.notif_id)}
                <button class="row" class:is-pending={h.state === 'pending'}
                        class:is-focus={h.notif_id === focused?.notif_id}
                        onclick={() => (selectedId = h.notif_id)}>
                  <span class="ts">{formatTs(h.ts)}</span>
                  {@render stateMark(h)}
                  <span class="call">{describeHalt(h)}</span>
                  <span class="why">{h.reason ?? ''}</span>
                  <span class="pid">pid {h.pid ?? '?'}</span>
                </button>
              {/each}
            </div>

            {#if hidden > 0}
              <p class="streambar">{hidden} hidden by the current filter</p>
            {/if}
          </section>
        {/if}

        <!--
          The dock never leaves its place. It holds the decision when something
          is frozen, and reads out any halt the operator opens once it is not.
        -->
        <section class="dock" class:is-live={isFrozen} aria-live="assertive">
          {#if focused}
            <div class="dock-head">
              <h2 class="dock-call">
                {#if isFrozen}{@render icon('halt')}{/if}{focused.syscall}
              </h2>
              <span class="dock-args">
                {#if focused.path}{focused.path}
                {:else}<span class="dim">no path argument was resolved</span>{/if}
              </span>
              <span class="spacer"></span>
              {#if isFrozen && pending.length > 1}
                <span class="dock-meta">
                  {pending.indexOf(focused) + 1} of {pending.length} frozen
                  <button class="link" onclick={() => {
                    const i = pending.indexOf(focused);
                    selectedId = pending[(i + 1) % pending.length].notif_id;
                  }}>next</button>
                </span>
              {/if}
              <span class="dock-meta">
                {#if isFrozen}frozen {formatDuration(elapsed)}
                {:else if focused.resolvedTs}decided {formatTs(focused.resolvedTs)}
                {/if}
              </span>
            </div>

            <div class="dock-body">
              {#if !isFrozen}
                <p class="dock-line">
                  <span class="k">Verdict</span>
                  {#if focused.state === 'stale'}
                    <span class="mark m-stale">{@render icon('stale')}decided elsewhere</span>
                  {:else}
                    <span class="mark m-{focused.verdict}">
                      {@render icon(focused.verdict ?? 'stale')}{focused.verdict ?? 'unknown'}
                    </span>
                  {/if}
                </p>
              {/if}

              <p class="dock-line">
                <span class="k">Why it stopped</span>
                {focused.reason ?? 'no rule matched this call'}
              </p>

              {#if pathUnreadable(focused)}
                <p class="dock-line">
                  <span class="k">Path</span>
                  <span class="dim">
                    not resolved — the daemon could not read a path argument out
                    of the target, which is itself grounds to stop the call
                  </span>
                </p>
              {/if}

              <p class="dock-line mono">
                <span class="k">Call</span>session {focused.session} · pid
                {focused.pid ?? '?'} · notif {focused.notif_id}
              </p>

              {#if !isFrozen}
                <p class="dock-line">
                  <span class="k">Your reason</span>
                  {#if focused.human_reason}{focused.human_reason}
                  {:else}<span class="dim">none recorded</span>{/if}
                </p>
              {/if}

              <p class="dock-line">
                <span class="k">AI advice</span>
                {#if focused.ai_reason}{focused.ai_reason}
                {:else if focused.analyzing}<span class="dim">asking the model — the call stays frozen</span>
                {:else}<span class="dim">not analyzed; nothing about this call left the machine</span>
                {/if}
              </p>

              {#if isFrozen}
                <label class="dock-line tight" for="note">
                  <span class="k">Your reason — optional, recorded in the session log</span>
                </label>
                <textarea class="note" id="note" rows="1"
                          bind:value={note} bind:this={noteEl}></textarea>

                <div class="actions">
                  <button class="btn btn--action deny" disabled={busy}
                          onclick={() => act('deny')}>Deny</button>
                  <button class="btn btn--action allow" disabled={busy}
                          onclick={() => act('allow')}>Allow</button>
                  <button class="btn btn--action analyze"
                          disabled={focused.analyzing || busy} onclick={analyze}>
                    {focused.analyzing ? 'Analyzing' : focused.ai_reason ? 'Re-analyze' : 'Analyze'}
                  </button>
                </div>
              {:else if elsewhere > 0}
                <div class="actions">
                  <button class="btn btn--action halt" onclick={toFrozen}>
                    {@render icon('halt')}{elsewhere} frozen
                  </button>
                </div>
              {/if}
            </div>
          {/if}
        </section>
      </div>
    </main>
  </div>

  {#if banner}
    <footer class="banner" data-tone={banner.tone} role="status">
      <span class="dot"></span>
      <span class="banner-msg">{banner.msg}</span>
      {#if banner.hint}<span class="banner-hint">{banner.hint}</span>{/if}
      <span class="spacer"></span>
    </footer>
  {/if}
</div>

<Policies {icon} />
