<script>
  import {
    policies, closePolicies, newPolicy, editPolicy,
    checkPolicy, savePolicy, removePolicy
  } from './lib/policies.svelte.js';

  let { icon } = $props();

  let codeEl = $state(null);
  let nameEl = $state(null);
  let gutterEl = $state(null);
  let confirmDelete = $state(null);

  // Explicitly materialised rather than iterating an array-like, so the
  // gutter cannot depend on how {#each} treats a bare { length } object.
  const lines = $derived(
    Array.from({ length: policies.body.split('\n').length }, (_, i) => i + 1)
  );

  // Errors the gutter can point at, and errors it cannot. A path the document
  // does not contain (a missing required field, or `name`, which lives in its
  // own input rather than in the JSON) has no line to mark, so it is listed
  // above the editor instead of being silently dropped.
  const marked = $derived(new Set(
    policies.errors.map((e) => e.line).filter((n) => n !== null)
  ));
  const nameError = $derived(policies.errors.find((e) => e.path === 'name') ?? null);

  // aria-modal claims the rest of the app is inert, so focus has to actually
  // move here or the claim is a lie to a screen reader and Escape has nothing
  // to fire from. A new policy starts in the name field, an opened one in the
  // body, since the name is already correct.
  $effect(() => {
    if (!policies.open) return;
    const el = policies.original ? codeEl : nameEl;
    el?.focus();
  });

  // The gutter is a separate scrolling element from the textarea, so it has to
  // be driven from the textarea's scroll position or the numbers drift out of
  // register with the code the moment the document is taller than the box.
  function syncScroll() {
    if (gutterEl && codeEl) gutterEl.scrollTop = codeEl.scrollTop;
  }

  /** Put the caret on a reported line, so a click on an error goes to it. */
  function jumpTo(line) {
    if (!line || !codeEl) return;
    const rows = policies.body.split('\n');
    let at = 0;
    for (let i = 0; i < line - 1 && i < rows.length; i++) at += rows[i].length + 1;
    codeEl.focus();
    codeEl.setSelectionRange(at, at + (rows[line - 1]?.length ?? 0));
    // setSelectionRange scrolls the caret into view; the gutter must follow.
    requestAnimationFrame(syncScroll);
  }

  function onKeydown(e) {
    if (e.key === 'Escape') { e.stopPropagation(); closePolicies(); }
  }

  // Tab in a code box should indent, not leave the field. Every other control
  // in the dialog keeps normal tab behaviour.
  function onCodeKeydown(e) {
    if (e.key !== 'Tab') return;
    e.preventDefault();
    const { selectionStart: a, selectionEnd: b } = codeEl;
    policies.body = policies.body.slice(0, a) + '  ' + policies.body.slice(b);
    policies.dirty = true;
    requestAnimationFrame(() => codeEl.setSelectionRange(a + 2, a + 2));
  }
</script>

<svelte:window onkeydown={policies.open ? onKeydown : undefined} />

{#if policies.open}
  <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
  <div class="scrim" onclick={closePolicies}></div>

  <div class="modal" role="dialog" aria-modal="true" aria-label="Policies">
    <header class="modal-head">
      <h2 class="modal-title">Policies</h2>
      <span class="spacer"></span>
      <button class="icon-btn" title="Close" onclick={closePolicies}>
        {@render icon('close')}
      </button>
    </header>

    <div class="modal-body">
      <aside class="pol-list">
        <p class="side-label">Stored</p>
        <div class="side-list">
          {#each policies.list as p (p.name)}
            <button class="sess" class:is-on={p.name === policies.original}
                    data-status={p.status}
                    onclick={() => editPolicy(p.name)}>
              <span class="sess-top">
                <span class="sess-dot"></span>
                <span class="sess-name">{p.name}</span>
              </span>
              <span class="sess-meta">
                {#if p.status === 'error'}does not compile
                {:else}{(p.watched_syscalls ?? []).length} watched{/if}
              </span>
            </button>
          {/each}

          {#if policies.loading}
            <p class="side-empty">Loading…</p>
          {:else if policies.listError}
            <p class="side-empty">{policies.listError}</p>
          {:else if !policies.list.length}
            <p class="side-empty">None stored yet.</p>
          {/if}
        </div>
        <button class="btn pol-new" onclick={newPolicy}>+ New policy</button>
      </aside>

      <div class="pol-edit">
        <div class="pol-name-row">
          <label class="k k--inline" for="pol-name">Name</label>
          <input class="search pol-name-input" id="pol-name" type="text"
                 spellcheck="false" placeholder="frontend"
                 bind:this={nameEl} bind:value={policies.name}
                 oninput={() => (policies.dirty = true)} />
          <span class="pol-run">
            {#if policies.name}warden run {policies.name} &lt;cmd&gt;{/if}
          </span>
        </div>

        {#if nameError}
          <p class="pol-nameerr">{nameError.message}</p>
        {/if}

        <div class="editor">
          <div class="gutter" bind:this={gutterEl} aria-hidden="true">
            {#each lines as n (n)}
              <span class="gline" class:bad={marked.has(n)}>{n}</span>
            {/each}
          </div>
          <textarea class="code" bind:this={codeEl} bind:value={policies.body}
                    spellcheck="false" autocapitalize="off" autocorrect="off"
                    aria-label="Policy JSON"
                    onscroll={syncScroll} onkeydown={onCodeKeydown}
                    oninput={() => (policies.dirty = true)}></textarea>
        </div>

        <div class="pol-result">
          {#if policies.errors.length}
            <ul class="errs">
              {#each policies.errors as e}
                <li class="err">
                  <button class="err-hit" disabled={!e.line} onclick={() => jumpTo(e.line)}>
                    <span class="err-where">
                      {#if e.line}line {e.line}{:else}—{/if}
                    </span>
                    <span class="err-path">{e.path || 'document'}</span>
                    <span class="err-msg">{e.message}</span>
                  </button>
                </li>
              {/each}
            </ul>
          {:else if policies.status === 'ok' && policies.summary}
            <p class="ok-line">
              <span class="mark m-allow">{@render icon('allow')}compiles</span>
              <span class="ok-detail">
                {policies.summary.watched_syscalls.join('  ')}
                {#if policies.summary.filter_instructions}
                  · {policies.summary.filter_instructions} filter instructions
                {/if}
              </span>
            </p>
          {:else}
            <p class="ok-line dim">
              The daemon validates and compiles. Check sends it without storing.
            </p>
          {/if}
        </div>
      </div>
    </div>

    <footer class="modal-foot">
      {#if policies.original}
        {#if confirmDelete === policies.original}
          <button class="btn btn--action deny is-armed" disabled={policies.busy}
                  onclick={() => { removePolicy(policies.original); confirmDelete = null; }}>
            Delete for good
          </button>
          <button class="link" onclick={() => (confirmDelete = null)}>cancel</button>
        {:else}
          <button class="btn btn--action deny"
                  onclick={() => (confirmDelete = policies.original)}>
            Delete
          </button>
        {/if}
      {/if}

      <span class="spacer"></span>

      <span class="foot-note">
        {#if policies.notice}{policies.notice}
        {:else if policies.dirty}unsaved changes{/if}
      </span>

      <button class="btn btn--action analyze" disabled={policies.busy}
              onclick={checkPolicy}>Check</button>
      <button class="btn btn--action allow"
              disabled={policies.busy || !policies.name}
              onclick={savePolicy}>Save</button>
    </footer>
  </div>
{/if}
