<script>
  const STATUS_MESSAGES = [
    'Resolving target…',
    'Checking security headers…',
    'Testing HTTP methods…',
    'Analysing TLS configuration…',
    'Inspecting cookie flags…',
    'Evaluating CORS policy…',
    'Scanning for information leaks…',
  ];

  const STATUS_COLOR = {
    pass: 'bg-emerald-500/15 text-emerald-400',
    fail: 'bg-red-500/15 text-red-400',
    warn: 'bg-amber-500/15 text-amber-400',
    skip: 'bg-zinc-500/15 text-zinc-500',
  };

  const STATUS_DOT = {
    pass: 'bg-emerald-400',
    fail: 'bg-red-400',
    warn: 'bg-amber-400',
    skip: 'bg-zinc-500',
  };

  let url = $state('');
  let loading = $state(false);
  let statusMsg = $state('');
  let result = $state(null);
  let error = $state(null);
  let rateLimited = $state(false);
  let expandedChecks = $state(new Set());
  let expandedCats = $state(new Set());
  let showResults = $state(false);

  function prettify(slug) {
    return slug.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase());
  }

  function toggleCheck(id) {
    let next = new Set(expandedChecks);
    next.has(id) ? next.delete(id) : next.add(id);
    expandedChecks = next;
  }

  function toggleCat(name) {
    let next = new Set(expandedCats);
    next.has(name) ? next.delete(name) : next.add(name);
    expandedCats = next;
  }

  async function scan() {
    const trimmed = url.trim();
    if (!trimmed) return;

    loading = true;
    result = null;
    error = null;
    rateLimited = false;
    showResults = false;
    expandedChecks = new Set();
    expandedCats = new Set();

    let msgIdx = 0;
    statusMsg = STATUS_MESSAGES[0];
    const interval = setInterval(() => {
      msgIdx = (msgIdx + 1) % STATUS_MESSAGES.length;
      statusMsg = STATUS_MESSAGES[msgIdx];
    }, 1800);

    try {
      const res = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: trimmed }),
      });

      if (res.status === 429) {
        rateLimited = true;
        return;
      }

      const data = await res.json();

      if (!data.ok) {
        error = { message: data.error?.message || 'Scan failed', fix: data.fix };
        return;
      }

      result = data.result;
      // auto-expand categories that have failures
      const cats = new Set();
      for (const [name, cat] of Object.entries(result.categories)) {
        if (cat.status === 'fail') cats.add(name);
      }
      expandedCats = cats;
      // fade in after a tick
      requestAnimationFrame(() => { showResults = true; });
    } catch (e) {
      error = { message: 'Network error — could not reach the scan API.', fix: 'Check your connection and try again.' };
    } finally {
      clearInterval(interval);
      loading = false;
    }
  }
</script>

<div class="w-full max-w-2xl mx-auto">
  <!-- Input -->
  <form onsubmit={(e) => { e.preventDefault(); scan(); }} class="flex gap-2">
    <input
      type="url"
      bind:value={url}
      placeholder="https://example.com"
      required
      disabled={loading}
      class="flex-1 rounded-lg border border-zinc-300 bg-white px-4 py-2.5 text-sm text-zinc-900
             placeholder:text-zinc-400 focus:outline-none focus:ring-2 focus:ring-emerald-500/40
             disabled:opacity-50 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-100
             dark:placeholder:text-zinc-500"
    />
    <button
      type="submit"
      disabled={loading || !url.trim()}
      class="rounded-lg bg-emerald-600 px-5 py-2.5 text-sm font-medium text-white
             transition-colors hover:bg-emerald-500 disabled:opacity-40 disabled:cursor-not-allowed"
    >
      {loading ? 'Scanning…' : 'Scan'}
    </button>
  </form>

  <!-- Loading -->
  {#if loading}
    <div class="mt-8 flex flex-col items-center gap-3">
      <div class="h-8 w-8 rounded-full border-2 border-emerald-500 border-t-transparent animate-spin"></div>
      <p class="text-sm text-zinc-400 animate-pulse">{statusMsg}</p>
    </div>
  {/if}

  <!-- Rate limit -->
  {#if rateLimited}
    <div class="mt-6 rounded-lg border border-amber-500/30 bg-amber-500/10 p-4 text-sm text-amber-300">
      Rate limited — please wait a moment before scanning again.
    </div>
  {/if}

  <!-- Error -->
  {#if error}
    <div class="mt-6 rounded-lg border border-red-500/30 bg-red-500/10 p-4">
      <p class="text-sm font-medium text-red-400">{error.message}</p>
      {#if error.fix}
        <p class="mt-1 text-sm text-zinc-400">{error.fix}</p>
      {/if}
    </div>
  {/if}

  <!-- Results -->
  {#if result}
    <div class="mt-8 space-y-5 transition-opacity duration-500" class:opacity-0={!showResults} class:opacity-100={showResults}>
      <!-- Summary bar -->
      <div class="flex flex-wrap items-center gap-2 text-sm">
        <span class="text-zinc-500 dark:text-zinc-400 mr-1">Results for</span>
        <code class="text-xs text-zinc-300 bg-zinc-800 rounded px-1.5 py-0.5 truncate max-w-[280px]">{result.target}</code>
        <span class="text-zinc-600 dark:text-zinc-500 text-xs ml-auto">{result.duration_ms}ms · {result.endpoints_scanned} endpoints</span>
      </div>

      <div class="flex flex-wrap gap-2">
        {#each [['pass', result.summary.pass], ['fail', result.summary.fail], ['warn', result.summary.warn], ['skip', result.summary.skip]] as [key, count]}
          {#if count > 0}
            <span class="inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-medium {STATUS_COLOR[key]}">
              <span class="h-1.5 w-1.5 rounded-full {STATUS_DOT[key]}"></span>
              {count} {key}
            </span>
          {/if}
        {/each}
      </div>

      <!-- Categories -->
      {#each Object.entries(result.categories) as [catName, cat]}
        {@const open = expandedCats.has(catName)}
        <div class="rounded-lg border border-zinc-200 dark:border-zinc-800 overflow-hidden">
          <button
            onclick={() => toggleCat(catName)}
            class="flex w-full items-center justify-between px-4 py-3 text-left text-sm font-medium
                   bg-zinc-50 dark:bg-zinc-900 hover:bg-zinc-100 dark:hover:bg-zinc-800/60 transition-colors"
          >
            <span class="flex items-center gap-2">
              <span class="h-2 w-2 rounded-full {STATUS_DOT[cat.status]}"></span>
              {prettify(catName)}
              <span class="text-xs text-zinc-500">({cat.checks.length})</span>
            </span>
            <svg class="h-4 w-4 text-zinc-400 transition-transform {open ? 'rotate-180' : ''}" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
              <path d="M19 9l-7 7-7-7" />
            </svg>
          </button>

          {#if open}
            <div class="divide-y divide-zinc-100 dark:divide-zinc-800">
              {#each cat.checks as check}
                {@const checkOpen = expandedChecks.has(check.id)}
                <div class="px-4 py-2.5">
                  <button
                    onclick={() => toggleCheck(check.id)}
                    class="flex w-full items-center gap-3 text-left text-sm"
                  >
                    <span class="inline-flex shrink-0 items-center rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide {STATUS_COLOR[check.status]}">
                      {check.status}
                    </span>
                    <span class="text-zinc-300 font-mono text-xs shrink-0">{check.id}</span>
                    <span class="truncate text-zinc-100">{check.name}</span>
                    {#if check.evidence || check.remediation}
                      <svg class="ml-auto h-3.5 w-3.5 shrink-0 text-zinc-500 transition-transform {checkOpen ? 'rotate-180' : ''}" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
                        <path d="M19 9l-7 7-7-7" />
                      </svg>
                    {/if}
                  </button>

                  {#if checkOpen}
                    <div class="mt-2 ml-[72px] space-y-1.5 text-xs">
                      {#if check.evidence}
                        <p class="text-zinc-400"><span class="text-zinc-500">Evidence:</span> <code class="bg-zinc-800 rounded px-1 py-0.5">{check.evidence}</code></p>
                      {/if}
                      {#if check.remediation}
                        <p class="text-amber-400/80"><span class="text-zinc-500">Fix:</span> {check.remediation}</p>
                      {/if}
                    </div>
                  {/if}
                </div>
              {/each}
            </div>
          {/if}
        </div>
      {/each}
    </div>
  {/if}
</div>
