<script lang="ts">
  import { onMount } from 'svelte';
  import BrandMark from './lib/components/BrandMark.svelte';
  import CustomSelect, { type SelectOption } from './lib/components/CustomSelect.svelte';
  import FindingCard from './lib/components/FindingCard.svelte';
  import Icon, { type IconName } from './lib/components/Icon.svelte';
  import ReportPanel from './lib/components/ReportPanel.svelte';
  import ToolboxView from './lib/components/ToolboxView.svelte';
  import { t, type TranslationKey } from './lib/i18n';
  import {
    CURRENT_APP_VERSION,
    checkGitHubReleaseManually,
    type UpdateCheckResult,
  } from './lib/api/updateCheck';
  import {
    diffDiagnosticRuns,
    fetchEnvironmentContext,
    fetchStorageState,
    getDiagnosticRun,
    openAndroidSettingsPanel,
    requestAndroidPermission,
    revertRollbackEntry,
    runCascade,
    runPhase1SpikeReads,
    runUacSpikeAction,
    saveUiPreference,
    toggleAndroidForegroundService,
    type CascadeProgress,
    type CascadeRun,
    type EnvironmentContext,
    type Phase1SpikePayload,
    type PhaseState,
    type ProblemDomain,
    type RepairExecutionOutcome,
    type RunDiff,
    type RunMode,
    type StorageStatePayload,
    type UacSpikeOutcome,
  } from './lib/api/bridge';

  type TabId = 'home' | 'cascade' | 'tools' | 'log';
  type ThemeMode = 'light' | 'dark';
  type ViewMode = 'simple' | 'advanced';

  let activeTab = $state<TabId>('home');
  let theme = $state<ThemeMode>('light');
  let viewMode = $state<ViewMode>('simple');
  let loading = $state(true);
  let cascadeBusy = $state(false);
  let cascadeProgress = $state<CascadeProgress | null>(null);
  let cascadeStartedAt = $state<number | null>(null);
  let cascadeElapsedMs = $state(0);
  let lastRunMode = $state<RunMode>('full_cascade');
  let lastRunDomain = $state<ProblemDomain>('all');
  let completionToast = $state<string | null>(null);
  let errorMessage = $state<string | null>(null);

  let env = $state<EnvironmentContext | null>(null);
  let spike = $state<Phase1SpikePayload | null>(null);
  let storage = $state<StorageStatePayload | null>(null);
  let activeRun = $state<CascadeRun | null>(null);
  let importedReadOnly = $state(false);
  let selectedRunSource = $state<RunMode>('full_cascade');
  let showAllProbes = $state(false);

  // Snapshot diff state
  let diffOlderId = $state('');
  let diffNewerId = $state('');
  let activeDiff = $state<RunDiff | null>(null);
  let rollbackNotice = $state<RepairExecutionOutcome | null>(null);
  let rollbackErr = $state<string | null>(null);
  let updateBusy = $state(false);
  let updateResult = $state<UpdateCheckResult | null>(null);

  // Platform spike controls (Tools tab)
  let showNetworkEvidence = $state(false);
  let showEventEvidence = $state(false);
  let uacConfirmed = $state(false);
  let uacBusy = $state(false);
  let uacResult = $state<UacSpikeOutcome | null>(null);
  let uacError = $state<string | null>(null);
  let androidActionNote = $state<string | null>(null);
  let fgRunning = $state(false);

  let searchQuery = $state('');
  let searchOpen = $state(false);
  let searchInputEl: HTMLInputElement | undefined = $state();
  let searchContainerEl: HTMLDivElement | undefined = $state();

  const navItems: { id: TabId; icon: IconName; labelKey: TranslationKey }[] = [
    { id: 'home', icon: 'home', labelKey: 'nav.home' },
    { id: 'cascade', icon: 'timeline', labelKey: 'nav.cascade' },
    { id: 'tools', icon: 'build', labelKey: 'nav.tools' },
    { id: 'log', icon: 'history', labelKey: 'nav.log' },
  ];

  const quickPicks: {
    id: string;
    icon: IconName;
    titleKey: TranslationKey;
    descKey: TranslationKey;
    domain?: ProblemDomain;
    targetTab: TabId;
  }[] = [
    {
      id: 'network',
      icon: 'router',
      titleKey: 'dashboard.pick.network',
      descKey: 'dashboard.pick.networkDesc',
      domain: 'network',
      targetTab: 'cascade',
    },
    {
      id: 'printer',
      icon: 'print',
      titleKey: 'dashboard.pick.printer',
      descKey: 'dashboard.pick.printerDesc',
      domain: 'printer',
      targetTab: 'cascade',
    },
    {
      id: 'performance',
      icon: 'memory',
      titleKey: 'dashboard.pick.performance',
      descKey: 'dashboard.pick.performanceDesc',
      domain: 'performance_disk',
      targetTab: 'cascade',
    },
    {
      id: 'audio',
      icon: 'volume_up',
      titleKey: 'dashboard.pick.audio',
      descKey: 'dashboard.pick.audioDesc',
      domain: 'audio_bluetooth',
      targetTab: 'cascade',
    },
    {
      id: 'vpn',
      icon: 'vpn_key',
      titleKey: 'dashboard.pick.vpn',
      descKey: 'dashboard.pick.vpnDesc',
      domain: 'vpn_proxy_auth',
      targetTab: 'cascade',
    },
    {
      id: 'tools',
      icon: 'build',
      titleKey: 'dashboard.pick.tools',
      descKey: 'dashboard.pick.toolsDesc',
      targetTab: 'tools',
    },
  ];

  const runSourceOptions: SelectOption[] = [
    { value: 'full_cascade', label: t('dashboard.source.live'), icon: 'play_arrow' },
    { value: 'demo_short_circuit', label: t('dashboard.source.shortCircuit'), icon: 'warning' },
    { value: 'demo_healthy', label: t('dashboard.source.healthy'), icon: 'check_circle' },
    { value: 'demo_worsening_trend', label: t('dashboard.source.worsening'), icon: 'timeline' },
  ];

  const modeOptions: SelectOption[] = [
    { value: 'simple', label: t('header.modeSimple'), icon: 'verified_user' },
    { value: 'advanced', label: t('header.modeAdvanced'), icon: 'tune' },
  ];

  const themeOptions: SelectOption[] = [
    { value: 'light', label: t('header.themeLight'), icon: 'light_mode' },
    { value: 'dark', label: t('header.themeDark'), icon: 'dark_mode' },
  ];

  const runSelectOptions = $derived<SelectOption[]>(
    (storage?.runs ?? []).map((r) => ({
      value: r.id,
      label: `${r.mode} (${r.confirmedCount} findings · ${formatShortTime(r.createdAt)})`,
    })),
  );

  const blockingFinding = $derived.by(() => {
    if (!activeRun || !activeRun.rootCauseProbeId) return null;
    for (const phase of activeRun.phases) {
      for (const res of phase.results) {
        if (res.probeId === activeRun.rootCauseProbeId) return res;
      }
    }
    return null;
  });

  const searchableItems = $derived(
    quickPicks
      .map((item) => ({
        id: item.id,
        icon: item.icon,
        title: t(item.titleKey),
        desc: t(item.descKey),
        domain: item.domain,
        targetTab: item.targetTab,
      }))
      .filter((item) => {
        const q = searchQuery.trim().toLowerCase();
        if (!q) return true;
        return item.title.toLowerCase().includes(q) || item.desc.toLowerCase().includes(q);
      }),
  );

  function applyTheme(next: ThemeMode) {
    theme = next;
    if (typeof document !== 'undefined') {
      document.documentElement.setAttribute('data-theme', next);
    }
    void saveUiPreference('theme', next);
  }

  function applyViewMode(next: ViewMode) {
    viewMode = next;
    if (next === 'advanced') {
      showAllProbes = true;
      showNetworkEvidence = true;
      showEventEvidence = true;
    }
    void saveUiPreference('viewMode', next);
  }

  async function refreshAll() {
    loading = true;
    errorMessage = null;
    try {
      const [envRes, spikeRes, storageRes] = await Promise.all([
        fetchEnvironmentContext(),
        runPhase1SpikeReads(),
        fetchStorageState(),
      ]);
      env = envRes;
      spike = spikeRes;
      storage = storageRes;
      fgRunning = spikeRes.androidSnapshot?.foregroundServiceRunning ?? false;

      if (storageRes.runs.length >= 2) {
        if (!diffNewerId) diffNewerId = storageRes.runs[0].id;
        if (!diffOlderId) diffOlderId = storageRes.runs[1].id;
        activeDiff = await diffDiagnosticRuns(diffOlderId, diffNewerId);
      }

      if (!('__TAURI_INTERNALS__' in window)) {
        const params = new URLSearchParams(window.location.search);
        const qTheme = params.get('theme');
        if (qTheme === 'dark' || qTheme === 'light') {
          theme = qTheme;
          document.documentElement.setAttribute('data-theme', theme);
        }
        const qTab = params.get('tab');
        if (qTab === 'home' || qTab === 'cascade' || qTab === 'tools' || qTab === 'log') {
          activeTab = qTab;
        }
        const qMode = params.get('mode');
        if (qMode === 'advanced' || qMode === 'simple') {
          viewMode = qMode;
          if (qMode === 'advanced') {
            showAllProbes = true;
          }
        }
        const qDemo = params.get('demo');
        if (
          qDemo === 'full_cascade' ||
          qDemo === 'demo_short_circuit' ||
          qDemo === 'demo_worsening_trend' ||
          qDemo === 'demo_healthy'
        ) {
          await triggerCascade(qDemo, 'all');
        }
      } else if (storageRes.theme === 'dark' || storageRes.theme === 'light') {
        theme = storageRes.theme;
        document.documentElement.setAttribute('data-theme', theme);
      }

      if (storageRes.viewMode === 'advanced' || storageRes.viewMode === 'simple') {
        viewMode = storageRes.viewMode;
      }
    } catch (err) {
      errorMessage = String(err);
    } finally {
      loading = false;
    }
  }

  async function triggerCascade(mode: RunMode, domain: ProblemDomain) {
    if (cascadeBusy) return;
    cascadeBusy = true;
    cascadeProgress = null;
    cascadeStartedAt = Date.now();
    cascadeElapsedMs = 0;
    completionToast = null;
    lastRunMode = mode;
    lastRunDomain = domain;
    errorMessage = null;
    const startedOnTab = activeTab;
    const timer = window.setInterval(() => {
      if (cascadeStartedAt) cascadeElapsedMs = Date.now() - cascadeStartedAt;
    }, 100);
    try {
      const run = await runCascade(mode, domain, (progress) => {
        cascadeProgress = progress;
        cascadeElapsedMs = progress.elapsedMs;
      });
      activeRun = run;
      importedReadOnly = false;
      const storageRes = await fetchStorageState();
      storage = storageRes;
      if (storageRes.runs.length >= 2) {
        diffNewerId = storageRes.runs[0].id;
        diffOlderId = storageRes.runs[1].id;
        activeDiff = await diffDiagnosticRuns(diffOlderId, diffNewerId);
      } else {
        activeDiff = null;
      }
      const summary = runSummarySentence(run);
      if (document.hidden || activeTab !== startedOnTab) {
        completionToast = summary;
      }
      if (document.hidden && 'Notification' in window && Notification.permission === 'granted') {
        new Notification(t('cascade.notification.title'), {
          body: t('cascade.notification.body', { summary }),
        });
      }
      if (activeTab === startedOnTab) {
        activeTab = 'cascade';
      }
    } catch (err) {
      errorMessage = String(err);
    } finally {
      window.clearInterval(timer);
      cascadeBusy = false;
      cascadeProgress = null;
      cascadeStartedAt = null;
    }
  }

  async function openStoredRun(id: string) {
    const loaded = await getDiagnosticRun(id);
    if (loaded) {
      activeRun = loaded;
      importedReadOnly = false;
      activeTab = 'cascade';
    }
  }

  async function runDiffComparison() {
    if (!diffOlderId || !diffNewerId) return;
    activeDiff = await diffDiagnosticRuns(diffOlderId, diffNewerId);
  }

  async function handleManualUpdateCheck() {
    updateBusy = true;
    try {
      updateResult = await checkGitHubReleaseManually();
    } finally {
      updateBusy = false;
    }
  }

  async function handleRevertRollback(rollbackId: string) {
    rollbackNotice = null;
    rollbackErr = null;
    try {
      const res = await revertRollbackEntry(rollbackId);
      rollbackNotice = res;
      storage = await fetchStorageState();
    } catch (err) {
      rollbackErr = String(err);
    }
  }

  async function handleUacSpike(action: 'apply' | 'rollback') {
    uacBusy = true;
    uacError = null;
    uacResult = null;
    try {
      const res = await runUacSpikeAction(action, uacConfirmed);
      uacResult = res;
      uacConfirmed = false;
      await refreshAll();
    } catch (err) {
      uacError = String(err);
    } finally {
      uacBusy = false;
    }
  }

  async function handleAndroidPermission(perm: 'nearby_wifi' | 'local_network') {
    try {
      const res = await requestAndroidPermission(perm);
      androidActionNote = res.note;
      await refreshAll();
    } catch (err) {
      androidActionNote = String(err);
    }
  }

  async function handleAndroidPanel(panel: string) {
    try {
      const res = await openAndroidSettingsPanel(panel);
      androidActionNote = `${res.actionUsed}: ${res.note}`;
    } catch (err) {
      androidActionNote = String(err);
    }
  }

  async function handleToggleFgService() {
    try {
      const res = await toggleAndroidForegroundService(!fgRunning, 'Diagnostic probe active');
      fgRunning = res.running;
      androidActionNote = res.note;
    } catch (err) {
      androidActionNote = String(err);
    }
  }

  function onGlobalKeyDown(event: KeyboardEvent) {
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
      event.preventDefault();
      searchOpen = true;
      searchInputEl?.focus();
    } else if (event.key === 'Escape' && searchOpen) {
      searchOpen = false;
    }
  }

  function onWindowClick(event: MouseEvent) {
    if (searchOpen && searchContainerEl && !searchContainerEl.contains(event.target as Node)) {
      searchOpen = false;
    }
  }

  function privilegeLabel(level: EnvironmentContext['privilegeLevel']): string {
    return t(`env.priv.${level}` as TranslationKey);
  }

  function powerLabel(e: EnvironmentContext): string {
    const base = t(`env.power.${e.power.source}` as TranslationKey);
    if (e.power.batteryPercent !== null) {
      return `${base} · ${e.power.batteryPercent}%`;
    }
    return base;
  }

  function mgmtLabel(mode: EnvironmentContext['managementMode']): string {
    return t(`env.mgmt.${mode}` as TranslationKey);
  }

  function storageLabel(mode: EnvironmentContext['storageMode']): string {
    return t(`env.storage.${mode}` as TranslationKey);
  }

  function phaseTone(state: PhaseState): 'ok' | 'warn' | 'err' | 'pending' | 'primary' {
    if (state === 'passed') return 'ok';
    if (state === 'root_cause') return 'err';
    if (state === 'warning') return 'warn';
    if (state === 'running') return 'primary';
    return 'pending';
  }

  function formatDuration(ms: number): string {
    if (!Number.isFinite(ms) || ms < 0) return '0 s';
    if (ms < 1000) return `${Math.round(ms)} ms`;
    return `${(ms / 1000).toFixed(1)} s`;
  }

  function runCheckCount(run: CascadeRun): number {
    return run.phases.reduce((sum, phase) => sum + phase.results.length, 0);
  }

  function runDurationMs(run: CascadeRun): number {
    const byClock = Date.parse(run.completedAt) - Date.parse(run.startedAt);
    const byProbes = run.phases.reduce(
      (sum, phase) => sum + phase.results.reduce((inner, result) => inner + result.durationMs, 0),
      0,
    );
    return Math.max(byClock || 0, byProbes);
  }

  function runSummarySentence(run: CascadeRun): string {
    const headline =
      run.summary.confirmed === 0
        ? t('cascade.status.allOk')
        : t('cascade.status.findings', { count: run.summary.confirmed });
    return `${headline} · ${t('cascade.status.summary', {
      checks: runCheckCount(run),
      duration: formatDuration(runDurationMs(run)),
    })}`;
  }

  function phaseFindingCount(phase: CascadeRun['phases'][number]): number {
    return phase.results.filter((result) => result.status === 'DS_CONFIRMED').length;
  }

  function phaseDurationMs(phase: CascadeRun['phases'][number]): number {
    return phase.results.reduce((sum, result) => sum + result.durationMs, 0);
  }

  function formatTime(iso: string): string {
    try {
      return new Date(iso).toLocaleString();
    } catch {
      return iso;
    }
  }

  function formatShortTime(iso: string): string {
    try {
      return new Date(iso).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
    } catch {
      return iso;
    }
  }

  onMount(() => {
    void refreshAll();
  });
</script>

<svelte:window onkeydown={onGlobalKeyDown} onclick={onWindowClick} />


{#snippet runStatusBar(run: CascadeRun)}
  <div
    class={['sk-run-status', { ok: run.summary.confirmed === 0, warn: run.summary.confirmed > 0 }]}
    data-testid="run-status-bar"
    role="status"
  >
    <span class="sk-run-status-icon">
      <Icon name={run.summary.confirmed === 0 ? 'check_circle' : 'warning'} size={24} />
    </span>
    <div class="sk-row-main">
      <strong>{t('cascade.status.completed')} · {runSummarySentence(run)}</strong>
      <div class="sk-banner-sub">
        {t('cascade.status.finishedAt', { time: formatShortTime(run.completedAt) })} ·
        {t('cascade.summary.rejected')}: {run.summary.rejected} ·
        {t('cascade.summary.indeterminate')}: {run.summary.indeterminate} ·
        {t('cascade.summary.skipped')}: {run.summary.skippedPhases}
      </div>
      {#if activeDiff && storage && storage.runs[0]?.id === run.id}
        <div class="sk-banner-sub" data-testid="run-changes-summary">
          {t('cascade.changes.title')}:
          {t('cascade.changes.new', { count: activeDiff.newFindings.length })} ·
          {t('cascade.changes.resolved', { count: activeDiff.resolvedFindings.length })} ·
          {t('cascade.changes.unchanged', { count: activeDiff.unchangedFindings.length })}
        </div>
      {:else if storage && storage.runs.length < 2}
        <div class="sk-banner-sub">{t('cascade.changes.first')}</div>
      {/if}
    </div>
    <button
      type="button"
      class="sk-pill-btn subtle"
      disabled={cascadeBusy}
      onclick={() => void triggerCascade(lastRunMode, lastRunDomain)}
    >
      <Icon name="refresh" size={16} />
      <span>{t('cascade.runAgain')}</span>
    </button>
  </div>
{/snippet}

<div class="sk-shell">
  <!-- Desktop 64px Icon Rail (no sidebar list) -->
  <aside class="sk-rail" aria-label={t('app.name')}>
    <div class="sk-rail-brand" title={t('app.name')}>
      <BrandMark size={30} variant="auto" />
    </div>
    <nav class="sk-rail-nav">
      {#each navItems as item (item.id)}
        <button
          type="button"
          class={['sk-rail-btn', { active: activeTab === item.id }]}
          title={t(item.labelKey)}
          aria-label={t(item.labelKey)}
          aria-current={activeTab === item.id ? 'page' : undefined}
          onclick={() => (activeTab = item.id)}
        >
          <Icon name={item.icon} size={22} />
        </button>
      {/each}
    </nav>
  </aside>

  <!-- Main Column -->
  <div class="sk-body">
    <!-- Top Header Chrome -->
    <header class="sk-header">
      <div class="sk-brand-mobile">
        <BrandMark size={24} variant="auto" />
        <span class="sk-brand-name">{t('app.name')}</span>
      </div>

      <!-- Pill Search Bar with Ctrl+K -->
      <div class="sk-search-wrap" bind:this={searchContainerEl}>
        <div class="sk-search-pill">
          <Icon name="search" size={18} />
          <input
            bind:this={searchInputEl}
            bind:value={searchQuery}
            type="text"
            class="sk-search-input"
            placeholder={t('header.searchPlaceholder')}
            aria-label={t('header.searchPlaceholder')}
            onfocus={() => (searchOpen = true)}
          />
          <kbd class="sk-kbd">{t('header.searchShortcut')}</kbd>
        </div>

        {#if searchOpen}
          <div class="sk-search-popover" data-testid="search-popover">
            {#if searchableItems.length === 0}
              <div class="sk-search-empty">{t('header.searchEmpty')}</div>
            {:else}
              {#each searchableItems as item (item.id)}
                <button
                  type="button"
                  class="sk-search-item"
                  onclick={() => {
                    searchOpen = false;
                    searchQuery = '';
                    if (item.domain) {
                      void triggerCascade('problem_picker', item.domain);
                    } else {
                      activeTab = item.targetTab;
                    }
                  }}
                >
                  <Icon name={item.icon} size={18} />
                  <div class="sk-search-item-text">
                    <span class="sk-search-item-title">{item.title}</span>
                    <span class="sk-search-item-desc">{item.desc}</span>
                  </div>
                </button>
              {/each}
            {/if}
          </div>
        {/if}
      </div>

      <!-- Right Controls (Custom dropdowns, zero native selects) -->
      <div class="sk-header-actions">
        <CustomSelect
          options={modeOptions}
          value={viewMode}
          ariaLabel={t('header.modeLabel')}
          onChange={(v) => applyViewMode(v as ViewMode)}
        />
        <CustomSelect
          options={themeOptions}
          value={theme}
          ariaLabel={t('header.themeLabel')}
          onChange={(v) => applyTheme(v as ThemeMode)}
        />
        <button
          type="button"
          class="sk-pill-btn subtle"
          onclick={() => void refreshAll()}
          disabled={loading}
          aria-label={t('header.refresh')}
        >
          <Icon name="refresh" size={17} />
          <span class="sk-hide-xs">{t('header.refresh')}</span>
        </button>
      </div>
    </header>

    <!-- Single Main White/Elevated Panel (radius ~24px) -->
    <main class="sk-panel">

      {#if cascadeBusy}
        <div class="sk-progress" data-testid="cascade-progress" role="status" aria-live="polite">
          <div class="sk-progress-head">
            <strong>{t('cascade.progress.running')}</strong>
            <span>
              {cascadeProgress?.completedChecks ?? 0} / {cascadeProgress?.totalChecks ?? '…'}
              {t('cascade.progress.checks')}
            </span>
          </div>
          <div
            class="sk-progress-track"
            role="progressbar"
            aria-valuemin="0"
            aria-valuemax={cascadeProgress?.totalChecks ?? 0}
            aria-valuenow={cascadeProgress?.completedChecks ?? 0}
          >
            <div
              class="sk-progress-fill"
              style={`width: ${cascadeProgress && cascadeProgress.totalChecks > 0 ? Math.round((cascadeProgress.completedChecks / cascadeProgress.totalChecks) * 100) : 4}%`}
            ></div>
          </div>
          <div class="sk-progress-meta">
            <span>
              {t('cascade.progress.currentPhase')}:
              {cascadeProgress ? t(cascadeProgress.labelKey as TranslationKey) : '…'}
            </span>
            <span>{t('cascade.progress.elapsed')}: {formatDuration(cascadeElapsedMs)}</span>
            {#if cascadeProgress}
              <span>
                {t('cascade.progress.remaining', {
                  seconds: Math.max(0, Math.ceil(cascadeProgress.estimatedRemainingMs / 1000)),
                })}
              </span>
            {/if}
          </div>
        </div>
      {/if}

      {#if completionToast && !cascadeBusy}
        <button
          type="button"
          class="sk-completion-toast"
          data-testid="completion-toast"
          onclick={() => {
            completionToast = null;
            activeTab = 'cascade';
          }}
        >
          <Icon name="check_circle" size={20} />
          <span><strong>{t('cascade.toast.done')}</strong> · {completionToast}</span>
        </button>
      {/if}
      {#if errorMessage}
        <div class="sk-banner error" role="alert">
          <Icon name="error" size={18} />
          <span>{errorMessage}</span>
        </div>
      {/if}

      {#if activeTab === 'home'}
        <!-- Blocking finding from latest run ("Start here") -->
        {#if blockingFinding}
          <section class="sk-section">
            <div class="sk-banner error">
              <Icon name="error" size={20} />
              <div class="sk-row-main">
                <strong>{t('dashboard.startHere')}: {t(blockingFinding.titleKey as TranslationKey)}</strong>
                <p class="sk-banner-sub">{t(blockingFinding.causeKey as TranslationKey)}</p>
              </div>
              <button type="button" class="sk-pill-btn primary" onclick={() => (activeTab = 'cascade')}>
                <span>{t('dashboard.openFinding')}</span>
              </button>
            </div>
          </section>
        {/if}

        {#if activeRun}
          <section class="sk-section">{@render runStatusBar(activeRun)}</section>
        {:else if storage?.runs[0]}
          <section class="sk-section">
            <div class="sk-banner info" data-testid="last-run-time">
              <Icon name="history" size={18} />
              <span>{t('cascade.status.lastRun', { time: formatTime(storage.runs[0].createdAt) })}</span>
            </div>
          </section>
        {/if}

        <!-- Section 1: Environment Status Strip -->
        <section class="sk-section">
          <div class="sk-section-head">
            <h1 class="sk-section-title">{t('env.sectionTitle')}</h1>
            {#if env}
              <span class="sk-meta-text">{t('env.lastSnapshot')}: {formatTime(env.collectedAt)}</span>
            {/if}
          </div>

          {#if env}
            <div class="sk-env-pills">
              <div class="sk-pill-chip">
                <Icon name={env.platform === 'android' ? 'smartphone' : 'computer'} size={16} />
                <span class="sk-chip-k">{t('env.os')}:</span>
                <span class="sk-chip-v">
                  {env.osVersion.startsWith(env.osName) ? env.osVersion : `${env.osName} ${env.osVersion}`}
                </span>
              </div>
              <div
                class={[
                  'sk-pill-chip',
                  {
                    ok: env.privilegeLevel === 'standard',
                    warn: env.privilegeLevel === 'sandboxed',
                  },
                ]}
              >
                <Icon name="shield" size={16} />
                <span class="sk-chip-k">{t('env.privileges')}:</span>
                <span class="sk-chip-v">{privilegeLabel(env.privilegeLevel)}</span>
              </div>
              <div class="sk-pill-chip">
                <Icon name={env.power.source === 'ac' ? 'bolt' : 'battery'} size={16} />
                <span class="sk-chip-k">{t('env.power')}:</span>
                <span class="sk-chip-v">{powerLabel(env)}</span>
              </div>
              <div class="sk-pill-chip">
                <Icon name="verified_user" size={16} />
                <span class="sk-chip-k">{t('env.management')}:</span>
                <span class="sk-chip-v">{mgmtLabel(env.managementMode)}</span>
              </div>
              <div class="sk-pill-chip">
                <Icon name="folder_open" size={16} />
                <span class="sk-chip-k">{t('env.storage')}:</span>
                <span class="sk-chip-v">{storageLabel(env.storageMode)}</span>
              </div>
            </div>

            {#if env.platformLimits.length > 0}
              <div class="sk-limit-list">
                {#each env.platformLimits as lim (lim.code)}
                  <div class="sk-banner info">
                    <Icon name="info" size={18} />
                    <div>
                      <strong>{t(lim.titleKey as TranslationKey)}</strong>
                      <p class="sk-banner-sub">{t(lim.detailKey as TranslationKey)}</p>
                    </div>
                  </div>
                {/each}
                {#if env.platform === 'android'}
                  <div class="sk-banner info" style="flex-wrap: wrap;">
                    <Icon name="shield" size={18} />
                    <div class="sk-row-main" style="min-width: 220px;">
                      <strong>{t('limits.android.permissions.title')}</strong>
                      <p class="sk-banner-sub">{t('limits.android.permissions.detail')}</p>
                      <div class="sk-hero-controls" style="margin-top: 8px;">
                        <button
                          type="button"
                          class="sk-pill-btn subtle"
                          onclick={() => void handleAndroidPermission('nearby_wifi')}
                        >
                          <span>{t('limits.android.grantNearbyWifi')}</span>
                        </button>
                        <button
                          type="button"
                          class="sk-pill-btn subtle"
                          onclick={() => void handleAndroidPermission('local_network')}
                        >
                          <span>{t('limits.android.grantLocalNet')}</span>
                        </button>
                      </div>
                    </div>
                  </div>
                {/if}
              </div>
            {/if}
          {/if}
        </section>

        <!-- Section 2: Hero Action + Quick Problem Picker -->
        <section class="sk-section">
          <div class="sk-hero-row">
            <div>
              <h2 class="sk-hero-title">{t('dashboard.heroTitle')}</h2>
              <p class="sk-hero-sub">{t('dashboard.heroSubtitle')}</p>
            </div>
            <div class="sk-hero-controls">
              <CustomSelect
                options={runSourceOptions}
                value={selectedRunSource}
                ariaLabel={t('dashboard.runSourceLabel')}
                onChange={(v) => (selectedRunSource = v as RunMode)}
              />
              <button
                type="button"
                class="sk-pill-btn primary"
                disabled={cascadeBusy}
                onclick={() => void triggerCascade(selectedRunSource, 'all')}
              >
                <Icon name="play_arrow" size={18} />
                <span>{t('dashboard.startCascade')}</span>
              </button>
            </div>
          </div>

          <div class="sk-subhead">{t('dashboard.quickPickTitle')}</div>
          <div class="sk-row-list">
            {#each quickPicks as pick (pick.id)}
              <button
                type="button"
                class="sk-list-row clickable"
                onclick={() => {
                  if (pick.domain) {
                    void triggerCascade('problem_picker', pick.domain);
                  } else {
                    activeTab = pick.targetTab;
                  }
                }}
              >
                <span class="sk-row-icon">
                  <Icon name={pick.icon} size={20} />
                </span>
                <span class="sk-row-main">
                  <span class="sk-row-title">{t(pick.titleKey)}</span>
                  <span class="sk-row-desc">{t(pick.descKey)}</span>
                </span>
                <span class="sk-status-pill pending">{t('status.pending')}</span>
              </button>
            {/each}
          </div>
        </section>
      {:else if activeTab === 'cascade'}
        <section class="sk-section">
          <div class="sk-section-head">
            <div>
              <h1 class="sk-section-title">{t('cascade.title')}</h1>
              <p class="sk-meta-text">{t('cascade.subtitle')}</p>
            </div>
            <div class="sk-hero-controls">
              <CustomSelect
                options={runSourceOptions}
                value={selectedRunSource}
                ariaLabel={t('dashboard.runSourceLabel')}
                onChange={(v) => (selectedRunSource = v as RunMode)}
              />
              <button
                type="button"
                class="sk-pill-btn primary"
                disabled={cascadeBusy}
                onclick={() => void triggerCascade(selectedRunSource, 'all')}
              >
                <Icon name="play_arrow" size={17} />
                <span>{t('dashboard.startCascade')}</span>
              </button>
            </div>
          </div>

          {#if !activeRun}
            <div class="sk-banner info">
              <Icon name="timeline" size={18} />
              <span>{t('cascade.noRunYet')}</span>
            </div>
          {:else}
            {@render runStatusBar(activeRun)}
            <!-- Run Summary Strip -->
            <div class="sk-env-pills">
              <span class="sk-pill-chip warn">
                {t('cascade.summary.confirmed')}: {activeRun.summary.confirmed}
              </span>
              <span class="sk-pill-chip ok">
                {t('cascade.summary.rejected')}: {activeRun.summary.rejected}
              </span>
              <span class="sk-pill-chip">
                {t('cascade.summary.indeterminate')}: {activeRun.summary.indeterminate}
              </span>
              <span class="sk-pill-chip">
                {t('cascade.summary.skipped')}: {activeRun.summary.skippedPhases}
              </span>
              <button
                type="button"
                class="sk-link-btn"
                onclick={() => (showAllProbes = !showAllProbes)}
              >
                {showAllProbes ? t('cascade.hideAllProbes') : t('cascade.showAllProbes')}
              </button>
            </div>

            <!-- Vertical Phases 0-5 Timeline -->
            {#if importedReadOnly}
              <div class="sk-banner info" data-testid="imported-readonly-banner">
                <Icon name="verified_user" size={18} />
                <div class="sk-row-main">
                  <strong>{t('report.importedBannerTitle')}</strong>
                  <p class="sk-banner-sub">{t('report.importedBannerDesc')}</p>
                </div>
                <button
                  type="button"
                  class="sk-pill-btn subtle"
                  onclick={() => {
                    importedReadOnly = false;
                    activeRun = null;
                  }}
                >
                  <span>{t('report.exitReadOnly')}</span>
                </button>
              </div>
            {/if}
            <div class="sk-timeline" data-testid="cascade-timeline">
              {#each activeRun.phases as phase, idx (phase.phase)}
                <div class="sk-phase-node" data-testid={`phase-${idx}`}>
                  <div class={['sk-phase-dot', phaseTone(phase.state)]}>{idx}</div>
                  <div class="sk-phase-content">
                    <div class="sk-phase-head">
                      <span class="sk-phase-title">{t(phase.labelKey as TranslationKey)}</span>
                      <span class="sk-phase-result" data-testid={`phase-result-${idx}`}>
                        {#if phase.state === 'passed'}
                          <Icon name="check_circle" size={16} />
                        {/if}
                        {phaseFindingCount(phase) === 0
                          ? t('cascade.phaseResult.noFindings')
                          : t('cascade.phaseResult.findings', { count: phaseFindingCount(phase) })}
                        · {t('cascade.phaseResult.checks', { count: phase.results.length })}
                        · {formatDuration(phaseDurationMs(phase))}
                      </span>
                      <span class={['sk-status-pill', phaseTone(phase.state)]}>
                        {t(`cascade.state.${phase.state}` as TranslationKey)}
                      </span>
                    </div>

                    {#if phase.skipReason}
                      <div class="sk-skip-reason">{phase.skipReason}</div>
                    {/if}

                    {#each phase.results.filter((r) => showAllProbes || viewMode === 'advanced' || r.status === 'DS_CONFIRMED' || r.status === 'DS_INDETERMINATE') as res (res.probeId)}
                      <FindingCard
                        result={res}
                        advanced={viewMode === 'advanced'}
                        readOnly={importedReadOnly}
                        onRepairCompleted={() => void refreshAll()}
                      />
                    {/each}
                  </div>
                </div>
              {/each}
            </div>
          {/if}
        </section>
      {:else if activeTab === 'tools'}
        <section class="sk-section">
          <div class="sk-section-head">
            <div>
              <h1 class="sk-section-title">{t('tools.placeholderTitle')}</h1>
              <p class="sk-meta-text">{t('tools.placeholderBody')}</p>
            </div>
            <button
              type="button"
              class="sk-pill-btn subtle"
              onclick={() => void refreshAll()}
              disabled={loading}
            >
              <Icon name="refresh" size={16} />
              <span>{t('spike.runChecks')}</span>
            </button>
          </div>

          <ToolboxView
            advanced={viewMode === 'advanced'}
            recentToolRuns={storage?.toolRuns ?? []}
            onToolCompleted={() => void refreshAll()}
          />

          <div class="sk-subhead" style="margin-top: 20px;">{t('spike.sectionTitle')}</div>

          {#if spike}
            <div class="sk-row-list">
              <!-- SQLite Status -->
              <div class="sk-list-row">
                <span class="sk-row-icon">
                  <Icon name="folder_open" size={20} />
                </span>
                <div class="sk-row-main">
                  <div class="sk-row-title">{t('spike.sqlite.title')}</div>
                  <div class="sk-row-desc">
                    {t('spike.sqlite.snapshots')}: {spike.snapshotCount} · {spike.storageMode}
                  </div>
                  {#if viewMode === 'advanced'}
                    <div class="sk-code-line">{spike.sqlitePath}</div>
                  {/if}
                </div>
                <span class={['sk-status-pill', { ok: spike.sqliteOk, err: !spike.sqliteOk }]}>
                  {spike.sqliteOk ? t('spike.sqlite.ok') : t('spike.sqlite.fail')}
                </span>
              </div>

              <!-- Network Interfaces -->
              <div class="sk-list-row column">
                <div class="sk-row-top">
                  <span class="sk-row-icon"><Icon name="router" size={20} /></span>
                  <div class="sk-row-main">
                    <div class="sk-row-title">{t('spike.network.title')}</div>
                    <div class="sk-row-desc">
                      {spike.networkReadNote} ({spike.networkAdapters.length})
                    </div>
                  </div>
                  <div class="sk-row-actions">
                    <button
                      type="button"
                      class="sk-link-btn"
                      onclick={() => (showNetworkEvidence = !showNetworkEvidence)}
                    >
                      {showNetworkEvidence ? t('evidence.hide') : t('evidence.show')}
                    </button>
                    <span class={['sk-status-pill', { ok: spike.networkReadOk, warn: !spike.networkReadOk }]}>
                      {spike.networkReadOk ? t('status.ok') : t('status.warn')}
                    </span>
                  </div>
                </div>
                {#if showNetworkEvidence && spike.networkAdapters.length > 0}
                  <div class="sk-evidence-box">
                    {#each spike.networkAdapters.slice(0, 6) as adapter}
                      <div class="sk-evidence-row">
                        <strong>{adapter.name}</strong> ({adapter.interfaceType}, {adapter.operStatus}, MTU {adapter.mtu ?? 'n/a'})
                        — IPv4: {adapter.ipv4Addresses.join(', ') || 'none'}
                        | DNS: {adapter.dnsServers.join(', ') || 'none'}
                      </div>
                    {/each}
                  </div>
                {/if}
              </div>

              <!-- Event Log -->
              <div class="sk-list-row column">
                <div class="sk-row-top">
                  <span class="sk-row-icon"><Icon name="history" size={20} /></span>
                  <div class="sk-row-main">
                    <div class="sk-row-title">{t('spike.eventLog.title')}</div>
                    <div class="sk-row-desc">
                      {spike.eventLogNote} ({spike.recentEvents.length})
                    </div>
                  </div>
                  <div class="sk-row-actions">
                    {#if spike.recentEvents.length > 0}
                      <button
                        type="button"
                        class="sk-link-btn"
                        onclick={() => (showEventEvidence = !showEventEvidence)}
                      >
                        {showEventEvidence ? t('evidence.hide') : t('evidence.show')}
                      </button>
                    {/if}
                    <span class={['sk-status-pill', { ok: spike.eventLogReadOk, warn: !spike.eventLogReadOk }]}>
                      {spike.eventLogReadOk ? t('status.ok') : t('status.warn')}
                    </span>
                  </div>
                </div>
                {#if showEventEvidence && spike.recentEvents.length > 0}
                  <div class="sk-evidence-box">
                    {#each spike.recentEvents.slice(0, 5) as ev}
                      <div class="sk-evidence-row">
                        [{ev.level}] {ev.messagePreview} — {ev.timeCreated}
                      </div>
                    {/each}
                  </div>
                {/if}
              </div>

              <!-- Windows Guided UAC Spike -->
              <div class="sk-list-row column">
                <div class="sk-row-top">
                  <span class="sk-row-icon"><Icon name="shield" size={20} /></span>
                  <div class="sk-row-main">
                    <div class="sk-row-title">{t('spike.uac.title')}</div>
                    <div class="sk-row-desc">
                      {spike.uacStatus.supported ? t('spike.uac.desc') : t('spike.uac.unsupported')}
                    </div>
                  </div>
                  <span class="sk-status-pill primary">RR_ROLLBACK</span>
                </div>

                {#if spike.uacStatus.supported}
                  <div class="sk-uac-box">
                    <div class="sk-code-line">
                      {t('spike.uac.currentState')}: {spike.uacStatus.registryPath}\{spike.uacStatus.valueName} = {spike.uacStatus.currentState}
                    </div>
                    <div class="sk-code-line">
                      {t('spike.uac.previewTitle')}: {spike.uacStatus.currentState} -&gt; {spike.uacStatus.currentState === 'enabled' ? 'not_present' : 'enabled'}
                    </div>
                    <label class="sk-checkbox-row">
                      <input type="checkbox" bind:checked={uacConfirmed} />
                      <span>{t('spike.uac.confirmCheckbox')}</span>
                    </label>
                    <div class="sk-btn-row">
                      <button
                        type="button"
                        class="sk-pill-btn primary"
                        disabled={!uacConfirmed || uacBusy || spike.uacStatus.currentState === 'enabled'}
                        onclick={() => void handleUacSpike('apply')}
                      >
                        <Icon name="shield" size={16} />
                        <span>{t('spike.uac.applyBtn')}</span>
                      </button>
                      <button
                        type="button"
                        class="sk-pill-btn subtle"
                        disabled={!uacConfirmed || uacBusy || spike.uacStatus.currentState !== 'enabled'}
                        onclick={() => void handleUacSpike('rollback')}
                      >
                        <Icon name="undo" size={16} />
                        <span>{t('spike.uac.rollbackBtn')}</span>
                      </button>
                    </div>
                    {#if uacResult}
                      <div class="sk-banner ok">
                        <Icon name="check_circle" size={18} />
                        <span>
                          {uacResult.message} ({uacResult.beforeState} -&gt; {uacResult.afterState}, verified={String(uacResult.verifiedByNonAdminRead)})
                        </span>
                      </div>
                    {/if}
                    {#if uacError}
                      <div class="sk-banner error">
                        <Icon name="error" size={18} />
                        <span>{uacError}</span>
                      </div>
                    {/if}
                  </div>
                {/if}
              </div>

              <!-- Android Bridge -->
              <div class="sk-list-row column">
                <div class="sk-row-top">
                  <span class="sk-row-icon"><Icon name="smartphone" size={20} /></span>
                  <div class="sk-row-main">
                    <div class="sk-row-title">{t('spike.android.title')}</div>
                    <div class="sk-row-desc">{spike.androidBridgeNote}</div>
                  </div>
                  <span class={['sk-status-pill', { ok: spike.androidSnapshot !== null, pending: spike.androidSnapshot === null }]}>
                    {spike.androidSnapshot ? t('status.ok') : t('status.pending')}
                  </span>
                </div>

                {#if env?.platform === 'android' || viewMode === 'advanced'}
                  <div class="sk-btn-row">
                    <button type="button" class="sk-pill-btn subtle" onclick={() => void handleAndroidPanel('internet')}>
                      <Icon name="settings" size={16} />
                      <span>{t('spike.android.openInternetPanel')}</span>
                    </button>
                    <button type="button" class="sk-pill-btn subtle" onclick={() => void handleAndroidPanel('wifi')}>
                      <Icon name="router" size={16} />
                      <span>{t('spike.android.openWifiPanel')}</span>
                    </button>
                    <button type="button" class="sk-pill-btn subtle" onclick={() => void handleAndroidPanel('print')}>
                      <Icon name="print" size={16} />
                      <span>{t('spike.android.openPrintPanel')}</span>
                    </button>
                    <button type="button" class="sk-pill-btn subtle" onclick={() => void handleToggleFgService()}>
                      <Icon name="play_arrow" size={16} />
                      <span>{fgRunning ? t('spike.android.fgStop') : t('spike.android.fgStart')}</span>
                    </button>
                  </div>
                  {#if androidActionNote}
                    <div class="sk-code-line">{androidActionNote}</div>
                  {/if}
                {/if}
              </div>
            </div>
          {/if}
        </section>
      {:else if activeTab === 'log'}
        <!-- Report Export & Read-Only Technician Import -->
        <section class="sk-section">
          <ReportPanel
            selectedRunId={activeRun?.id ?? storage?.runs[0]?.id ?? ''}
            platform={env?.platform ?? 'windows'}
            onImportedRun={(run) => {
              activeRun = run;
              importedReadOnly = true;
              showAllProbes = true;
              activeTab = 'cascade';
            }}
          />

          <div class="sk-banner info" style="flex-wrap: wrap; margin-bottom: 16px;">
            <Icon name="info" size={18} />
            <div class="sk-row-main" style="min-width: 220px;">
              <strong>{t('update.title')} (v{CURRENT_APP_VERSION})</strong>
              <p class="sk-banner-sub">{updateResult ? updateResult.message : t('update.desc')}</p>
            </div>
            <button
              type="button"
              class="sk-pill-btn subtle"
              disabled={updateBusy}
              onclick={() => void handleManualUpdateCheck()}
            >
              <span>{updateBusy ? t('update.checking') : t('update.btn')}</span>
            </button>
          </div>
        </section>

        <!-- Rollback Center -->
        <section class="sk-section">
          <h1 class="sk-section-title">{t('log.rollbackTitle')}</h1>
          {#if rollbackNotice}
            <div class="sk-banner ok">
              <Icon name="check_circle" size={18} />
              <span>{rollbackNotice.message} ({rollbackNotice.outcomeCode})</span>
            </div>
          {/if}
          {#if rollbackErr}
            <div class="sk-banner error">
              <Icon name="error" size={18} />
              <span>{rollbackErr}</span>
            </div>
          {/if}

          {#if !storage || storage.rollbackEntries.length === 0}
            <p class="sk-meta-text">{t('log.empty')}</p>
          {:else}
            <div class="sk-row-list">
              {#each storage.rollbackEntries as rb (rb.id)}
                <div class="sk-list-row">
                  <span class="sk-row-icon"><Icon name="undo" size={18} /></span>
                  <div class="sk-row-main">
                    <div class="sk-row-title">{rb.actionId}</div>
                    <div class="sk-row-desc">
                      {formatTime(rb.createdAt)} · {rb.beforePayloadJson} -&gt; {rb.afterPayloadJson}
                    </div>
                  </div>
                  {#if rb.revertedAt}
                    <span class="sk-status-pill ok">{t('log.reverted')}</span>
                  {:else}
                    <button
                      type="button"
                      class="sk-pill-btn subtle"
                      onclick={() => void handleRevertRollback(rb.id)}
                    >
                      <Icon name="undo" size={15} />
                      <span>{t('log.revertBtn')}</span>
                    </button>
                  {/if}
                </div>
              {/each}
            </div>
          {/if}
        </section>

        <!-- Snapshot Diff -->
        <section class="sk-section">
          <h2 class="sk-section-title">{t('log.diffTitle')}</h2>
          {#if activeDiff}
            <p class="sk-meta-text" data-testid="history-changes-summary">
              {t('cascade.changes.title')}:
              {t('cascade.changes.new', { count: activeDiff.newFindings.length })} ·
              {t('cascade.changes.resolved', { count: activeDiff.resolvedFindings.length })} ·
              {t('cascade.changes.unchanged', { count: activeDiff.unchangedFindings.length })}
            </p>
          {/if}
          {#if runSelectOptions.length < 2}
            <p class="sk-meta-text">{t('log.diffNeedTwo')}</p>
          {:else}
            <div class="sk-hero-controls">
              <CustomSelect
                options={runSelectOptions}
                value={diffOlderId || runSelectOptions[1].value}
                ariaLabel={t('log.diffOlder')}
                onChange={(v) => (diffOlderId = v)}
              />
              <CustomSelect
                options={runSelectOptions}
                value={diffNewerId || runSelectOptions[0].value}
                ariaLabel={t('log.diffNewer')}
                onChange={(v) => (diffNewerId = v)}
              />
              <button
                type="button"
                class="sk-pill-btn primary"
                onclick={() => void runDiffComparison()}
              >
                <Icon name="timeline" size={16} />
                <span>{t('log.diffCompare')}</span>
              </button>
            </div>

            {#if activeDiff}
              <div class="sk-banner info" data-testid="diff-verdict">
                <strong>
                  {#if activeDiff.resolvedFindings.length > activeDiff.newFindings.length}
                    {t('log.diffVerdictImproved', { resolved: activeDiff.resolvedFindings.length, newCount: activeDiff.newFindings.length })}
                  {:else if activeDiff.newFindings.length > activeDiff.resolvedFindings.length}
                    {t('log.diffVerdictWorse', { resolved: activeDiff.resolvedFindings.length, newCount: activeDiff.newFindings.length })}
                  {:else}
                    {t('log.diffVerdictSame')}
                  {/if}
                </strong>
              </div>
              <div class="sk-diff-grid" data-testid="snapshot-diff-panel">
                <div class="sk-diff-col">
                  <div class="sk-subhead">{t('log.diffNew')} ({activeDiff.newFindings.length})</div>
                  {#each activeDiff.newFindings as item (item.probeId)}
                    <div class="sk-banner error">
                      <span>{t(item.titleKey as TranslationKey)} ({item.currentStatus})</span>
                    </div>
                  {/each}
                </div>
                <div class="sk-diff-col">
                  <div class="sk-subhead">{t('log.diffResolved')} ({activeDiff.resolvedFindings.length})</div>
                  {#each activeDiff.resolvedFindings as item (item.probeId)}
                    <div class="sk-banner ok">
                      <span>{t(item.titleKey as TranslationKey)}</span>
                    </div>
                  {/each}
                </div>
                <div class="sk-diff-col">
                  <div class="sk-subhead">{t('log.diffUnchanged')} ({activeDiff.unchangedFindings.length})</div>
                  {#each activeDiff.unchangedFindings as item (item.probeId)}
                    <div class="sk-banner info">
                      <span>{t(item.titleKey as TranslationKey)}</span>
                    </div>
                  {/each}
                </div>
                <div class="sk-diff-col">
                  <div class="sk-subhead">{t('log.diffTrends')} ({activeDiff.worseningTrends.length})</div>
                  {#each activeDiff.worseningTrends as trend (trend.probeId + trend.evidenceKey)}
                    <div class="sk-banner error">
                      <span>
                        {trend.label}: {trend.previousValue} -&gt; {trend.currentValue} (+{trend.delta})
                      </span>
                    </div>
                  {/each}
                </div>
              </div>
            {/if}
          {/if}
        </section>

        <!-- Run History -->
        <section class="sk-section">
          <h2 class="sk-section-title">{t('log.runsTitle')}</h2>
          {#if !storage || storage.runs.length === 0}
            <p class="sk-meta-text">{t('log.empty')}</p>
          {:else}
            <div class="sk-row-list">
              {#each storage.runs as run (run.id)}
                <div class="sk-list-row">
                  <span class="sk-row-icon"><Icon name="timeline" size={18} /></span>
                  <div class="sk-row-main">
                    <div class="sk-row-title">{run.mode} ({run.targetDomain})</div>
                    <div class="sk-row-desc">
                      {formatTime(run.createdAt)} · {run.confirmedCount} findings · {run.skippedPhases} skipped phases
                    </div>
                  </div>
                  <button
                    type="button"
                    class="sk-link-btn"
                    onclick={() => void openStoredRun(run.id)}
                  >
                    {t('log.loadRun')}
                  </button>
                </div>
              {/each}
            </div>
          {/if}
        </section>

        <!-- Audit Log -->
        <section class="sk-section">
          <h2 class="sk-section-title">{t('log.auditTitle')}</h2>
          {#if !storage || storage.auditLog.length === 0}
            <p class="sk-meta-text">{t('log.empty')}</p>
          {:else}
            <div class="sk-row-list">
              {#each storage.auditLog as item (item.id)}
                <div class="sk-list-row">
                  <span class="sk-row-icon"><Icon name="shield" size={18} /></span>
                  <div class="sk-row-main">
                    <div class="sk-row-title">{item.actionId} ({item.risk})</div>
                    <div class="sk-row-desc">
                      {item.beforeState} -&gt; {item.afterState} · {formatTime(item.timestamp)}
                    </div>
                  </div>
                  <span class={['sk-status-pill', { ok: item.verificationPassed === true, warn: item.verificationPassed !== true }]}>
                    {item.outcome}
                  </span>
                </div>
              {/each}
            </div>
          {/if}
        </section>
      {/if}
    </main>
  </div>

  <!-- Mobile / Android Bottom Navigation -->
  <nav class="sk-bottom-nav" aria-label={t('app.name')}>
    {#each navItems as item (item.id)}
      <button
        type="button"
        class={['sk-bottom-btn', { active: activeTab === item.id }]}
        aria-current={activeTab === item.id ? 'page' : undefined}
        onclick={() => (activeTab = item.id)}
      >
        <span class="sk-bottom-pill">
          <Icon name={item.icon} size={20} />
        </span>
        <span class="sk-bottom-label">{t(item.labelKey)}</span>
      </button>
    {/each}
  </nav>
</div>

<style>
  .sk-shell {
    display: flex;
    min-height: 100vh;
    background-color: var(--bg-canvas);
    color: var(--text-primary);
  }

  /* 64px Desktop Icon Rail */
  .sk-rail {
    width: var(--rail-width);
    flex-shrink: 0;
    display: flex;
    flex-direction: column;
    align-items: center;
    padding: 16px 0;
    gap: 18px;
  }

  .sk-rail-brand {
    width: 44px;
    height: 44px;
    display: flex;
    align-items: center;
    justify-content: center;
    border-radius: 14px;
  }

  .sk-rail-nav {
    display: flex;
    flex-direction: column;
    gap: 8px;
    align-items: center;
  }

  .sk-rail-btn {
    width: 44px;
    height: 36px;
    border: none;
    border-radius: var(--radius-pill);
    background-color: transparent;
    color: var(--text-secondary);
    display: flex;
    align-items: center;
    justify-content: center;
    transition: background-color var(--motion-fast) var(--ease-out),
      color var(--motion-fast) var(--ease-out);
  }

  .sk-rail-btn:hover {
    background-color: var(--surface-hover);
    color: var(--text-primary);
  }

  .sk-rail-btn.active {
    background-color: var(--surface-rail-active);
    color: var(--accent-primary-ink);
  }

  /* Body & Header */
  .sk-body {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    padding: 12px 16px 16px 0;
    gap: 12px;
  }

  .sk-header {
    display: flex;
    align-items: center;
    gap: 12px;
    flex-wrap: wrap;
  }

  .sk-brand-mobile {
    display: none;
    align-items: center;
    gap: 8px;
  }

  .sk-brand-name {
    font-size: 16px;
    font-weight: 700;
    letter-spacing: -0.01em;
  }

  /* Pill Search */
  .sk-search-wrap {
    position: relative;
    flex: 1;
    min-width: 220px;
    max-width: 560px;
  }

  .sk-search-pill {
    display: flex;
    align-items: center;
    gap: 10px;
    height: 44px;
    padding: 0 14px;
    border-radius: var(--radius-pill);
    background-color: var(--surface-panel);
    border: 1px solid var(--border-subtle);
    color: var(--text-secondary);
    transition: border-color var(--motion-fast) var(--ease-out);
  }

  .sk-search-pill:focus-within {
    border-color: var(--accent-primary);
  }

  .sk-search-input {
    flex: 1;
    min-width: 0;
    border: none;
    background: transparent;
    color: var(--text-primary);
    font-size: 14px;
    outline: none;
  }

  .sk-search-input::placeholder {
    color: var(--text-secondary);
  }

  .sk-kbd {
    font-family: var(--font-mono);
    font-size: 11px;
    padding: 2px 7px;
    border-radius: 6px;
    border: 1px solid var(--border-subtle);
    background-color: var(--surface-subtle);
    color: var(--text-secondary);
  }

  .sk-search-popover {
    position: absolute;
    top: calc(100% + 6px);
    left: 0;
    right: 0;
    padding: 8px;
    border-radius: 18px;
    border: 1px solid var(--border-subtle);
    background-color: var(--surface-popover);
    box-shadow: var(--shadow-popover);
    z-index: 60;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .sk-search-empty {
    padding: 12px;
    color: var(--text-secondary);
    font-size: 13px;
  }

  .sk-search-item {
    display: flex;
    align-items: center;
    gap: 10px;
    width: 100%;
    padding: 9px 12px;
    border: none;
    border-radius: 12px;
    background: transparent;
    text-align: left;
    color: var(--text-primary);
  }

  .sk-search-item:hover {
    background-color: var(--surface-hover);
  }

  .sk-search-item-text {
    display: flex;
    flex-direction: column;
  }

  .sk-search-item-title {
    font-size: 13px;
    font-weight: 500;
  }

  .sk-search-item-desc {
    font-size: 12px;
    color: var(--text-secondary);
  }

  .sk-header-actions {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-left: auto;
    flex-wrap: wrap;
  }

  /* Single Main Panel (~24px radius, sections & rows inside) */
  .sk-panel {
    flex: 1;
    background-color: var(--surface-panel);
    border-radius: var(--radius-panel);
    box-shadow: var(--shadow-panel);
    padding: 24px 28px;
    display: flex;
    flex-direction: column;
    gap: 28px;
  }

  .sk-section {
    display: flex;
    flex-direction: column;
    gap: 14px;
    padding-bottom: 24px;
    border-bottom: 1px solid var(--border-subtle);
  }

  .sk-section:last-child {
    border-bottom: none;
    padding-bottom: 0;
  }

  .sk-section-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
  }

  .sk-section-title {
    margin: 0;
    font-size: 16px;
    font-weight: 600;
    letter-spacing: -0.01em;
  }

  .sk-subhead {
    font-size: 12px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--text-secondary);
    margin-top: 4px;
  }

  .sk-meta-text {
    margin: 2px 0 0;
    font-size: 12px;
    color: var(--text-secondary);
  }

  .sk-env-pills {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    align-items: center;
  }

  .sk-pill-chip {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 6px 12px;
    border-radius: var(--radius-pill);
    background-color: var(--surface-subtle);
    font-size: 12.5px;
    color: var(--text-primary);
  }

  .sk-pill-chip.ok {
    background-color: var(--status-ok-bg);
    color: var(--status-ok-ink);
  }

  .sk-pill-chip.warn {
    background-color: var(--status-warn-bg);
    color: var(--status-warn-ink);
  }

  .sk-chip-k {
    opacity: 0.78;
  }

  .sk-chip-v {
    font-weight: 500;
  }

  .sk-hero-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    flex-wrap: wrap;
  }

  .sk-hero-controls {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .sk-hero-title {
    margin: 0;
    font-size: 20px;
    font-weight: 600;
    letter-spacing: -0.015em;
  }

  .sk-hero-sub {
    margin: 4px 0 0;
    font-size: 13.5px;
    color: var(--text-secondary);
    max-width: 680px;
  }

  /* Vertical Cascade Timeline */
  .sk-timeline {
    display: flex;
    flex-direction: column;
    gap: 16px;
    margin-top: 6px;
  }

  .sk-phase-node {
    display: flex;
    gap: 14px;
    align-items: flex-start;
  }

  .sk-phase-dot {
    width: 30px;
    height: 30px;
    border-radius: 50%;
    flex-shrink: 0;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 12.5px;
    font-weight: 700;
    background-color: var(--surface-subtle);
    color: var(--text-secondary);
  }

  .sk-phase-dot.ok {
    background-color: var(--status-ok-bg);
    color: var(--status-ok-ink);
  }

  .sk-phase-dot.warn {
    background-color: var(--status-warn-bg);
    color: var(--status-warn-ink);
  }

  .sk-phase-dot.err {
    background-color: var(--status-err-bg);
    color: var(--status-err-ink);
  }

  .sk-phase-dot.primary {
    background-color: var(--accent-primary-soft);
    color: var(--accent-primary-ink);
  }

  .sk-phase-content {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding-bottom: 14px;
    border-bottom: 1px solid var(--border-subtle);
  }

  .sk-phase-node:last-child .sk-phase-content {
    border-bottom: none;
    padding-bottom: 0;
  }

  .sk-phase-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }

  .sk-phase-title {
    font-size: 14.5px;
    font-weight: 600;
  }

  .sk-skip-reason {
    font-size: 12.5px;
    color: var(--text-secondary);
    font-style: italic;
  }

  /* Diff Grid */
  .sk-diff-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 12px;
  }

  .sk-diff-col {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  /* Pill Buttons */
  .sk-pill-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 8px;
    height: 38px;
    padding: 0 18px;
    border-radius: var(--radius-pill);
    border: 1px solid transparent;
    font-size: 13.5px;
    font-weight: 500;
    transition: background-color var(--motion-fast) var(--ease-out),
      opacity var(--motion-fast) var(--ease-out);
  }

  .sk-pill-btn.primary {
    background-color: var(--accent-primary);
    color: var(--text-on-accent);
  }

  .sk-pill-btn.primary:hover:not(:disabled) {
    background-color: var(--accent-primary-hover);
  }

  .sk-pill-btn.subtle {
    background-color: var(--surface-subtle);
    border-color: var(--border-subtle);
    color: var(--text-primary);
  }

  .sk-pill-btn.subtle:hover:not(:disabled) {
    background-color: var(--surface-hover);
  }

  .sk-pill-btn:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  .sk-link-btn {
    border: none;
    background: transparent;
    color: var(--accent-primary);
    font-size: 12.5px;
    font-weight: 500;
    padding: 4px 8px;
    border-radius: 8px;
  }

  .sk-link-btn:hover {
    background-color: var(--accent-primary-soft);
  }

  /* Clean Rows inside Panel */
  .sk-row-list {
    display: flex;
    flex-direction: column;
    border-top: 1px solid var(--border-subtle);
  }

  .sk-list-row {
    display: flex;
    align-items: center;
    gap: 14px;
    padding: 12px 10px;
    border: none;
    border-bottom: 1px solid var(--border-subtle);
    background: transparent;
    text-align: left;
    width: 100%;
    transition: background-color var(--motion-fast) var(--ease-out);
  }

  .sk-list-row.column {
    flex-direction: column;
    align-items: stretch;
    gap: 10px;
  }

  .sk-row-top {
    display: flex;
    align-items: center;
    gap: 14px;
    width: 100%;
    flex-wrap: wrap;
  }

  .sk-list-row.clickable:hover {
    background-color: var(--surface-subtle);
  }

  .sk-row-icon {
    width: 36px;
    height: 36px;
    border-radius: 12px;
    background-color: var(--surface-subtle);
    color: var(--accent-primary);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }

  .sk-row-main {
    flex: 1;
    min-width: 160px;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .sk-row-title {
    font-size: 14px;
    font-weight: 500;
    color: var(--text-primary);
  }

  .sk-row-desc {
    font-size: 12.5px;
    color: var(--text-secondary);
  }

  .sk-row-actions {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-left: auto;
  }

  /* Pastel Status Pills */
  .sk-status-pill {
    display: inline-flex;
    align-items: center;
    padding: 4px 11px;
    border-radius: var(--radius-pill);
    font-size: 12px;
    font-weight: 500;
    white-space: nowrap;
  }

  .sk-status-pill.ok {
    background-color: var(--status-ok-bg);
    color: var(--status-ok-ink);
  }

  .sk-status-pill.warn {
    background-color: var(--status-warn-bg);
    color: var(--status-warn-ink);
  }

  .sk-status-pill.err {
    background-color: var(--status-err-bg);
    color: var(--status-err-ink);
  }

  .sk-status-pill.primary {
    background-color: var(--accent-primary-soft);
    color: var(--accent-primary-ink);
  }

  .sk-status-pill.pending {
    background-color: var(--surface-subtle);
    color: var(--text-secondary);
  }

  /* Banners & Evidence */
  .sk-limit-list {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .sk-banner {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    padding: 10px 14px;
    border-radius: 14px;
    font-size: 13px;
  }

  .sk-banner.info {
    background-color: var(--accent-primary-soft);
    color: var(--accent-primary-ink);
  }

  .sk-banner.ok {
    background-color: var(--status-ok-bg);
    color: var(--status-ok-ink);
  }

  .sk-banner.error {
    background-color: var(--status-err-bg);
    color: var(--status-err-ink);
  }

  .sk-banner-sub {
    margin: 2px 0 0;
    font-size: 12.5px;
    opacity: 0.9;
  }

  .sk-evidence-box,
  .sk-uac-box {
    margin-left: 50px;
    padding: 12px 14px;
    border-radius: 14px;
    background-color: var(--surface-subtle);
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .sk-evidence-row,
  .sk-code-line {
    font-family: var(--font-mono);
    font-size: 12px;
    color: var(--text-secondary);
    word-break: break-word;
  }

  .sk-checkbox-row {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 13px;
    cursor: pointer;
  }

  .sk-btn-row {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
  }

  /* Mobile Bottom Navigation */
  .sk-bottom-nav {
    display: none;
  }

  @media (max-width: 768px) {
    .sk-shell {
      overflow-x: hidden;
      max-width: 100%;
    }

    .sk-rail {
      display: none;
    }

    .sk-brand-mobile {
      display: inline-flex;
    }

    .sk-search-wrap {
      min-width: 0;
      max-width: none;
      flex: 1 1 100%;
      order: 3;
    }

    .sk-header {
      gap: 8px;
      justify-content: space-between;
    }

    .sk-header-actions {
      gap: 6px;
      margin-left: 0;
    }

    .sk-kbd,
    .sk-hide-xs {
      display: none;
    }

    .sk-body {
      padding: 10px 10px 80px;
      width: 100%;
      max-width: 100%;
    }

    .sk-panel {
      border-radius: 20px;
      padding: 16px;
      width: 100%;
      max-width: 100%;
      overflow-x: hidden;
    }

    .sk-pill-chip {
      max-width: 100%;
      flex-wrap: wrap;
    }

    .sk-row-main {
      min-width: 0;
    }

    .sk-evidence-box,
    .sk-uac-box {
      margin-left: 0;
    }

    .sk-bottom-nav {
      position: fixed;
      left: 0;
      right: 0;
      bottom: 0;
      height: 66px;
      background-color: var(--surface-panel);
      border-top: 1px solid var(--border-subtle);
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      align-items: center;
      padding: 4px 6px env(safe-area-inset-bottom, 4px);
      z-index: 50;
    }

    .sk-bottom-btn {
      border: none;
      background: transparent;
      display: flex;
      flex-direction: column;
      align-items: center;
      gap: 3px;
      color: var(--text-secondary);
      padding: 4px 2px;
      min-width: 0;
    }

    .sk-bottom-pill {
      width: 48px;
      height: 28px;
      border-radius: var(--radius-pill);
      display: inline-flex;
      align-items: center;
      justify-content: center;
      transition: background-color var(--motion-fast) var(--ease-out);
    }

    .sk-bottom-btn.active {
      color: var(--accent-primary-ink);
      font-weight: 600;
    }

    .sk-bottom-btn.active .sk-bottom-pill {
      background-color: var(--surface-rail-active);
    }

    .sk-bottom-label {
      font-size: 11px;
      max-width: 100%;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
  }

  .sk-progress, .sk-run-status, .sk-completion-toast {
    display: flex; align-items: center; gap: 12px; flex-wrap: wrap;
    border-radius: var(--radius-section); padding: 14px 16px; margin-bottom: 14px;
    background-color: var(--accent-primary-soft); color: var(--text-primary);
  }
  .sk-progress { flex-direction: column; align-items: stretch; }
  .sk-progress-head, .sk-progress-meta { display: flex; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
  .sk-progress-meta { color: var(--text-secondary); font-size: 12.5px; }
  .sk-progress-track { height: 8px; border-radius: var(--radius-pill); background-color: var(--surface-panel); overflow: hidden; }
  .sk-progress-fill { height: 100%; border-radius: inherit; background-color: var(--accent-primary); transition: width var(--motion-base) var(--ease-out); }
  .sk-run-status.ok { background-color: var(--status-ok-bg); }
  .sk-run-status.warn { background-color: var(--status-warn-bg); }
  .sk-run-status-icon { color: var(--status-ok-ink); display: flex; }
  .sk-run-status.warn .sk-run-status-icon { color: var(--status-warn-ink); }
  .sk-completion-toast { width: 100%; border: 0; text-align: left; background-color: var(--status-ok-bg); box-shadow: var(--shadow-panel); }
  .sk-phase-result { display: inline-flex; align-items: center; gap: 5px; color: var(--text-secondary); font-size: 12.5px; margin-left: auto; }
  .sk-phase-result :global(svg) { color: var(--status-ok-ink); }
</style>
