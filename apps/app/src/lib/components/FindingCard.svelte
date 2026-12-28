<script lang="ts">
  import Icon from './Icon.svelte';
  import { t, type TranslationKey } from '../i18n';
  import {
    executeRepairAction,
    type ProbeResult,
    type RepairExecutionOutcome,
  } from '../api/bridge';

  let {
    result,
    advanced = false,
    readOnly = false,
    onRepairCompleted,
  }: {
    result: ProbeResult;
    advanced?: boolean;
    readOnly?: boolean;
    onRepairCompleted?: () => void;
  } = $props();

  let showEvidence = $state(false);
  let guidedConfirmed = $state(false);
  let busy = $state(false);
  let outcome = $state<RepairExecutionOutcome | null>(null);
  let repairErr = $state<string | null>(null);
  let copied = $state(false);

  const evidenceExpanded = $derived(advanced || showEvidence);

  function statusTone(status: ProbeResult['status']): 'err' | 'warn' | 'ok' | 'pending' {
    if (status === 'DS_CONFIRMED') return result.severity === 'critical' ? 'err' : 'warn';
    if (status === 'DS_INDETERMINATE') return 'warn';
    if (status === 'DS_REJECTED') return 'ok';
    return 'pending';
  }

  function riskTone(risk: 'RR_NORISK' | 'RR_ROLLBACK' | 'RR_NOROLLBACK'): 'ok' | 'primary' | 'warn' {
    if (risk === 'RR_NORISK') return 'ok';
    if (risk === 'RR_ROLLBACK') return 'primary';
    return 'warn';
  }

  async function triggerRepair() {
    if (!result.repair) return;
    busy = true;
    repairErr = null;
    try {
      const confirmed = result.repair.risk === 'RR_ROLLBACK' ? guidedConfirmed : true;
      const res = await executeRepairAction(result.repair.actionId, confirmed);
      outcome = res;
      guidedConfirmed = false;
      onRepairCompleted?.();
    } catch (err) {
      repairErr = String(err);
    } finally {
      busy = false;
    }
  }

  async function copyEvidence() {
    const payload = JSON.stringify(
      {
        probeId: result.probeId,
        status: result.status,
        evidence: result.evidence,
        indeterminateReason: result.indeterminateReason,
      },
      null,
      2,
    );
    try {
      await navigator.clipboard?.writeText(payload);
      copied = true;
      setTimeout(() => {
        copied = false;
      }, 1500);
    } catch {
      // Clipboard may be unavailable in headless test environments
    }
  }
</script>

<article
  class={['sk-finding', { confirmed: result.status === 'DS_CONFIRMED', critical: result.severity === 'critical' && result.status === 'DS_CONFIRMED' }]}
  data-testid={`finding-${result.probeId}`}
>
  <div class="sk-finding-head">
    <div class="sk-finding-title-wrap">
      <div class="sk-finding-title">{t(result.titleKey as TranslationKey)}</div>
      <div class="sk-finding-cause">{t(result.causeKey as TranslationKey)}</div>
    </div>

    <div class="sk-finding-badges">
      <span class="sk-pill subtle">{t(`finding.freq.${result.frequency}` as TranslationKey)}</span>
      {#if result.repair}
        <span class={['sk-pill', riskTone(result.repair.risk)]}>
          {t(`finding.risk.${result.repair.risk}` as TranslationKey)}
        </span>
      {/if}
      <span class={['sk-pill', statusTone(result.status)]}>{result.status}</span>
    </div>
  </div>

  {#if result.indeterminateReason}
    <div class="sk-note">{result.indeterminateReason}</div>
  {/if}

  {#if result.status === 'DS_CONFIRMED'}
    <div class="sk-remediation">{t(result.remediationKey as TranslationKey)}</div>
  {/if}

  {#if result.repair && result.status === 'DS_CONFIRMED' && !readOnly}
    <div class="sk-repair-box">
      <div class="sk-repair-meta">
        <strong>{t(result.repair.titleKey as TranslationKey)}</strong>
        <span class="sk-repair-desc">{t(result.repair.descriptionKey as TranslationKey)}</span>
      </div>

      {#if result.repair.risk === 'RR_ROLLBACK'}
        <div class="sk-preview-block">
          <div class="sk-preview-label">{t('finding.beforeAfter')}</div>
          <div class="sk-mono">Before: {result.repair.beforePreview}</div>
          <div class="sk-mono">After: {result.repair.afterPreview}</div>
        </div>
        <label class="sk-check">
          <input type="checkbox" bind:checked={guidedConfirmed} />
          <span>{t('finding.confirmGuided')}</span>
        </label>
        <div class="sk-actions">
          <button
            type="button"
            class="sk-btn blue"
            disabled={!guidedConfirmed || busy}
            onclick={() => void triggerRepair()}
          >
            <Icon name="shield" size={16} />
            <span>{t('finding.applyGuided')}</span>
          </button>
        </div>
      {:else if result.repair.risk === 'RR_NORISK'}
        <div class="sk-actions">
          <button
            type="button"
            class="sk-btn green"
            disabled={busy}
            onclick={() => void triggerRepair()}
          >
            <Icon name="check_circle" size={16} />
            <span>{t('finding.applyAuto')}</span>
          </button>
        </div>
      {:else}
        {#if result.repair.navigationSteps.length > 0}
          <ol class="sk-steps">
            {#each result.repair.navigationSteps as step}
              <li>{step}</li>
            {/each}
          </ol>
        {/if}
        <div class="sk-actions">
          <button
            type="button"
            class="sk-btn orange"
            disabled={busy}
            onclick={() => void triggerRepair()}
          >
            <Icon name="settings" size={16} />
            <span>{t('finding.openSettings')}</span>
          </button>
        </div>
      {/if}

      {#if outcome}
        <div class={['sk-outcome', outcome.verified ? 'ok' : 'warn']}>
          <Icon name={outcome.verified ? 'check_circle' : 'warning'} size={16} />
          <span>
            {outcome.verified ? t('finding.verifiedFixed') : t('finding.didNotHelp')} — {outcome.message}
          </span>
        </div>
      {/if}
      {#if repairErr}
        <div class="sk-outcome err">
          <Icon name="error" size={16} />
          <span>{repairErr}</span>
        </div>
      {/if}
    </div>
  {/if}

  {#if result.evidence.length > 0}
    <div class="sk-evidence-bar">
      <button type="button" class="sk-text-btn" onclick={() => (showEvidence = !showEvidence)}>
        {evidenceExpanded ? t('evidence.hide') : t('evidence.show')} ({result.evidence.length})
      </button>
      {#if evidenceExpanded}
        <button type="button" class="sk-text-btn" onclick={() => void copyEvidence()}>
          {copied ? t('finding.copied') : t('finding.copyEvidence')}
        </button>
      {/if}
    </div>

    {#if evidenceExpanded}
      <div class="sk-evidence-list">
        {#each result.evidence as ev (ev.key)}
          <div class="sk-mono">
            <strong>{ev.label}:</strong> {ev.value}
          </div>
        {/each}
      </div>
    {/if}
  {/if}
</article>

<style>
  .sk-finding {
    padding: 12px 14px;
    border-radius: 14px;
    background-color: var(--surface-subtle);
    border: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .sk-finding.confirmed {
    border-color: var(--accent-primary);
  }

  .sk-finding.critical {
    border-color: var(--status-err-ink);
  }

  .sk-finding-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }

  .sk-finding-title-wrap {
    flex: 1;
    min-width: 180px;
  }

  .sk-finding-title {
    font-size: 14px;
    font-weight: 600;
    color: var(--text-primary);
  }

  .sk-finding-cause,
  .sk-remediation,
  .sk-note {
    font-size: 12.5px;
    color: var(--text-secondary);
  }

  .sk-remediation {
    color: var(--text-primary);
  }

  .sk-finding-badges {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }

  .sk-pill {
    display: inline-flex;
    align-items: center;
    padding: 3px 10px;
    border-radius: var(--radius-pill);
    font-size: 11.5px;
    font-weight: 500;
  }

  .sk-pill.subtle,
  .sk-pill.pending {
    background-color: var(--surface-panel);
    color: var(--text-secondary);
    border: 1px solid var(--border-subtle);
  }

  .sk-pill.ok {
    background-color: var(--status-ok-bg);
    color: var(--status-ok-ink);
  }

  .sk-pill.primary {
    background-color: var(--accent-primary-soft);
    color: var(--accent-primary-ink);
  }

  .sk-pill.warn {
    background-color: var(--status-warn-bg);
    color: var(--status-warn-ink);
  }

  .sk-pill.err {
    background-color: var(--status-err-bg);
    color: var(--status-err-ink);
  }

  .sk-repair-box {
    padding: 10px 12px;
    border-radius: 12px;
    background-color: var(--surface-panel);
    border: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .sk-repair-meta {
    display: flex;
    flex-direction: column;
    gap: 2px;
    font-size: 13px;
  }

  .sk-repair-desc {
    font-size: 12px;
    color: var(--text-secondary);
  }

  .sk-preview-block {
    padding: 8px 10px;
    border-radius: 10px;
    background-color: var(--surface-subtle);
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .sk-preview-label {
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--text-secondary);
  }

  .sk-check {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 12.5px;
    cursor: pointer;
  }

  .sk-steps {
    margin: 0;
    padding-left: 18px;
    font-size: 12.5px;
    color: var(--text-primary);
    display: flex;
    flex-direction: column;
    gap: 3px;
  }

  .sk-actions {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
  }

  .sk-btn {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    height: 34px;
    padding: 0 15px;
    border-radius: var(--radius-pill);
    border: none;
    font-size: 12.5px;
    font-weight: 500;
  }

  .sk-btn.green {
    background-color: var(--status-ok-bg);
    color: var(--status-ok-ink);
  }

  .sk-btn.blue {
    background-color: var(--accent-primary);
    color: var(--text-on-accent);
  }

  .sk-btn.orange {
    background-color: var(--status-warn-bg);
    color: var(--status-warn-ink);
  }

  .sk-btn:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  .sk-outcome {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 8px 10px;
    border-radius: 10px;
    font-size: 12.5px;
  }

  .sk-outcome.ok {
    background-color: var(--status-ok-bg);
    color: var(--status-ok-ink);
  }

  .sk-outcome.warn {
    background-color: var(--status-warn-bg);
    color: var(--status-warn-ink);
  }

  .sk-outcome.err {
    background-color: var(--status-err-bg);
    color: var(--status-err-ink);
  }

  .sk-evidence-bar {
    display: flex;
    align-items: center;
    gap: 10px;
  }

  .sk-text-btn {
    border: none;
    background: transparent;
    color: var(--accent-primary);
    font-size: 12px;
    font-weight: 500;
    padding: 2px 6px;
    border-radius: 6px;
  }

  .sk-text-btn:hover {
    background-color: var(--accent-primary-soft);
  }

  .sk-evidence-list {
    padding: 8px 10px;
    border-radius: 10px;
    background-color: var(--surface-panel);
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .sk-mono {
    font-family: var(--font-mono);
    font-size: 11.5px;
    color: var(--text-secondary);
    word-break: break-word;
  }
</style>
