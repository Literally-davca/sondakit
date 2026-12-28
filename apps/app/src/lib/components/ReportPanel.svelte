<script lang="ts">
  import Icon from './Icon.svelte';
  import { t } from '../i18n';
  import {
    generateReportPreview,
    importTechnicianReport,
    saveReportFiles,
    shareReportAndroid,
    type AnonymizeOptions,
    type CascadeRun,
    type PlatformKind,
    type RenderedReportExport,
  } from '../api/bridge';

  let {
    selectedRunId = '',
    platform = 'windows',
    onImportedRun,
  }: {
    selectedRunId?: string;
    platform?: PlatformKind;
    onImportedRun?: (run: CascadeRun) => void;
  } = $props();

  let options = $state<AnonymizeOptions>({
    redactUsernames: true,
    redactFilePaths: true,
    redactSerialNumbers: true,
    redactPublicIps: true,
    redactWifiIdentifiers: true,
  });

  let preview = $state<RenderedReportExport | null>(null);
  let busy = $state(false);
  let notice = $state<string | null>(null);
  let errMsg = $state<string | null>(null);

  async function buildPreview() {
    if (!selectedRunId) {
      errMsg = 'Select or run a diagnostic first.';
      return;
    }
    busy = true;
    errMsg = null;
    notice = null;
    try {
      preview = await generateReportPreview(selectedRunId, options);
    } catch (e) {
      errMsg = String(e);
    } finally {
      busy = false;
    }
  }

  async function saveLocally() {
    if (!selectedRunId) return;
    busy = true;
    errMsg = null;
    try {
      const files = await saveReportFiles(selectedRunId, options);
      notice = `${t('report.savedOk')}: ${files.join(', ')}`;
    } catch (e) {
      errMsg = String(e);
    } finally {
      busy = false;
    }
  }

  function triggerDownload(filename: string, content: string, mime: string) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  async function handleAndroidShare() {
    if (!preview) return;
    try {
      const res = await shareReportAndroid('Sondakit Diagnostic Report', preview.jsonContent);
      notice = res.note;
    } catch (e) {
      errMsg = String(e);
    }
  }

  async function handleImportFile(event: Event) {
    const input = event.target as HTMLInputElement;
    const file = input.files?.[0];
    if (!file) return;
    errMsg = null;
    notice = null;
    try {
      const text = await file.text();
      const imported = await importTechnicianReport(text);
      onImportedRun?.(imported.run);
      notice = `Imported read-only report (${imported.generatedAt}).`;
    } catch (e) {
      errMsg = String(e);
    } finally {
      input.value = '';
    }
  }
</script>

<div class="sk-report-card" data-testid="report-panel">
  <div class="sk-report-head">
    <div>
      <h2 class="sk-report-title">{t('report.title')}</h2>
      <p class="sk-report-sub">{t('report.subtitle')}</p>
    </div>
    <label class="sk-report-import-btn">
      <Icon name="folder_open" size={16} />
      <span>{t('report.importBtn')}</span>
      <input type="file" accept=".json,application/json" onchange={handleImportFile} hidden />
    </label>
  </div>

  <div class="sk-anon-box">
    <div class="sk-anon-title">{t('report.anonymizeTitle')}</div>
    <div class="sk-anon-grid">
      <label><input type="checkbox" bind:checked={options.redactUsernames} /> {t('report.anon.usernames')}</label>
      <label><input type="checkbox" bind:checked={options.redactFilePaths} /> {t('report.anon.paths')}</label>
      <label><input type="checkbox" bind:checked={options.redactSerialNumbers} /> {t('report.anon.serials')}</label>
      <label><input type="checkbox" bind:checked={options.redactPublicIps} /> {t('report.anon.publicIps')}</label>
      <label><input type="checkbox" bind:checked={options.redactWifiIdentifiers} /> {t('report.anon.wifi')}</label>
    </div>
  </div>

  <div class="sk-report-actions">
    <button type="button" class="sk-rbtn primary" disabled={busy || !selectedRunId} onclick={() => void buildPreview()}>
      <Icon name="verified_user" size={16} />
      <span>{t('report.generatePreview')}</span>
    </button>
    {#if preview}
      <button type="button" class="sk-rbtn subtle" disabled={busy} onclick={() => void saveLocally()}>
        <span>{t('report.saveLocal')}</span>
      </button>
      <button
        type="button"
        class="sk-rbtn subtle"
        onclick={() => triggerDownload(`${preview!.suggestedBasename}.html`, preview!.htmlContent, 'text/html')}
      >
        <span>{t('report.downloadHtml')}</span>
      </button>
      <button
        type="button"
        class="sk-rbtn subtle"
        onclick={() => triggerDownload(`${preview!.suggestedBasename}.json`, preview!.jsonContent, 'application/json')}
      >
        <span>{t('report.downloadJson')}</span>
      </button>
      {#if platform === 'android'}
        <button type="button" class="sk-rbtn subtle" onclick={() => void handleAndroidShare()}>
          <span>{t('report.shareAndroid')}</span>
        </button>
      {/if}
    {/if}
  </div>

  {#if notice}
    <div class="sk-rnotice ok">{notice}</div>
  {/if}
  {#if errMsg}
    <div class="sk-rnotice err">{errMsg}</div>
  {/if}

  {#if preview}
    <pre class="sk-rpreview" data-testid="report-preview-json">{preview.jsonContent.slice(0, 2400)}{preview.jsonContent.length > 2400 ? '\n... (truncated preview)' : ''}</pre>
  {/if}
</div>

<style>
  .sk-report-card {
    padding: 16px;
    border-radius: 16px;
    background-color: var(--surface-subtle);
    border: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    gap: 12px;
    margin-bottom: 16px;
  }

  .sk-report-head {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 12px;
    flex-wrap: wrap;
  }

  .sk-report-title {
    margin: 0;
    font-size: 15px;
    font-weight: 600;
    color: var(--text-primary);
  }

  .sk-report-sub {
    margin: 2px 0 0 0;
    font-size: 12.5px;
    color: var(--text-secondary);
  }

  .sk-report-import-btn {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    height: 34px;
    padding: 0 14px;
    border-radius: var(--radius-pill);
    background-color: var(--surface-panel);
    border: 1px solid var(--border-subtle);
    color: var(--text-primary);
    font-size: 12.5px;
    font-weight: 500;
    cursor: pointer;
  }

  .sk-anon-box {
    padding: 10px 12px;
    border-radius: 12px;
    background-color: var(--surface-panel);
    border: 1px solid var(--border-subtle);
  }

  .sk-anon-title {
    font-size: 12px;
    font-weight: 600;
    color: var(--text-secondary);
    margin-bottom: 6px;
  }

  .sk-anon-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(230px, 1fr));
    gap: 6px;
    font-size: 12.5px;
    color: var(--text-primary);
  }

  .sk-anon-grid label {
    display: flex;
    align-items: center;
    gap: 6px;
    cursor: pointer;
  }

  .sk-report-actions {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
  }

  .sk-rbtn {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    height: 34px;
    padding: 0 14px;
    border-radius: var(--radius-pill);
    border: none;
    font-size: 12.5px;
    font-weight: 500;
    cursor: pointer;
  }

  .sk-rbtn.primary {
    background-color: var(--accent-primary);
    color: var(--text-on-accent);
  }

  .sk-rbtn.subtle {
    background-color: var(--surface-panel);
    color: var(--text-primary);
    border: 1px solid var(--border-subtle);
  }

  .sk-rbtn:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  .sk-rnotice {
    padding: 8px 12px;
    border-radius: 10px;
    font-size: 12.5px;
  }

  .sk-rnotice.ok {
    background-color: var(--status-ok-bg);
    color: var(--status-ok-ink);
  }

  .sk-rnotice.err {
    background-color: var(--status-err-bg);
    color: var(--status-err-ink);
  }

  .sk-rpreview {
    margin: 0;
    padding: 10px 12px;
    border-radius: 10px;
    background-color: var(--surface-panel);
    color: var(--text-secondary);
    font-family: var(--font-mono);
    font-size: 11px;
    max-height: 200px;
    overflow: auto;
  }
</style>
