<script lang="ts">
  import Icon, { type IconName } from './Icon.svelte';
  import { t, type TranslationKey } from '../i18n';
  import { runToolboxTool, type ToolRunRecord } from '../api/bridge';

  let {
    advanced = false,
    recentToolRuns = [],
    onToolCompleted,
  }: {
    advanced?: boolean;
    recentToolRuns?: ToolRunRecord[];
    onToolCompleted?: () => void;
  } = $props();

  interface ToolDef {
    id: string;
    icon: IconName;
    titleKey: TranslationKey;
    descKey: TranslationKey;
    needsInput?: boolean;
    placeholderKey?: TranslationKey;
    secondaryActionId?: string;
    secondaryBtnKey?: TranslationKey;
  }

  const tools: ToolDef[] = [
    {
      id: 'printer_ip',
      icon: 'print',
      titleKey: 'tools.printerIp.title',
      descKey: 'tools.printerIp.desc',
      needsInput: true,
      placeholderKey: 'tools.printerIp.placeholder',
      secondaryActionId: 'printer_raw_test',
      secondaryBtnKey: 'tools.printerRaw.btn',
    },
    {
      id: 'dual_stack',
      icon: 'router',
      titleKey: 'tools.dualStack.title',
      descKey: 'tools.dualStack.desc',
    },
    {
      id: 'pmtud',
      icon: 'tune',
      titleKey: 'tools.pmtud.title',
      descKey: 'tools.pmtud.desc',
    },
    {
      id: 'dns_compare',
      icon: 'search',
      titleKey: 'tools.dnsCompare.title',
      descKey: 'tools.dnsCompare.desc',
      needsInput: true,
      placeholderKey: 'tools.dnsCompare.placeholder',
    },
    {
      id: 'connection_quality',
      icon: 'timeline',
      titleKey: 'tools.quality.title',
      descKey: 'tools.quality.desc',
    },
    {
      id: 'wol',
      icon: 'bolt',
      titleKey: 'tools.wol.title',
      descKey: 'tools.wol.desc',
      needsInput: true,
      placeholderKey: 'tools.wol.placeholder',
    },
    {
      id: 'hosts_path_smb',
      icon: 'folder_open',
      titleKey: 'tools.hostsPathSmb.title',
      descKey: 'tools.hostsPathSmb.desc',
      needsInput: true,
      placeholderKey: 'tools.hostsPathSmb.placeholder',
    },
    {
      id: 'ports_pid',
      icon: 'memory',
      titleKey: 'tools.portsPid.title',
      descKey: 'tools.portsPid.desc',
    },
    {
      id: 'pending_reboot',
      icon: 'shield',
      titleKey: 'tools.pendingReboot.title',
      descKey: 'tools.pendingReboot.desc',
    },
    {
      id: 'internet_speed',
      icon: 'bolt',
      titleKey: 'tools.speed.title',
      descKey: 'tools.speed.desc',
    },
    {
      id: 'lan_scan',
      icon: 'router',
      titleKey: 'tools.lanScan.title',
      descKey: 'tools.lanScan.desc',
    },
    {
      id: 'startup_impact',
      icon: 'play_arrow',
      titleKey: 'tools.startup.title',
      descKey: 'tools.startup.desc',
    },
    {
      id: 'battery_power',
      icon: 'battery',
      titleKey: 'tools.battery.title',
      descKey: 'tools.battery.desc',
    },
    {
      id: 'security_overview',
      icon: 'shield',
      titleKey: 'tools.security.title',
      descKey: 'tools.security.desc',
    },
    {
      id: 'backup_space',
      icon: 'folder_open',
      titleKey: 'tools.backup.title',
      descKey: 'tools.backup.desc',
    },
    {
      id: 'disk_health',
      icon: 'memory',
      titleKey: 'tools.diskHealth.title',
      descKey: 'tools.diskHealth.desc',
    },
  ];

  let inputs = $state<Record<string, string>>({});
  let busyTool = $state<string | null>(null);
  let results = $state<Record<string, ToolRunRecord>>({});
  let errors = $state<Record<string, string>>({});
  let expandedRaw = $state<Record<string, boolean>>({});

  async function executeTool(toolId: string, inputKey: string) {
    busyTool = toolId;
    errors[inputKey] = '';
    try {
      const rec = await runToolboxTool(toolId, inputs[inputKey] ?? '');
      results[inputKey] = rec;
      onToolCompleted?.();
    } catch (err) {
      errors[inputKey] = String(err);
    } finally {
      busyTool = null;
    }
  }
</script>

<div class="sk-toolbox-grid" data-testid="toolbox-grid">
  {#each tools as tool (tool.id)}
    <article class="sk-tool-card">
      <div class="sk-tool-head">
        <span class="sk-tool-icon"><Icon name={tool.icon} size={20} /></span>
        <div class="sk-tool-meta">
          <div class="sk-tool-title">{t(tool.titleKey)}</div>
          <div class="sk-tool-desc">{t(tool.descKey)}</div>
        </div>
        {#if results[tool.id]}
          <span class={['sk-tool-pill', results[tool.id].status]}>{results[tool.id].status.toUpperCase()}</span>
        {/if}
      </div>

      <div class="sk-tool-controls">
        {#if tool.needsInput}
          <input
            type="text"
            class="sk-tool-input"
            bind:value={inputs[tool.id]}
            placeholder={tool.placeholderKey ? t(tool.placeholderKey) : ''}
          />
        {/if}
        <button
          type="button"
          class="sk-tool-btn primary"
          disabled={busyTool !== null}
          onclick={() => void executeTool(tool.id, tool.id)}
        >
          <span>{busyTool === tool.id ? t('tools.running') : t('tools.runBtn')}</span>
        </button>
        {#if tool.secondaryActionId && tool.secondaryBtnKey}
          <button
            type="button"
            class="sk-tool-btn subtle"
            disabled={busyTool !== null}
            onclick={() => void executeTool(tool.secondaryActionId!, tool.id)}
          >
            <span>{t(tool.secondaryBtnKey)}</span>
          </button>
        {/if}
      </div>

      {#if errors[tool.id]}
        <div class="sk-tool-error">{errors[tool.id]}</div>
      {/if}

      {#if results[tool.id]}
        <div class="sk-tool-summary">{results[tool.id].summary}</div>
        <button
          type="button"
          class="sk-raw-toggle"
          onclick={() => (expandedRaw[tool.id] = !expandedRaw[tool.id])}
        >
          {advanced || expandedRaw[tool.id] ? t('evidence.hide') : t('evidence.show')}
        </button>
        {#if advanced || expandedRaw[tool.id]}
          <pre class="sk-tool-pre">{results[tool.id].detailsJson}</pre>
        {/if}
      {/if}
    </article>
  {/each}
</div>

{#if recentToolRuns.length > 0}
  <div class="sk-recent-wrap">
    <h3 class="sk-recent-title">{t('tools.recentRuns')}</h3>
    <div class="sk-recent-list">
      {#each recentToolRuns.slice(0, 6) as run (run.id)}
        <div class="sk-recent-row">
          <strong>{run.toolId}</strong>
          <span class="sk-recent-target">{run.target}</span>
          <span class="sk-recent-summary">{run.summary}</span>
          <span class={['sk-tool-pill', run.status]}>{run.status}</span>
        </div>
      {/each}
    </div>
  </div>
{/if}

<style>
  .sk-toolbox-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(320px, 1fr));
    gap: 12px;
  }

  .sk-tool-card {
    padding: 14px;
    border-radius: 16px;
    background-color: var(--surface-subtle);
    border: 1px solid var(--border-subtle);
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .sk-tool-head {
    display: flex;
    align-items: flex-start;
    gap: 10px;
  }

  .sk-tool-icon {
    width: 34px;
    height: 34px;
    border-radius: 10px;
    background-color: var(--accent-primary-soft);
    color: var(--accent-primary-ink);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }

  .sk-tool-meta {
    flex: 1;
    min-width: 0;
  }

  .sk-tool-title {
    font-size: 13.5px;
    font-weight: 600;
    color: var(--text-primary);
  }

  .sk-tool-desc {
    font-size: 12px;
    color: var(--text-secondary);
    margin-top: 2px;
  }

  .sk-tool-controls {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    align-items: center;
  }

  .sk-tool-input {
    flex: 1;
    min-width: 150px;
    height: 34px;
    padding: 0 12px;
    border-radius: var(--radius-pill);
    border: 1px solid var(--border-subtle);
    background-color: var(--surface-panel);
    color: var(--text-primary);
    font-size: 12.5px;
  }

  .sk-tool-btn {
    height: 34px;
    padding: 0 14px;
    border-radius: var(--radius-pill);
    border: none;
    font-size: 12.5px;
    font-weight: 500;
    cursor: pointer;
  }

  .sk-tool-btn.primary {
    background-color: var(--accent-primary);
    color: var(--text-on-accent);
  }

  .sk-tool-btn.subtle {
    background-color: var(--surface-panel);
    color: var(--text-primary);
    border: 1px solid var(--border-subtle);
  }

  .sk-tool-btn:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  .sk-tool-pill {
    padding: 3px 9px;
    border-radius: var(--radius-pill);
    font-size: 11px;
    font-weight: 600;
  }

  .sk-tool-pill.ok {
    background-color: var(--status-ok-bg);
    color: var(--status-ok-ink);
  }

  .sk-tool-pill.warn {
    background-color: var(--status-warn-bg);
    color: var(--status-warn-ink);
  }

  .sk-tool-pill.err {
    background-color: var(--status-err-bg);
    color: var(--status-err-ink);
  }

  .sk-tool-summary {
    font-size: 12.5px;
    color: var(--text-primary);
    background-color: var(--surface-panel);
    padding: 8px 10px;
    border-radius: 10px;
    border: 1px solid var(--border-subtle);
  }

  .sk-tool-error {
    font-size: 12px;
    color: var(--status-err-ink);
    background-color: var(--status-err-bg);
    padding: 6px 10px;
    border-radius: 10px;
  }

  .sk-raw-toggle {
    align-self: flex-start;
    border: none;
    background: transparent;
    color: var(--accent-primary);
    font-size: 12px;
    font-weight: 500;
    padding: 0;
    cursor: pointer;
  }

  .sk-tool-pre {
    margin: 0;
    padding: 8px 10px;
    border-radius: 10px;
    background-color: var(--surface-panel);
    color: var(--text-secondary);
    font-family: var(--font-mono);
    font-size: 11px;
    overflow-x: auto;
    max-height: 180px;
  }

  .sk-recent-wrap {
    margin-top: 16px;
  }

  .sk-recent-title {
    font-size: 13px;
    font-weight: 600;
    color: var(--text-secondary);
    margin: 0 0 8px 0;
  }

  .sk-recent-list {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .sk-recent-row {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
    padding: 8px 12px;
    border-radius: 12px;
    background-color: var(--surface-subtle);
    font-size: 12px;
  }

  .sk-recent-target {
    color: var(--text-secondary);
    font-family: var(--font-mono);
  }

  .sk-recent-summary {
    flex: 1;
    min-width: 180px;
    color: var(--text-primary);
  }
</style>
