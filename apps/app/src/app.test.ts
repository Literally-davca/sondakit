import { describe, expect, it } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import App from './App.svelte';
import { en } from './lib/i18n/en';
import { t } from './lib/i18n';
import { isNewerSemver } from './lib/api/updateCheck';
import { importTechnicianReport } from './lib/api/bridge';

describe('Sondakit Phase 1 & 2 UI, cascade, rollback & regressions', () => {
  it('resolves all EN i18n keys cleanly without empty strings', () => {
    const keys = Object.keys(en) as (keyof typeof en)[];
    expect(keys.length).toBeGreaterThan(100);
    for (const key of keys) {
      expect(t(key).trim().length).toBeGreaterThan(0);
    }
  });

  it('renders without native HTML <select> elements and supports light/dark & simple/advanced toggles', async () => {
    const { container } = render(App);
    expect(container.querySelectorAll('select').length).toBe(0);

    const themeTrigger = screen.getByRole('button', { name: t('header.themeLabel') });
    await fireEvent.click(themeTrigger);
    expect(screen.getByTestId('custom-select-menu')).toBeTruthy();

    await fireEvent.click(screen.getByRole('option', { name: t('header.themeDark') }));
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark');

    const modeTrigger = screen.getByRole('button', { name: t('header.modeLabel') });
    await fireEvent.click(modeTrigger);
    await fireEvent.click(screen.getByRole('option', { name: t('header.modeAdvanced') }));
    expect(modeTrigger.textContent).toContain(t('header.modeAdvanced'));
  });

  it('runs short-circuit fixture cascade and shows skipped phases with explicit reasons', async () => {
    render(App);

    const sourceTrigger = screen.getByRole('button', { name: t('dashboard.runSourceLabel') });
    await fireEvent.click(sourceTrigger);
    await fireEvent.click(
      screen.getByRole('option', { name: t('dashboard.source.shortCircuit') }),
    );

    await fireEvent.click(screen.getByRole('button', { name: t('dashboard.startCascade') }));

    const timeline = await screen.findByTestId('cascade-timeline');
    expect(timeline.textContent).toContain('Short-circuited: blocking root cause confirmed in Phase 1');
    expect(screen.getByTestId('finding-phase1.link.interface_state')).toBeTruthy();
  });

  it('shows completed status, phase results, run again and changes since previous run', async () => {
    render(App);
    await fireEvent.click(screen.getByRole('button', { name: t('dashboard.startCascade') }));
    const status = await screen.findByTestId('run-status-bar');
    expect(status.textContent).toContain(t('cascade.status.completed'));
    expect(status.textContent).toMatch(/checks in/);
    expect(screen.getByTestId('phase-result-0').textContent).toContain('No findings');
    expect(screen.getByRole('button', { name: t('cascade.runAgain') })).toBeTruthy();

    await fireEvent.click(screen.getByRole('button', { name: t('cascade.runAgain') }));
    expect(await screen.findByTestId('run-changes-summary')).toBeTruthy();
  });

  it('applies RR_ROLLBACK guided fix and reverts it via Rollback Center', async () => {
    render(App);

    const sourceTrigger = screen.getByRole('button', { name: t('dashboard.runSourceLabel') });
    await fireEvent.click(sourceTrigger);
    await fireEvent.click(
      screen.getByRole('option', { name: t('dashboard.source.worsening') }),
    );
    await fireEvent.click(screen.getByRole('button', { name: t('dashboard.startCascade') }));

    const finding = await screen.findByTestId('finding-phase2.vpn.kill_switch');
    const checkbox = finding.querySelector('input[type="checkbox"]') as HTMLInputElement;
    expect(checkbox).toBeTruthy();
    await fireEvent.click(checkbox);

    const applyBtn = screen.getByRole('button', { name: t('finding.applyGuided') });
    await fireEvent.click(applyBtn);
    expect(await screen.findByText(/Verified after repair/i)).toBeTruthy();

    // Navigate to History & Rollback and execute 1-click rollback
    const logNav = screen.getAllByRole('button', { name: t('nav.log') })[0];
    await fireEvent.click(logNav);

    const revertBtn = await screen.findByRole('button', { name: t('log.revertBtn') });
    await fireEvent.click(revertBtn);
    const verifiedMatches = await screen.findAllByText(/rollback_verified_ok/i);
    expect(verifiedMatches.length).toBeGreaterThanOrEqual(2);
  });

  it('compares two diagnostic runs in Snapshot Diff and surfaces worsening numeric trends', async () => {
    render(App);

    // Run 1: Healthy baseline
    const sourceTrigger = screen.getByRole('button', { name: t('dashboard.runSourceLabel') });
    await fireEvent.click(sourceTrigger);
    await fireEvent.click(screen.getByRole('option', { name: t('dashboard.source.healthy') }));
    await fireEvent.click(screen.getByRole('button', { name: t('dashboard.startCascade') }));
    await screen.findByTestId('cascade-timeline');

    // Run 2: Worsening trend fixture
    const cascadeSourceTrigger = screen.getByRole('button', { name: t('dashboard.runSourceLabel') });
    await fireEvent.click(cascadeSourceTrigger);
    await fireEvent.click(screen.getByRole('option', { name: t('dashboard.source.worsening') }));
    await fireEvent.click(screen.getByRole('button', { name: t('dashboard.startCascade') }));
    await waitFor(() =>
      expect(screen.getByTestId('run-status-bar').textContent).toContain('3 findings'),
    );

    // Open History & Rollback -> Compare snapshots
    const logNav = screen.getAllByRole('button', { name: t('nav.log') })[0];
    await fireEvent.click(logNav);
    const compareBtn = await screen.findByRole('button', { name: t('log.diffCompare') });
    await fireEvent.click(compareBtn);

    const diffPanel = await screen.findByTestId('snapshot-diff-panel');
    expect(diffPanel.textContent).toContain('+12');
  });

  it('regression: custom dropdowns and popovers define solid non-transparent backgrounds in both light and dark tokens', () => {
    const css = readFileSync(resolve(__dirname, 'lib/styles/tokens.css'), 'utf8');
    const matches = [...css.matchAll(/--surface-popover:\s*([^;]+);/g)].map((m) => m[1].trim());
    expect(matches.length).toBe(2);
    for (const val of matches) {
      expect(val.toLowerCase()).not.toContain('transparent');
      expect(val).not.toMatch(/\/\s*0(\.0+)?\s*\)/);
      expect(val).toMatch(/^oklch\(/);
    }

    const selectSource = readFileSync(
      resolve(__dirname, 'lib/components/CustomSelect.svelte'),
      'utf8',
    );
    expect(selectSource).toContain('background-color: var(--surface-popover);');

    const appSource = readFileSync(resolve(__dirname, 'App.svelte'), 'utf8');
    expect(appSource).toContain('background-color: var(--surface-popover);');
  });

  it('renders Standalone Toolbox with all 16 atomic tools and runs a tool cleanly', async () => {
    render(App);
    const toolsNav = screen.getAllByRole('button', { name: t('nav.tools') })[0];
    await fireEvent.click(toolsNav);

    const grid = await screen.findByTestId('toolbox-grid');
    expect(grid.querySelectorAll('.sk-tool-card').length).toBe(16);

    const runBtns = screen.getAllByRole('button', { name: t('tools.runBtn') });
    await fireEvent.click(runBtns[1]); // IPv4 vs IPv6 dual-stack
    expect(await screen.findByText(/Preview completed dual_stack/i)).toBeTruthy();
  });

  it('defaults all 5 report anonymization checkboxes to checked and strips repairs on technician import', async () => {
    render(App);
    const logNav = screen.getAllByRole('button', { name: t('nav.log') })[0];
    await fireEvent.click(logNav);

    const panel = await screen.findByTestId('report-panel');
    const checkboxes = [...panel.querySelectorAll('input[type="checkbox"]')] as HTMLInputElement[];
    expect(checkboxes.length).toBe(5);
    for (const cb of checkboxes) {
      expect(cb.checked).toBe(true);
    }

    const imported = await importTechnicianReport(
      JSON.stringify({
        schemaVersion: 'sondakit.report.v1',
        appName: 'Sondakit',
        appVersion: '0.1.0',
        generatedAt: new Date().toISOString(),
        readOnlyImport: false,
        anonymization: {
          redactUsernames: true,
          redactFilePaths: true,
          redactSerialNumbers: true,
          redactPublicIps: true,
          redactWifiIdentifiers: true,
        },
        run: {
          id: 'ext-1',
          startedAt: new Date().toISOString(),
          completedAt: new Date().toISOString(),
          mode: 'full_cascade',
          targetDomain: 'all',
          environment: {
            platform: 'windows',
            osName: 'Windows',
            osVersion: '11',
            architecture: 'x86_64',
            hostnameRedacted: '<REDACTED-HOST>',
            privilegeLevel: 'standard',
            power: { source: 'ac', batteryPercent: 100, charging: false },
            managementMode: 'personal',
            storageMode: 'portable',
            dataDirectory: '<REDACTED-PATH>',
            platformLimits: [],
            collectedAt: new Date().toISOString(),
          },
          phases: [
            {
              phase: 'phase2_ip_routing_vpn_proxy',
              labelKey: 'cascade.phase.2',
              state: 'warning',
              skipReason: null,
              results: [
                {
                  probeId: 'phase2.vpn.kill_switch',
                  phase: 'phase2_ip_routing_vpn_proxy',
                  domain: 'vpn_proxy_auth',
                  frequency: 'common',
                  status: 'DS_CONFIRMED',
                  severity: 'warning',
                  titleKey: 'probe.phase2.vpnKillSwitch.title',
                  causeKey: 'probe.phase2.vpnKillSwitch.cause',
                  remediationKey: 'probe.phase2.vpnKillSwitch.remediation',
                  indeterminateReason: null,
                  evidence: [],
                  repair: {
                    actionId: 'repair.demo.guided_config',
                    risk: 'RR_ROLLBACK',
                    titleKey: 'repair.guided.demo.title',
                    descriptionKey: 'repair.guided.demo.desc',
                    affectsManagedPolicy: false,
                    requiresUac: false,
                    beforePreview: 'a',
                    afterPreview: 'b',
                    androidPanel: null,
                    navigationSteps: [],
                  },
                  durationMs: 1,
                },
              ],
            },
          ],
          rootCauseProbeId: null,
          summary: { confirmed: 1, rejected: 0, indeterminate: 0, passthrough: 0, skippedPhases: 0 },
        },
      }),
    );

    expect(imported.readOnlyImport).toBe(true);
    expect(imported.run.phases[0].results[0].repair).toBeNull();
  });

  it('compares semantic versions accurately for manual click-only GitHub Release check', () => {
    expect(isNewerSemver('0.1.0', 'v0.2.0')).toBe(true);
    expect(isNewerSemver('0.1.0', 'v0.1.1')).toBe(true);
    expect(isNewerSemver('0.1.0', 'v0.1.0')).toBe(false);
    expect(isNewerSemver('0.2.0', 'v0.1.9')).toBe(false);
    expect(isNewerSemver('0.1.0', 'invalid')).toBe(false);
  });
});
