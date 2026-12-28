import { describe, expect, it } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import App from './App.svelte';
import { en } from './lib/i18n/en';
import { t } from './lib/i18n';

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
});
