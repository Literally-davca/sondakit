import { describe, expect, it } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import App from './App.svelte';
import { en } from './lib/i18n/en';
import { t } from './lib/i18n';

describe('Sondakit Phase 1 UI & regressions', () => {
  it('resolves all EN i18n keys cleanly without empty strings', () => {
    const keys = Object.keys(en) as (keyof typeof en)[];
    expect(keys.length).toBeGreaterThan(40);
    for (const key of keys) {
      expect(t(key).trim().length).toBeGreaterThan(0);
    }
  });

  it('renders without native HTML <select> elements and supports light/dark & simple/advanced toggles', async () => {
    const { container } = render(App);

    // Zero native HTML <select> controls (Open Workspace custom controls rule)
    expect(container.querySelectorAll('select').length).toBe(0);

    // Open appearance custom dropdown and switch to Dark mode
    const themeTrigger = screen.getByRole('button', { name: t('header.themeLabel') });
    await fireEvent.click(themeTrigger);
    const menu = screen.getByTestId('custom-select-menu');
    expect(menu).toBeTruthy();

    const darkOpt = screen.getByRole('option', { name: t('header.themeDark') });
    await fireEvent.click(darkOpt);
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark');

    // Switch to Advanced mode via custom dropdown
    const modeTrigger = screen.getByRole('button', { name: t('header.modeLabel') });
    await fireEvent.click(modeTrigger);
    const advOpt = screen.getByRole('option', { name: t('header.modeAdvanced') });
    await fireEvent.click(advOpt);
    expect(modeTrigger.textContent).toContain(t('header.modeAdvanced'));
  });

  it('regression: custom dropdowns and popovers define solid non-transparent backgrounds in both light and dark tokens', () => {
    const css = readFileSync(resolve(__dirname, 'lib/styles/tokens.css'), 'utf8');
    const matches = [...css.matchAll(/--surface-popover:\s*([^;]+);/g)].map((m) => m[1].trim());
    // Must define opaque surface token in both light and dark themes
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
