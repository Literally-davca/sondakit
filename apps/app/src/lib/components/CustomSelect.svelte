<script module lang="ts">
  import type { IconName } from './Icon.svelte';

  export interface SelectOption {
    value: string;
    label: string;
    icon?: IconName;
  }
</script>

<script lang="ts">
  import Icon from './Icon.svelte';

  let {
    options,
    value,
    ariaLabel,
    onChange,
  }: {
    options: SelectOption[];
    value: string;
    ariaLabel: string;
    onChange: (next: string) => void;
  } = $props();

  let open = $state(false);
  let rootEl: HTMLDivElement | undefined = $state();

  const current = $derived(options.find((o) => o.value === value) ?? options[0]);

  function select(next: string) {
    open = false;
    if (next !== value) {
      onChange(next);
    }
  }

  function onWindowClick(event: MouseEvent) {
    if (open && rootEl && !rootEl.contains(event.target as Node)) {
      open = false;
    }
  }

  function onKeyDown(event: KeyboardEvent) {
    if (event.key === 'Escape' && open) {
      open = false;
    }
  }
</script>

<svelte:window onclick={onWindowClick} onkeydown={onKeyDown} />

<div class="sk-select" bind:this={rootEl}>
  <button
    type="button"
    class="sk-select-trigger"
    aria-haspopup="listbox"
    aria-expanded={open}
    aria-label={ariaLabel}
    onclick={() => (open = !open)}
  >
    {#if current?.icon}
      <Icon name={current.icon} size={16} />
    {/if}
    <span>{current?.label}</span>
    <span class={['sk-select-caret', { rotated: open }]}>
      <Icon name="expand_more" size={16} />
    </span>
  </button>

  {#if open}
    <div class="sk-select-menu" role="listbox" aria-label={ariaLabel} data-testid="custom-select-menu">
      {#each options as option (option.value)}
        <button
          type="button"
          role="option"
          aria-selected={option.value === value}
          class={['sk-select-option', { selected: option.value === value }]}
          onclick={() => select(option.value)}
        >
          {#if option.icon}
            <Icon name={option.icon} size={16} />
          {/if}
          <span>{option.label}</span>
        </button>
      {/each}
    </div>
  {/if}
</div>

<style>
  .sk-select {
    position: relative;
    display: inline-flex;
  }

  .sk-select-trigger {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    height: 36px;
    padding: 0 12px 0 14px;
    border-radius: var(--radius-pill);
    border: 1px solid var(--border-subtle);
    background-color: var(--surface-panel);
    color: var(--text-primary);
    font-size: 13px;
    font-weight: 500;
    transition: background-color var(--motion-fast) var(--ease-out),
      border-color var(--motion-fast) var(--ease-out);
  }

  .sk-select-trigger:hover {
    background-color: var(--surface-hover);
    border-color: var(--border-strong);
  }

  .sk-select-caret {
    display: inline-flex;
    transition: transform var(--motion-fast) var(--ease-out);
  }

  .sk-select-caret.rotated {
    transform: rotate(180deg);
  }

  .sk-select-menu {
    position: absolute;
    top: calc(100% + 6px);
    right: 0;
    min-width: 156px;
    padding: 6px;
    border-radius: 16px;
    border: 1px solid var(--border-subtle);
    background-color: var(--surface-popover);
    box-shadow: var(--shadow-popover);
    z-index: 60;
    display: flex;
    flex-direction: column;
    gap: 2px;
    animation: sk-pop var(--motion-base) var(--ease-out);
  }

  .sk-select-option {
    display: flex;
    align-items: center;
    gap: 8px;
    width: 100%;
    padding: 8px 12px;
    border: none;
    border-radius: 10px;
    background-color: transparent;
    color: var(--text-primary);
    font-size: 13px;
    font-weight: 500;
    text-align: left;
    transition: background-color var(--motion-fast) var(--ease-out);
  }

  .sk-select-option:hover {
    background-color: var(--surface-hover);
  }

  .sk-select-option.selected {
    background-color: var(--accent-primary-soft);
    color: var(--accent-primary-ink);
  }

  @keyframes sk-pop {
    from {
      opacity: 0;
      transform: translateY(-4px);
    }
    to {
      opacity: 1;
      transform: translateY(0);
    }
  }
</style>
