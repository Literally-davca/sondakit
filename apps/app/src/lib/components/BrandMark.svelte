<script lang="ts">
  let {
    size = 28,
    variant = 'auto',
  }: {
    size?: number;
    variant?: 'auto' | 'tile';
  } = $props();
</script>

{#if variant === 'tile'}
  <svg
    xmlns="http://www.w3.org/2000/svg"
    width={size}
    height={size}
    viewBox="0 0 64 64"
    role="img"
    aria-label="Sondakit"
  >
    <rect x="0" y="0" width="64" height="64" rx="15" fill="#0b57d0" />
    <path
      d="M 41 16.5 H 25.5 A 7.75 7.75 0 0 0 25.5 32 H 38.5 A 7.75 7.75 0 0 1 38.5 47.5 H 23"
      fill="none"
      stroke="#ffffff"
      stroke-width="7"
      stroke-linecap="round"
    />
    <circle cx="47" cy="16.5" r="4.8" fill="#7ce39c" />
    <circle cx="17" cy="47.5" r="4.8" fill="#d3e3fd" />
  </svg>
{:else}
  <svg
    xmlns="http://www.w3.org/2000/svg"
    width={size}
    height={size}
    viewBox="0 0 64 64"
    role="img"
    aria-label="Sondakit"
  >
    <path
      d="M 41 16.5 H 25.5 A 7.75 7.75 0 0 0 25.5 32 H 38.5 A 7.75 7.75 0 0 1 38.5 47.5 H 23"
      fill="none"
      stroke="var(--accent-primary)"
      stroke-width="7"
      stroke-linecap="round"
    />
    <circle cx="47" cy="16.5" r="4.8" fill="var(--status-ok-ink)" />
    <circle cx="17" cy="47.5" r="4.8" fill="var(--accent-primary-ink)" opacity="0.65" />
  </svg>
{/if}
