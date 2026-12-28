export const CURRENT_APP_VERSION = '0.1.0';
export const GITHUB_LATEST_RELEASE_API =
  'https://api.github.com/repos/Literally-davca/sondakit/releases/latest';
export const GITHUB_RELEASES_URL = 'https://github.com/Literally-davca/sondakit/releases';

export interface UpdateCheckResult {
  currentVersion: string;
  latestVersion: string | null;
  updateAvailable: boolean;
  releaseUrl: string;
  message: string;
}

/** Pure semver comparison: returns true strictly when `latest` > `current`. */
export function isNewerSemver(current: string, latest: string): boolean {
  const parse = (v: string) =>
    v
      .trim()
      .replace(/^v/i, '')
      .split('-')[0]
      .split('.')
      .map((n) => Number.parseInt(n, 10));

  const c = parse(current);
  const l = parse(latest);
  if (c.some(Number.isNaN) || l.some(Number.isNaN)) return false;

  for (let i = 0; i < 3; i++) {
    const cv = c[i] ?? 0;
    const lv = l[i] ?? 0;
    if (lv > cv) return true;
    if (lv < cv) return false;
  }
  return false;
}

/**
 * Manual, click-only update check against GitHub Releases.
 * NEVER invoked automatically on startup or in the background.
 */
export async function checkGitHubReleaseManually(): Promise<UpdateCheckResult> {
  try {
    const resp = await fetch(GITHUB_LATEST_RELEASE_API, {
      headers: { Accept: 'application/vnd.github+json' },
    });
    if (resp.status === 404) {
      return {
        currentVersion: CURRENT_APP_VERSION,
        latestVersion: null,
        updateAvailable: false,
        releaseUrl: GITHUB_RELEASES_URL,
        message: `You are running v${CURRENT_APP_VERSION}. No published GitHub Release tag found yet.`,
      };
    }
    if (!resp.ok) {
      return {
        currentVersion: CURRENT_APP_VERSION,
        latestVersion: null,
        updateAvailable: false,
        releaseUrl: GITHUB_RELEASES_URL,
        message: `GitHub Releases returned HTTP ${resp.status}. Check your internet connection or visit GitHub manually.`,
      };
    }
    const data = (await resp.json()) as { tag_name?: string; html_url?: string };
    const tag = data.tag_name ?? '';
    const newer = isNewerSemver(CURRENT_APP_VERSION, tag);
    return {
      currentVersion: CURRENT_APP_VERSION,
      latestVersion: tag || null,
      updateAvailable: newer,
      releaseUrl: data.html_url || GITHUB_RELEASES_URL,
      message: newer
        ? `Update available: ${tag} (you are on v${CURRENT_APP_VERSION}).`
        : `You are up to date (v${CURRENT_APP_VERSION}).`,
    };
  } catch (err) {
    return {
      currentVersion: CURRENT_APP_VERSION,
      latestVersion: null,
      updateAvailable: false,
      releaseUrl: GITHUB_RELEASES_URL,
      message: `Could not reach GitHub Releases (offline or blocked): ${String(err)}`,
    };
  }
}
