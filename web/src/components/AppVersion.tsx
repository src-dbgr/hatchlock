/** Where releases live. The app itself never requests these pages: the browser opens them on a click. */
const RELEASES = "https://github.com/src-dbgr/hatchlock/releases";

export const LATEST_RELEASE_URL = `${RELEASES}/latest`;

export function releaseNotesUrl(version: string): string {
  return `${RELEASES}/tag/v${encodeURIComponent(version)}`;
}

/** "Hatchlock 1.1.0", or for a build without a version "Hatchlock (development build)". */
export function versionLabel(version: string | null | undefined): string {
  return version ? `Hatchlock ${version}` : "Hatchlock (development build)";
}

/**
 * The version with "Release notes" (only for a known version) and "Check for updates".
 * Both open in a new tab; the app does not check for updates on its own (docs/API.md, GET /api/state).
 */
export function AppVersion({ version }: { version: string | null | undefined }) {
  return (
    <span className="app-version">
      <span>{versionLabel(version)}</span>
      {version ? (
        <>
          {" · "}
          <a className="link" href={releaseNotesUrl(version)} target="_blank" rel="noopener noreferrer">
            Release notes<span className="visually-hidden"> (opens in a new tab)</span>
          </a>
        </>
      ) : null}
      {" · "}
      <a className="link" href={LATEST_RELEASE_URL} target="_blank" rel="noopener noreferrer">
        Check for updates<span className="visually-hidden"> (opens in a new tab)</span>
      </a>
    </span>
  );
}

/** Footer of the lock, unlock and create screens. */
export function AuthFooter({ version }: { version: string | null | undefined }) {
  return (
    <footer className="auth-page-footer muted small">
      <AppVersion version={version} />
    </footer>
  );
}
