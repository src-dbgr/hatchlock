import type { Message } from "../types";

/** The app shell: full-page messages, errors, shared helpers (format, vault names, read-only). */
export const app = {
  // full-page messages (App.tsx, MessageScreen)
  "app.loading": "Connecting…",
  "app.noToken.title": "Start the app to open your vault",
  "app.noToken.text":
    "This page works only in the tab that the app opens for you. Start the app (or start it again if it is already running) and use the tab it opens.",
  "app.locking.title": "Locking the vault…",
  "app.locking.failed": "Your entries are hidden, but the app has not confirmed the lock yet. This tab tries again every few seconds. If this goes on, quit Hatchlock.",
  "app.closed.title": "The app has been closed",
  "app.closed.text": "The vault is locked. This tab empties itself in a few seconds; start Hatchlock again from your applications when you need it.",
  "app.fatal.session.title": "This tab is no longer connected",
  "app.fatal.session.text": "Start the app again. It opens a new tab with a valid session; you can close this one.",
  "app.fatal.shutdown.title": "The app has stopped",
  "app.fatal.shutdown.text":
    "The app is shutting down and has locked the vault. This tab empties itself in a few seconds; start Hatchlock again from your applications to continue.",
  "app.fatal.unverified.title": "Hatchlock has stopped",
  "app.fatal.unverified.text":
    "Something else now answers at this tab's address, so the tab sent it nothing. Start Hatchlock again from your applications. This tab empties itself in a few seconds.",
  "app.fatal.network.title": "Hatchlock has stopped",
  "app.fatal.network.text": "Start it again from your applications. This tab no longer connects to it; you can close it.",

  // vault written by a newer version (TooNew)
  "app.tooNew.needsVersion": "Hatchlock {version} or newer",
  "app.tooNew.needsNewer": "a newer Hatchlock",
  "app.tooNew.title": "{vault} needs {needs}",
  "app.tooNew.text": "This vault was created or updated by a newer version of Hatchlock. This version cannot open it.",
  "app.tooNew.textWithFormat":
    "This vault was created or updated by a newer version of Hatchlock (vault format {format}). This version cannot open it.",
  "app.tooNew.nothingChanged": "Nothing was changed.",
  "app.tooNew.install":
    "Install {needs} to open it: {link}. Your other vaults are not affected: switch to one, or start a new vault, in the vault menu above.",
  "app.tooNew.latestRelease": "latest release",
  "app.quit.button": "Quit the app",
  "app.quit.title": "Quit the app?",
  "app.quit.confirm": "Quit",
  "app.quit.text": "The app stops. Start it again when you need your passwords.",

  // footer version (AppVersion)
  "app.version.development": "Hatchlock (development build)",
  "app.version.releaseNotes": "Release notes",
  "app.version.checkForUpdates": "Check for updates",

  // toasts
  "app.toast.dismiss": "Dismiss",

  // read-only vault (ReadOnly)
  "app.readOnly.hint": "Not available: the vault is read-only.",
  "app.readOnly.bannerLabel": "Read-only vault",
  "app.readOnly.bannerTitle": "Read-only.",
  "app.readOnly.bannerText": "You can show, copy and export passwords, but not change anything.",
  "app.readOnly.fieldEmpty": "{label} is empty.",
  "app.readOnly.copiedSecret": "{label} copied. The clipboard clears in 20 s.",
  "app.readOnly.copied": "{label} copied.",
  "app.readOnly.copyFailed": "Could not copy to the clipboard.",
  "app.readOnly.nothingSaved": "Nothing was saved. Copy what you entered to keep it:",
  "app.readOnly.partlySaved": "Only a part was saved. Copy what you entered to keep it:",
  "app.readOnly.copyField": "Copy {label}",

  // lib/format
  "app.class.l": "Lowercase",
  "app.class.u": "Uppercase",
  "app.class.d": "Digits",
  "app.class.s": "Symbols",
  "app.policySummary": "{length} chars · {classes} · {bits} bits",
  "app.kind.stored.label": "saved",
  "app.kind.stored.explanation": "Saved: an imported or manually entered password, saved encrypted in the vault.",
  "app.kind.generated.label": "generated",
  "app.kind.generated.explanation":
    "Generated: generated from the vault's key and the token – the password itself is never saved, and changing your master passphrase doesn't change it.",
  "app.duration.minutes": { one: "{count} minute", other: "{count} minutes" },
  "app.duration.seconds": { one: "{count} second", other: "{count} seconds" },
  "app.lock.away": "Locked while this tab was in the background",
  "app.lock.idle": "Locked (inactive for {duration})",

  // lib/vaultName
  "app.vaultName.rule": "1–40 characters: a–z, 0–9, - and _, starting with a letter or digit.",
  "app.vaultName.empty": "Enter a name.",
  "app.vaultName.tooLong": "At most 40 characters.",
  "app.vaultName.lowercase": "Use lowercase letters only.",
  "app.vaultName.characters": "Only a–z, 0–9, - and _ are allowed.",
  "app.vaultName.start": "Start with a letter or digit.",

  // api/client: vault failures
  "app.vaultFailure.inUse": "{name} is open in another instance (browser app or command line).",
  "app.vaultFailure.noSuchVault": "{name} no longer exists.",
  "app.vaultFailure.exists": "A vault named {name} already exists.",
  "app.vaultFailure.invalidName": "“{name}” is not a valid vault name.",
  "app.vaultFailure.currentVault": "{name} is the open vault. Switch to another vault first.",
  "app.vaultFailure.unfinished":
    "{name} has an unfinished change (for example after a crash). Open and unlock it once, then try again.",

  // api/client: unlock failures
  "app.unlockFailure.keyFileRequired": "This vault needs its key file",
  "app.unlockFailure.wrongKeyFile": "Wrong key file",
  "app.unlockFailure.wrongMaster": "Wrong master passphrase",

  // api/client: texts for an error without a message from the server
  "app.network.interrupted": "The connection to the app was interrupted. Try again.",
  "app.http.0": "The app is not reachable. Start the app again.",
  "app.http.400": "Invalid input.",
  "app.http.401": "Wrong master passphrase.",
  "app.http.403": "This session is no longer valid. Start the app again.",
  "app.http.404": "Entry not found.",
  "app.http.409": "Conflict with the current vault state.",
  "app.http.413": "The request is too large.",
  "app.http.421": "The app could not be confirmed; nothing was sent. Start the app again.",
  "app.http.423": "The vault is locked.",
  "app.http.429": "Too many requests right now; nothing was done. Try again in a moment.",
  "app.http.503": "The app is shutting down. Start it again.",
  "app.http.other": "Unexpected error (HTTP {status}).",
  "app.http.badAnswer": "Unexpected answer from the app.",
} as const satisfies Record<string, Message>;
