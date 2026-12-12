import type { Message } from "../types";

/** Security dialog (key file, master passphrase, recovery code), browser pairings and browser requests. */
export const security = {
  // Security dialog: titles and actions
  "security.title": "Security",
  "security.title.removeKeyFile": "Remove key file?",
  "security.title.copies": "Copies of the vault",
  "security.title.newRecoveryCode": "New recovery code",
  "security.action.addKeyFile": "Add key file",
  "security.action.replaceKeyFile": "Replace key file",
  "security.action.removeKeyFile": "Remove key file",
  "security.action.changeMaster": "Change master passphrase",
  "security.action.newRecoveryCode": "Create a new recovery code",
  "security.action.showNewCode": "Show the new code",
  "security.action.protecting": "Protecting…",
  "security.action.useNewKeyFile": "Use new key file",
  "security.action.protectVault": "Protect vault",

  // Security dialog: re-entry fields and errors
  "security.field.currentMaster": "Current master passphrase",
  "security.field.currentKeyFile": "Current key file",
  "security.field.keyFile": "Key file",
  "security.field.keyFileHint": "The key file this vault uses now (saved as {file}).",
  "security.error.enterCurrentMaster": "Enter your current master passphrase.",
  "security.error.wrongMaster": "The master passphrase is wrong.",

  // Security dialog: results
  "security.changed.default": "The change is saved. Your passwords stay the same.",
  "security.notify.noKeyFile": "This vault has no key file (any more).",
  "security.notify.keyFileReplaced": "Key file replaced. The old key file no longer opens the vault. Keep a backup!",
  "security.notify.keyFileAdded": "Vault is now protected with the key file. Keep a backup!",
  "security.notify.keyFileRemoved": "Key file removed. The vault is protected by the master passphrase only.",
  "security.notify.recoveryCodeSet":
    "Recovery code {sequence} is set up and now opens this vault; your previous code no longer does. Hatchlock keeps no copy: keep the new sheet safe and destroy the old one.",
  "security.changed.recoveryCodeSet":
    "Recovery code {sequence} is set up. Copies of the vault made before still open with the master passphrase of their time (and, if they were made after the vault had a recovery code, with the previous recovery code).",

  // Security dialog: status view
  "security.status.keyFile": "Protected with a key file",
  "security.status.masterOnly": "Master passphrase only",
  "security.status.keyFileText": "Opening the vault needs your master passphrase and the key file.",
  "security.status.masterOnlyText": "The vault is protected by your master passphrase and Argon2id.",
  "security.status.preloaded":
    "A key file was loaded when the app started. After a change, start the app with the new key file (or without one).",
  "security.status.readOnly": "The vault is read-only: its key file and master passphrase cannot be changed.",
  "security.master.heading": "Master passphrase",
  "security.master.text": "Change it if it may be known to someone else. Your passwords stay the same.",
  "security.recovery.heading": "Recovery code",
  "security.recovery.exists":
    "This vault has recovery code {sequence}. It is the way back if you forget your master passphrase; it is never shown again.",
  "security.recovery.existsCreated":
    "This vault has recovery code {sequence}, created {date}. It is the way back if you forget your master passphrase; it is never shown again.",
  "security.recovery.none": "This vault has no recovery code yet.",
  "security.recovery.renew":
    "Create a new one if the sheet is lost or someone may have seen it. The current code works until the new one is saved.",
  "security.about.heading": "About",
  "security.about.noUpdateCheck": "The app does not check for updates on its own.",

  // Security dialog: forms
  "security.add.replaces": "The new key file replaces the current one; the old file will no longer open the vault.",
  "security.passwordsUnchanged": "Your passwords do not change.",
  "security.recovery.lead":
    "A new recovery code replaces the current one once you have written it down and confirmed it. Until then the current code stays valid. Confirm with your master passphrase.",
  "security.remove.warning":
    "The vault will then be protected by your master passphrase only. A stolen vault file can be attacked by guessing the passphrase.",

  // Browsers dialog
  "security.browsers.title": "Browsers",
  "security.browsers.description":
    "The Hatchlock browser extension fills logins from the vault that is unlocked here. Each browser profile is paired once, in this app, for all vaults on this computer.",
  "security.browsers.loading": "Loading…",
  "security.browsers.unavailable": "The browser connection is not running.",
  "security.browsers.hosts.heading": "Browser connection",
  "security.browsers.hosts.hint":
    "Each browser starts a small part of Hatchlock to reach this app. Set up registers it for the browsers of your user account; it needs no administrator rights and is refused while others could change the Hatchlock installation.",
  "security.browsers.hosts.state.NOT_FOUND": "not found",
  "security.browsers.hosts.state.NOT_SET_UP": "not set up",
  "security.browsers.hosts.state.SET_UP": "set up",
  "security.browsers.hosts.state.DEVELOPMENT": "set up for the development build of the extension",
  "security.browsers.hosts.state.OTHER": "set up for another copy of Hatchlock",
  "security.browsers.hosts.none": "No supported browser was found for your user (Chrome, Edge, Brave, Chromium, Firefox).",
  "security.browsers.hosts.setUp": "Set up browsers",
  "security.browsers.hosts.remove": "Remove from browsers",
  "security.browsers.vault.heading": "This vault",
  "security.browsers.vault.noAccess": "No browser access",
  "security.browsers.vault.noAccessHint":
    "Browsers get nothing from “{vault}”, whichever pairing asks. Use it for a vault that holds only one-time codes or other things a browser should never see.",
  "security.browsers.pairings.heading": "Paired browsers",
  "security.browsers.pairings.none":
    "No browser is paired. Install the Hatchlock extension and choose “Connect to Hatchlock”; the code to type appears here.",
  "security.browsers.pairings.dates": "Paired {created}, last used {lastUsed}",
  "security.browsers.pairings.removeLabel": "Remove {label} ({browser})",
  "security.browsers.pairings.removeAll": "Remove all browser pairings",
  "security.browsers.pairings.removed": "“{label}” is no longer connected. Its open sessions end at their next request.",
  "security.browsers.pairings.removedAll": { one: "{count} browser pairing removed.", other: "{count} browser pairings removed." },
  "security.browsers.activity.heading": "Browser activity",
  "security.browsers.activity.none": "Nothing yet. Passwords and codes sent to browsers appear here until the app quits.",
  "security.browsers.activity.line": "{time} · {browser} (“{label}”) · {what} of “{entry}” on {host}",
  "security.browsers.activity.what.password": "password",
  "security.browsers.activity.what.totp": "one-time code",
  "security.browsers.activity.what.copiedCode": "one-time code, copied",
  "security.browsers.activity.writeLine": "{time} · {browser} (“{label}”) · {what}: “{entry}” on {host}",
  "security.browsers.activity.what.saved": "new login saved",
  "security.browsers.activity.what.updated": "password updated",
  "security.browsers.activity.what.unchanged": "password saved again, unchanged",
  "security.browsers.activity.what.generated": "new login with a generated password",
  "security.browsers.activity.what.regenerated": "new password generated",

  // Browser requests at the top of the vault. The "what" words fill "the {what} of …" (request and notice).
  "security.request.what.password": "password",
  "security.request.what.totp": "one-time code",
  "security.request.what.copiedCode": "one-time code (copied)",
  "security.request.what.username": "username",
  "security.request.what.secret": "secret",
  "security.request.what.saved": "new login saved",
  "security.request.what.updated": "password updated",
  "security.request.what.unchanged": "password saved again, unchanged",
  "security.request.what.generated": "new login with a generated password",
  "security.request.what.regenerated": "new password generated",
  "security.notices.writeLine": "{time} {browser} (“{label}”): {what}, “{entry}” on {host}",
  "security.request.writeScope": "The browser {who} asks to save a login in your vault. It may only read logins so far.",
  "security.request.writeScopeHint":
    "“Allow saving logins” lets this browser save logins and generate passwords from now on, each only on your click in the extension, for all vaults on this computer. You can turn it off under Browsers.",
  "security.request.allowWrite": "Allow saving logins",
  "security.request.writeSave": "The browser {who} asks to save a login for “{entry}” on {host}.",
  "security.request.writeGenerate": "The browser {who} asks to generate a password for “{entry}” on {host}.",
  "security.request.writeLimitUnlock": "It has saved 10 logins since the unlock; each further one needs your click here.",
  "security.request.writeLimitDaily": "It has reached its daily limit (30 saved logins or 60 passwords); each further one needs your click here.",
  "security.browsers.pairings.write": "May save logins",
  "security.browsers.pairings.writeLabel": "{label} ({browser}) may save logins",
  "security.browsers.pairings.writeHint":
    "A browser that may save logins can create logins and replace passwords of the website it shows, on your click in the extension; every save appears under Browser activity.",
  "security.pairing.heading": "A browser asks to connect",
  "security.pairing.text": "{browser} (“{label}”) asks to connect {scope} that are unlocked while it asks. Extension {caller}.",
  "security.pairing.scope": "for all vaults on this computer",
  "security.pairing.typeCode": "Type this code into the browser extension:",
  "security.pairing.codeLabel": "Code {digits}",
  "security.pairing.noAccess": "This vault has “No browser access” turned on: the browser gets nothing from it.",
  "security.pairing.expires": "Only if you started this in your browser. The code expires at {time}.",
  "security.request.label": "Browser request",
  "security.request.who": "{browser} (“{label}”)",
  "security.request.lookups": "The browser {who} has looked up 200 websites since the vault was unlocked.",
  "security.request.reprompt": "The browser {who} asks for “{entry}” on {host}. This entry asks for your master passphrase first.",
  "security.request.secret": "The browser {who} asks for the {what} of “{entry}” on {host}.",
  "security.request.limitDaily": "It has had 60 passwords and codes today; each further one needs your click here.",
  "security.request.limitUnlock": "It has had 20 passwords and codes since the unlock; each further one needs your click here.",
  "security.request.tooEarly": "Look at the request for a second before you allow it.",
  "security.request.enterMaster": "Enter master passphrase…",
  "security.request.allowLater": "Available after a second",
  "security.request.allowLookups": "Allow 200 more lookups",
  "security.request.allowOnce": "Allow once",
  "security.request.refuse": "Refuse",
  "security.request.removePairing": "Remove the pairing",
  "security.request.pairingRemoved": "The pairing was removed.",
  "security.request.allowedOnce": "Allowed once. Fill the login in the browser again within two minutes.",
  "security.grant.title": "Allow this login in the browser?",
  "security.grant.description":
    "“{entry}” on {host} for {browser} (“{label}”): one fill, within two minutes. Other entries and other websites stay closed to the browser.",
  "security.grant.master": "Master passphrase",
  "security.grant.enterMaster": "Enter your master passphrase.",
  "security.grant.checking": "Checking…",
  "security.notices.heading": "Sent to browsers",
  "security.notices.line": "{time} {browser} (“{label}”) got the {what} of “{entry}” on {host}",
  "security.notices.seenLabel": "Seen: {entry} on {host}",
  "security.notices.seen": "Seen",
  "security.notices.allSeen": "All seen",
} as const satisfies Record<string, Message>;
