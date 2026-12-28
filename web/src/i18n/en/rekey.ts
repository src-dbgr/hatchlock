import type { Message } from "../types";

/** Re-key with guided rotation (concept unlock-and-recovery, section 9): the flow, the rotation list, the banner. */
export const rekey = {
  // Security dialog section
  "rekey.section.heading": "Something leaked?",
  "rekey.section.text":
    "If a copy of the vault file may be in someone else's hands together with a secret that opens it, or malware ran while the vault was unlocked, give the vault a new key and change your passwords.",
  "rekey.section.open": "Something leaked…",
  "rekey.section.rotation": {
    one: "{count} entry from before the re-key is still on the rotation list.",
    other: "{count} entries from before the re-key are still on the rotation list.",
  },
  "rekey.section.openRotation": "Open the rotation list",

  // Step 1: what became known?
  "rekey.title": "Something leaked?",
  "rekey.known.lead": "What may have become known? The remedies differ.",
  "rekey.known.secret": "Only my master passphrase or recovery code was seen, and no copy of the vault file can have left this computer.",
  "rekey.known.copy":
    "A copy of the vault file may be elsewhere (cloud sync, backups, a lost laptop), or malware ran while the vault was unlocked.",
  "rekey.known.secretAdvice":
    "Then replacing what was seen is enough: the vault's data key was not exposed. Change the master passphrase or create a new recovery code. No password changes.",
  "rekey.known.changeMaster": "Change master passphrase",
  "rekey.known.newRecoveryCode": "Create a new recovery code",
  "rekey.known.continue": "Continue",

  // Step 2: explanation and form
  "rekey.explain.heading": "What a re-key does",
  "rekey.explain.does":
    "The vault gets a new data key, a new master passphrase and a new recovery code, in one step. Every password stays exactly the same right now, so nothing breaks.",
  "rekey.explain.protects":
    "Protected afterwards: whoever has the former key, an old master passphrase, recovery code, passkey or device, or a copy of the file from before, cannot open the vault from now on, nor anything you add or change later.",
  "rekey.explain.notProtected":
    "Not protected: a copy from before (a backup, sync history, a lost laptop) still opens with the secrets of its time, and the passwords in it stay valid at the sites until you change them there.",
  "rekey.explain.sync":
    "If the vault folder is in a cloud drive (iCloud, Dropbox, OneDrive …), pause its syncing now and resume it after the re-key. Its version history keeps copies from before in any case.",
  "rekey.explain.rotate":
    "The leak is closed only when every site has a new password. After the re-key, every entry is on a rotation list that you work through.",
  "rekey.form.keyFileStays": "The key file stays the same.",
  "rekey.form.keyFileRemoved": "The key file is removed from the vault.",
  "rekey.form.otherSlots": "This vault also opens with {passkeys} passkey(s) and {devices} device(s). This version cannot keep them: the re-key removes them. Add them again afterwards.",
  "rekey.form.otherSlotsConsent": "Remove these passkeys and devices",
  "rekey.form.otherSlotsRequired": "Confirm that the passkeys and devices are removed.",
  "rekey.form.sameMaster": "A re-key needs a new master passphrase: the current one may have leaked too.",
  "rekey.form.submit": "Continue to the new recovery code",
  "rekey.form.checking": "Checking…",
  "rekey.code.lead": "Your new recovery code. Once you have confirmed it, the re-key is made; the old code then no longer opens this vault.",
  "rekey.code.commit": "Re-key now",
  "rekey.code.busy": "Re-keying…",
  "rekey.code.back": "Back",
  "rekey.code.slow": "Every record of the vault is sealed under the new key. This can take a while for a large vault.",

  // Step 3: done
  "rekey.done.title": "Vault re-keyed",
  "rekey.done.lead": "The vault has a new data key, a new master passphrase and recovery code {sequence}. Every password is still the same.",
  "rekey.done.rotation": {
    one: "{count} entry was readable with the former key. Its password stays valid at the site until you change it there.",
    other: "{count} entries were readable with the former key. Their passwords stay valid at the sites until you change them there.",
  },
  "rekey.done.removedSlots": "{passkeys} passkey(s) and {devices} device(s) no longer open the vault.",
  "rekey.done.backupHeading": "Make a new backup",
  "rekey.done.backupText":
    "Backups from before the re-key still open with what opened them then (the old master passphrase and recovery code, passkeys and devices), and give everything they held. Make a backup of the re-keyed vault now and remove the old ones where you keep them.",
  "rekey.done.backup": "Make a backup now",
  "rekey.done.backingUp": "Backing up…",
  "rekey.done.backedUp": "Backup saved: {file}",
  "rekey.done.openRotation": "Open the rotation list",
  "rekey.notify.done": "The vault is re-keyed. Work through the rotation list now.",

  // Banner in the vault view
  "rekey.banner.text": {
    one: "{count} password from before the re-key is still to be changed at its site.",
    other: "{count} passwords from before the re-key are still to be changed at their sites.",
  },
  "rekey.banner.done": "Every entry from before the re-key is checked off. Forget the passwords from before it.",
  "rekey.banner.open": "Rotation list",

  // Rotation dialog
  "rotation.title": "Rotation list",
  "rotation.lead":
    "These entries were readable with the former key. For each: rotate the password in the vault (the old one stays one click away in the history), change it at the site, then check it off.",
  "rotation.since": "Re-keyed on {date}.",
  "rotation.open": {
    one: "{count} open",
    other: "{count} open",
  },
  "rotation.loading": "Loading…",
  "rotation.list": "Open entries",
  "rotation.noUsername": "(no username)",
  "rotation.openSite": "Open the website of {title}",
  "rotation.state.toRotate": "To rotate",
  "rotation.state.rotated": "Rotated in the vault: now change it at the site",
  "rotation.state.source": "Change its secrets at their source",
  "rotation.state.trashed": "In the trash",
  "rotation.state.readOnly": "Written by a newer Hatchlock: change it there",
  "rotation.rotate": "Rotate",
  "rotation.rotateLabel": "Rotate the password of {title}",
  "rotation.rotated": "New password for {title}. Change it at the site now.",
  "rotation.copy": "Copy password",
  "rotation.copyLabel": "Copy the password of {title}",
  "rotation.copied": "Password of {title} copied.",
  "rotation.done": "Changed at the site",
  "rotation.doneLabel": "{title}: changed at the site",
  "rotation.checkedOff": "{title} is checked off.",
  "rotation.unused": "No longer used",
  "rotation.unusedLabel": "{title} is no longer used",
  "rotation.unusedConfirm": "Delete “{title}” for good, with its passwords, fields and attachments? This cannot be undone. Deleting does not change the password at the site: if the account still exists, change its password or close it there.",
  "rotation.unusedYes": "Delete for good",
  "rotation.deleted": "“{title}” deleted. Close the account at the site too, if it still exists.",
  "rotation.notesHint":
    "Notes, cards and other entries: secrets kept in them (security answers, recovery codes of other services, one-time code keys) were exposed the same way. Change them at their source, then check the entry off.",
  "rotation.empty": "Every entry is checked off.",
  "rotation.forget.heading": "Forget passwords from before the re-key",
  "rotation.forget.text":
    "Removes the previous passwords of every entry from before the re-key, for good. The vault then keeps nothing derived from the former key, unless a current password still needs it.",
  "rotation.forget.start": "Forget passwords from before the re-key…",
  "rotation.forget.confirm": "This cannot be undone. Remove the previous passwords now?",
  "rotation.forget.yes": "Remove them for good",
  "rotation.forget.busy": "Removing…",
  "rotation.forget.done": {
    one: "{count} previous password removed; the rotation list is closed.",
    other: "{count} previous passwords removed; the rotation list is closed.",
  },
  "rotation.forget.stillOld": {
    one: "{count} entry still uses a password set before the re-key.",
    other: "{count} entries still use a password set before the re-key.",
  },
  "rotation.forget.keysKept": "The vault keeps the keys those passwords need.",
  "rotation.closed": "There is no rotation list (any more).",
} as const satisfies Record<string, Message>;
