import type { Message } from "../types";

/** Passkeys: unlock screen, "Confirm with" in every re-entry, the Security dialog's section, the recover flow. */
export const passkey = {
  // What a passkey is asked for and what can go wrong
  "passkey.error.cancelled": "The passkey was not confirmed. Try again; if this device has no passkey for this vault, use another way.",
  "passkey.error.exists": "This device or security key already has a passkey for this vault.",
  "passkey.error.failed": "The browser could not use the passkey. Try again, or use another way.",
  "passkey.error.inconsistent": "This passkey gives inconsistent results, so it cannot protect the vault; use another one. Nothing was added.",
  "passkey.error.noPrf":
    "This passkey provider does not support unlocking (it lacks the PRF extension). Use another one, such as the one built into your device or a security key.",
  "passkey.error.unsupported": "This browser or device cannot use passkeys here. Use another browser or another way.",
  "passkey.unnamed": "Passkey without a name",

  // Unlock screen
  "passkey.unlock.submit": "Unlock with passkey",
  "passkey.unlock.waiting": "Waiting for your passkey…",
  "passkey.unlock.leadBoth": "Use your passkey or your master passphrase to continue.",
  "passkey.unlock.lead": "Use your passkey to continue. This vault has no master passphrase.",
  "passkey.unlock.or": "or",
  "passkey.unlock.notWorking": "Passkey not working? Use your recovery code",

  // Re-entry
  "passkey.reEntry.legend": "Confirm with",
  "passkey.reEntry.passkey": "Passkey",
  "passkey.reEntry.master": "Master passphrase",
  "passkey.reEntry.hint":
    "Your browser asks for the passkey next. Many devices accept their password or PIN instead of a fingerprint or face: whoever knows it can confirm this too.",
  "passkey.reEntry.title": "Confirm that it is you",
  "passkey.reEntry.waiting": "Confirming…",
  "passkey.reEntry.reprompt":
    "This entry asks you to confirm that it is you before its passwords, hidden values and one-time codes are shown or copied. Once confirmed, such entries stay open for two minutes or until the vault locks.",

  // Import of a token into a vault without a master passphrase
  "passkey.token.label": "Passphrase of the token",
  "passkey.token.repeat": "Repeat the passphrase of the token",
  "passkey.token.mismatch": "The two passphrases differ.",
  "passkey.token.description":
    "This token was created outside this vault. Enter the master passphrase it was created with, twice: this vault has no master passphrase to compare it with, and a typing mistake would give wrong passwords.",

  // Security dialog: what opens the vault
  "passkey.status.title": "Opened with passkeys",
  "passkey.status.text": "This vault has no master passphrase. Your passkeys open it, and the recovery code lets you back in.",
  "passkey.status.eitherTitle": "Master passphrase or passkey",
  "passkey.status.eitherText": "Your master passphrase or one of your passkeys opens this vault: it is as safe as the weaker of the two.",
  "passkey.status.keyFileTitle": "Master passphrase with key file, or passkey",
  "passkey.status.keyFileText": "Your master passphrase together with the key file, or one of your passkeys alone, opens this vault.",
  "passkey.recovery.exists": "This vault has recovery code {sequence}. It is the way back if your passkeys no longer work; it is never shown again.",
  "passkey.list.heading": "Passkeys",
  "passkey.list.text":
    "Unlock with a fingerprint, your face, a PIN or a security key instead of typing the master passphrase. Add one for each device: a passkey may give another result on another device, even if it is synchronised.",
  "passkey.list.none": "This vault has no passkey yet.",
  "passkey.list.added": "added {date}",
  "passkey.list.unsupported": "This browser cannot add or use passkeys here.",
  "passkey.action.add": "Add a passkey",
  "passkey.action.test": "Test",
  "passkey.action.testLabel": "Test {label}",
  "passkey.action.removeLabel": "Remove {label}",
  "passkey.notify.tested": "{label} opens this vault.",
  "passkey.notify.added": "{label} now opens this vault.",
  "passkey.notify.removed": "{label} can no longer open this vault.",

  // Security dialog: adding one
  "passkey.add.title": "Add a passkey",
  "passkey.add.lead":
    "Whoever can use this device or security key, with its fingerprint, face, PIN or device password, and has your vault file can then open the vault.",
  "passkey.add.name": "Name of the passkey",
  "passkey.add.namePlaceholder": "MacBook Touch ID",
  "passkey.add.nameHint": "So that you recognise the device or security key later.",
  "passkey.add.next": "Continue",
  "passkey.add.checking": "Checking…",
  "passkey.create.lead":
    "Your browser now asks twice: once to create the passkey, and once to confirm that it opens this vault. It may show “localhost” as the website: that is Hatchlock on this computer.",
  "passkey.create.submit": "Create the passkey",
  "passkey.create.confirmLead": "The passkey was created. Confirm it once more, so that Hatchlock knows it opens this vault.",
  "passkey.create.confirm": "Confirm the new passkey",
  "passkey.create.waiting": "Follow the steps in your browser…",
  "passkey.create.leftover": "If the browser created a passkey, delete it in your device's passwords or on the security key: it opens nothing.",

  // Security dialog: removing one
  "passkey.remove.title": "Remove passkey?",
  "passkey.remove.lead": "{label} will no longer open this vault.",
  "passkey.remove.warning":
    "Copies of the vault made before now can still be opened with it. If the device or security key may be in someone else's hands, re-key the vault too.",
  "passkey.remove.submit": "Remove passkey",
  "passkey.remove.removing": "Removing…",
  "passkey.removed.title": "Passkey removed",
  "passkey.removed.text":
    "{label} no longer opens this vault. The passkey itself is still on your device or security key; delete it there. It is listed under “localhost”.",
  "passkey.removed.rekeyAdvice":
    "Could someone else have that device and unlock it, and also have a copy of your vault file? Then re-key the vault as well.",

  // Security dialog: the vault's master passphrase
  "passkey.master.none": "This vault has no master passphrase. The command line (hatch) needs one.",
  "passkey.master.set": "Set a master passphrase",
  "passkey.master.setLead": "Confirm with a passkey and choose the master passphrase. Your passwords stay the same.",
  "passkey.master.changeLead":
    "Your passwords stay the same: only the encryption of the vault changes. With a passkey you do not need the current passphrase.",
  "passkey.master.remove": "Remove master passphrase",
  "passkey.master.removeTitle": "Remove master passphrase?",
  "passkey.master.removeLead":
    "Your passkeys and the recovery code then are the only ways into this vault. Confirm with a passkey, so that it is certain that one works.",
  "passkey.master.removeWarning":
    "The command line (hatch) can no longer open the vault. If your passkeys stop working, only the recovery code helps: make sure you still have it.",
  "passkey.master.removeKeyFile": "The key file is no longer needed either.",
  "passkey.master.removed": "Master passphrase removed. Your passkeys and the recovery code open this vault.",
  "passkey.master.wasSet": "Master passphrase set. Your passwords stay the same.",

  // Recover flow
  "passkey.recover.legend": "How do you want to unlock from now on?",
  "passkey.recover.master": "With a new master passphrase (and your passkeys)",
  "passkey.recover.none": "Only with my passkeys, without a master passphrase",
  "passkey.recover.noneHint": "One of your passkeys has to open the vault now, so that you do not lock yourself out.",
  "passkey.recover.test": "Test a passkey and continue",
  "passkey.recover.doneText":
    "The new recovery code is set up and your passkeys open the vault. Your old recovery code and your old master passphrase no longer open this vault file. Copies of the file made before still open with what opened them then.",
  "passkey.recover.done": "Your new recovery code is set up. Your passwords stay the same, and your passkeys open the vault.",
} as const satisfies Record<string, Message>;
