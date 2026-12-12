import type { Message } from "../types";

/** Import from a file, export, password health. */
export const io = {
  // shared by import and export
  "io.exportPassphrase": "Export passphrase",
  "io.warnings": { one: "{count} warning", other: "{count} warnings" },

  // import: how to export from other apps (menu names are those apps' own)
  "io.import.how.hatchlock": "Import / Export → Export… → Complete (JSON)",
  "io.import.how.bitwarden": "Tools → Export vault → .json, or .json (Encrypted) with “Password protected”; .csv works too",
  "io.import.how.onePassword": "File → Export → the account → “1PUX” (.1pux, with attachments); CSV works too",
  "io.import.how.apple": "Passwords app: File → Export All Passwords to File; Safari: File → Export → Passwords",
  "io.import.how.proton": "Settings → Export → “PGP-encrypted” or “ZIP”, without file attachments (.zip); CSV works too",
  "io.import.how.chromium": "Settings → Passwords → Export passwords",
  "io.import.how.firefox": "Passwords → ⋯ → Export passwords",
  "io.import.source.other": "Other",
  "io.import.how.other": "a CSV with a header row containing name/site, url, username and password columns",
  "io.import.jsonNote":
    "A JSON export brings every kind of entry (logins, notes, cards, identities, SSH keys) with its fields, " +
    "folders as tags, favourites and previous passwords. Passkeys are not part of it, attachments only of an encrypted complete export of Hatchlock.",

  // import: file check and texts
  "io.import.fileEmpty": "The file is empty.",
  "io.import.fileTooLarge": "The file is larger than 5 MiB.",
  "io.import.fileTooLargeAge": "The file is larger than 64 MiB, more than Hatchlock imports at once.",
  "io.import.fileTooLargeProton": "The file is larger than 16 MiB. Export again from Proton Pass without file attachments.",
  "io.import.fileTooLargeOnePassword":
    "The file is larger than 16 MiB, more than Hatchlock imports at once. Move large attachments out of 1Password, or export one vault at a time.",
  "io.import.fileType": "Choose a .json, .csv, .zip or .1pux file (or an encrypted export, .age or .pgp).",
  "io.import.summary.found": { one: "{count} entry found", other: "{count} entries found" },
  "io.import.summary.duplicates": "{count} already in the vault",
  "io.import.summary.skipped": { one: "{count} row skipped", other: "{count} rows skipped" },
  "io.import.notImportedLine.row": { one: "{what}: {count} row", other: "{what}: {count} rows" },
  "io.import.notImportedLine.item": { one: "{what}: {count} item", other: "{what}: {count} items" },
  "io.import.nothing": "Nothing to import",
  "io.import.button": { one: "Import {count} entry", other: "Import {count} entries" },
  "io.import.result.imported": { one: "{count} entry imported{restored}.", other: "{count} entries imported{restored}." },
  "io.import.result.restored": " ({count} restored as generated)",
  "io.import.result.duplicatesSkipped": { one: "{count} duplicate skipped", other: "{count} duplicates skipped" },
  "io.import.result.rowsSkipped": { one: "{count} unusable row skipped", other: "{count} unusable rows skipped" },
  "io.import.format.generic": "Generic CSV",
  "io.import.format.hatchlock": "Hatchlock (complete export)",
  "io.import.duplicateSkipped": "Duplicate – skipped",
  "io.import.duplicateAdded": "Duplicate – added again",

  // import dialog
  "io.import.title": "Import from a file",
  "io.import.encryptedAge": "{file} is an encrypted export (age format). Enter the passphrase it was exported with.",
  "io.import.encryptedBitwarden":
    "{file} is a password-protected Bitwarden export. Enter the password you chose when exporting it from Bitwarden.",
  "io.import.exportPassword": "Export password",
  "io.import.passphraseRequired": "Enter the passphrase of the export.",
  "io.import.wrongPassphrase": "Wrong passphrase for this file.",
  "io.import.decryptingAge": "Decrypting (scrypt) – this takes a few seconds…",
  "io.import.decryptingBitwarden": "Decrypting (Bitwarden's key derivation) – this takes a few seconds…",
  "io.import.encryptedProton": "{file} is an encrypted Proton Pass export. Enter the passphrase you chose when exporting it from Proton Pass.",
  "io.import.decryptingProton": "Decrypting (OpenPGP) – this takes a moment…",
  "io.import.chooseAnother": "Choose another file",
  "io.import.decrypting": "Decrypting…",
  "io.import.decryptAndPreview": "Decrypt and preview",
  "io.import.lead":
    "Choose an export of Hatchlock or Bitwarden ({json}, also password-protected), of Proton Pass ({zip}, also PGP-encrypted), of 1Password ({pux}, with attachments), an encrypted export of Hatchlock ({age}), or a CSV export of another password manager or browser.",
  "io.import.plainWarning": "An unencrypted export contains your passwords in plain text. Delete it (and empty the trash) after the import.",
  "io.import.fileLabel": "File to import",
  "io.import.fileHint": "At most 5 MiB (a Proton Pass or 1Password export 16 MiB, an encrypted export of Hatchlock 64 MiB). Nothing is saved before you confirm the preview.",
  "io.import.reading": "Reading {fileName}…",
  "io.import.notTakenOver": "Not taken over",
  "io.import.itemsLabel": "Entries in the file",
  "io.import.more": "and {count} more",
  "io.import.duplicatesLegend": {
    one: "{count} entry is already in the vault (same account: same site and username, or same username at the same web address)",
    other: "{count} entries are already in the vault (same account: same site and username, or same username at the same web address)",
  },
  "io.import.skipDuplicates": "Skip duplicates",
  "io.import.importDuplicates": "Import duplicates too",
  "io.import.savedNote":
    "Imported passwords are saved encrypted in the vault and marked “saved”. Entries exported from this vault with a generated password come back as generated entries. Only a 1Password export (.1pux) and an encrypted complete export of Hatchlock bring attachments; other export files have none.",
  "io.import.importing": "Importing…",
  "io.import.deleteReminder": "Now delete the exported file – it contains your passwords in plain text.",

  // export
  "io.export.exported": {
    one: "Exported {count} entry to {fileName} (in your downloads).",
    other: "Exported {count} entries to {fileName} (in your downloads).",
  },
  "io.export.title": "Export entries",
  "io.export.description":
    "Every entry with its current password. Attachments are in the encrypted complete export only: the plain export and the CSV leave them out.",
  "io.export.content": "Content",
  "io.export.json": "Complete (JSON, recommended)",
  "io.export.jsonHint":
    "Every entry of every kind with its fields, tags, favourites, previous passwords and (encrypted only) attachments, in Bitwarden’s JSON format: import it here again without losing anything, or into Bitwarden (without the attachments).",
  "io.export.csv": "Logins and notes (CSV)",
  "io.export.csvHint":
    "For 1Password, Proton Pass, browsers and other managers that read Bitwarden’s CSV. Cards and identities become logins, previous passwords and tags are left out.",
  "io.export.format": "Format",
  "io.export.encrypted": "Encrypted (.age, recommended)",
  "io.export.encryptedHint": "Protected by a passphrase you choose, in the open age format. Import it here again, or open it with the age tool: {command}",
  "io.export.plain": "Unencrypted",
  "io.export.plainHint": "To move to another password manager, which reads the file directly.",
  "io.export.repeatPassphrase": "Repeat export passphrase",
  "io.export.passphraseNote":
    "Anyone with the file and this passphrase sees all your passwords. Use a different passphrase than your master passphrase: you may need to tell it to someone or keep it with the file.",
  "io.export.sameAsMaster": "This is the master passphrase you typed below. A different one is recommended.",
  "io.export.plainWarning":
    "The file contains {strong}. Anyone who gets it – a sync folder, a backup, another user of this computer – can read them. Import it where you need it, then delete it and empty the trash.",
  "io.export.plainWarningStrong": "all passwords in plain text",
  "io.export.nameLabel": "Type the vault name ({vault}) to confirm",
  "io.export.nameRequired": "Type the vault name ({vault}) to confirm the export in plain text.",
  "io.export.master": "Master passphrase",
  "io.export.masterHint": "Confirms that it is you: an unlocked vault alone is not enough to export all passwords.",
  "io.export.masterRequired": "Enter your master passphrase.",
  "io.export.masterWrong": "The master passphrase is wrong.",
  "io.export.busyEncrypted": "Checking the master passphrase and encrypting (Argon2id, then scrypt) – this takes a few seconds.",
  "io.export.busyPlain": "Checking the master passphrase (Argon2id) – this takes a few seconds.",
  "io.export.exporting": "Exporting…",
  "io.export.exportEncrypted": "Export encrypted file",
  "io.export.exportPlain": "Export {format} in plain text",
  "io.export.skipped": "Left out of the export because they are damaged and could not be opened: {names}.",
  "io.exportSelected.title": "Export selected entries",
  "io.exportSelected.description": {
    one: "The selected entry, complete and encrypted: to give it to someone who uses Hatchlock.",
    other: "The {count} selected entries, complete and encrypted: to give them to someone who uses Hatchlock.",
  },
  "io.exportSelected.listName": "Selected entries",
  "io.exportSelected.contains":
    "With all fields, one-time codes, tags, previous passwords and attachments. Not included: every other entry. Always encrypted: a file to hand over should not show its passwords to whoever gets hold of it.",
  "io.exportSelected.reprompt": {
    one: "{count} of them asks for the master passphrase before showing secrets: the master passphrase below confirms it.",
    other: "{count} of them ask for the master passphrase before showing secrets: the master passphrase below confirms them.",
  },
  "io.exportSelected.passphraseNote":
    "The other person needs this passphrase to import the file. Do not use your master passphrase, and tell it another way than the file: in person or by phone, not in the same message.",
  "io.exportSelected.masterHint": "Confirms that it is you: an unlocked vault alone is not enough to export passwords.",
  "io.exportSelected.export": { one: "Export {count} entry", other: "Export {count} entries" },
  "io.exportSelected.exported": {
    one: "{count} entry exported to {fileName} (in your downloads). The other person imports it with Import / Export → Import from a file… and the passphrase.",
    other: "{count} entries exported to {fileName} (in your downloads). The other person imports it with Import / Export → Import from a file… and the passphrase.",
  },
  "io.export.plainReminder": "The {format} file contains all your passwords in plain text. Import it where you need it, then delete it.",

  // password health
  "io.health.title": "Password health",
  "io.health.description": "Checked on this computer only: nothing is sent anywhere or stored.",
  "io.health.checking": "Checking passwords…",
  "io.health.checked": { one: "Checked {count} password.", other: "Checked {count} passwords." },
  "io.health.checkedWithFile": {
    one: "Checked {count} password, also against the Pwned Passwords file.",
    other: "Checked {count} passwords, also against the Pwned Passwords file.",
  },
  "io.health.noneFoundWithFile": " No leaked, weak or reused password found.",
  "io.health.noneFound": " No weak or reused password found.",
  "io.health.leaked": "Leaked ({count})",
  "io.health.leakedHint": "Found in known data leaks: attackers try these first, however strong they look.",
  "io.health.seen": { one: "seen {count} time", other: "seen {count} times" },
  "io.health.seenEarlier": "found by your last check against the file since unlocking",
  "io.health.weak": "Weak ({count})",
  "io.health.weakHint": "Guessable with ordinary hardware: a common password, a pattern, or too few characters.",
  "io.health.bits": "{bits} bits",
  "io.health.aboutBits": "about {bits} bits",
  "io.health.reused": "Reused ({count})",
  "io.health.reusedHint": "If one of these sites leaks the password, the others are open too.",
  "io.health.sharedBy": { one: "Shared by {count} entry", other: "Shared by {count} entries" },
  "io.health.old": "Not changed for over a year ({count})",
  "io.health.oldHint": "Not a weakness by itself, but older than the leaks of the last year: worth a look on sites that matter.",
  "io.health.setAt": "set {date}",
  "io.health.changeAdvice": "Change the password on the website first, then in the entry.",
  "io.health.duplicates": "Possible duplicates ({count})",
  "io.health.duplicatesHint":
    "The same username for the same site, by name or web address: often left by an import from several password managers. Keep the one you use and move the others to the trash.",
  "io.health.samePassword": "Same password",
  "io.health.differentPasswords": "Different passwords",
  "io.health.duplicatesLabel": "Possible duplicates: {title}",
  "io.health.generated": "generated",
  "io.health.saved": "saved",
  "io.health.changed": "{kind} · changed {date}",
  "io.health.skipped": "Not checked, the password could not be opened: {names}.",
  "io.health.breachFile": "Pwned Passwords file",
  "io.health.breachHint":
    "Also look up every password in a copy of Have I Been Pwned’s Pwned Passwords (SHA-1, ordered by hash) on this computer. The file is searched in place; nothing is sent.",
  "io.health.checkingFile": "Checking…",
  "io.health.checkFile": "Check against file",
  "io.health.showEntry": "Show {title}",
  "io.health.moveEntryToTrash": "Move {title} to the trash",
  "io.health.moveToTrash": "Move to trash",
  "io.health.movedToTrash": "{title} moved to the trash.",
  "io.health.confirmTitle": "Move {title} to the trash?",
  "io.health.confirmBody": {
    one: "{title} ({username}{url}, changed {date}) is moved to the trash. You can restore it from there for {count} day; after that it is deleted for good.",
    other: "{title} ({username}{url}, changed {date}) is moved to the trash. You can restore it from there for {count} days; after that it is deleted for good.",
  },
} as const satisfies Record<string, Message>;
