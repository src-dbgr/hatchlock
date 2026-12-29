import type { Message } from "../types";

/** Unlock, create vault, recovery code, key file, master passphrase and its strength. */
export const auth = {
  // shared labels
  "auth.master.label": "Master passphrase",
  "auth.master.repeatLabel": "Repeat master passphrase",
  "auth.master.newLabel": "New master passphrase",
  "auth.master.repeatNewLabel": "Repeat new master passphrase",
  "auth.master.currentLabel": "Current master passphrase",
  "auth.master.forgot": "Forgot your master passphrase?",
  "auth.master.removeKeyFile": "Remove the key file from this vault",
  "auth.master.removeKeyFileWarning":
    "The vault will then be protected by your master passphrase only. A stolen vault file can be attacked by guessing the passphrase.",

  // passphrase input
  "auth.passphrase.optional": " optional",
  "auth.passphrase.show": "Show {label}",
  "auth.passphrase.hide": "Hide {label}",

  // key file
  "auth.keyFile.label": "Key file",
  "auth.keyFile.choose": "Choose your key file.",
  "auth.keyFile.notAKeyFile": "This does not look like a key file.",
  "auth.keyFile.hint": "This vault is protected with a key file – choose its key file (saved as {fileName}).",
  "auth.keyFile.explainer":
    "A key file is a second secret stored as a small file, for example on a USB stick. Without it, a stolen vault file is useless.",
  "auth.keyFile.learnMore": "Learn more",
  "auth.keyFile.learnMoreGuesses":
    "With a key file, nobody can test guesses of your master passphrase against a stolen vault file, no matter how much computing power they have. The price: without the key file the vault cannot be opened, so keep a backup – a second USB stick or the printed key text.",
  "auth.keyFile.learnMoreSwitch":
    "Turning it on or off never changes any password; only the vault encryption changes. Without a key file, the vault is protected by your master passphrase and Argon2id alone.",
  "auth.keyFile.creating": "Creating key file…",
  "auth.keyFile.copied": "Key text copied. The clipboard clears in 20 s.",
  "auth.keyFile.copyFailed": "Could not copy to the clipboard.",
  "auth.keyFile.saving": "Your browser is saving {fileName}. Store it on a USB stick and keep a backup – for example this key text on paper.",
  "auth.keyFile.kept": "You already saved this key file as {fileName}. It stays the one for this vault.",
  "auth.keyFile.keyText": "Key text",
  "auth.keyFile.downloadAgain": "Download again",
  "auth.keyFile.saved": "I have saved the key file",

  // unlock
  "auth.unlock.title": "Unlock {name}",
  "auth.unlock.lead": "Enter your master passphrase to continue.",
  "auth.unlock.enterMaster": "Enter your master passphrase.",
  "auth.unlock.keyFilePreloaded": "Key file loaded from the start command",
  "auth.unlock.unlocking": "Unlocking…",
  "auth.unlock.submit": "Unlock",
  "auth.unlock.quit": "Quit the app",
  "auth.unlock.quitTitle": "Quit the app?",
  "auth.unlock.quitConfirm": "Quit",
  "auth.unlock.quitBody": "The app stops. Start it again when you need your passwords.",

  // create vault
  "auth.create.saveKeyFileFirst": "Save the key file and tick “{label}” first.",
  "auth.create.codeKept": "Your recovery code stays the same: keep the one you wrote down. You type two of its groups again.",
  "auth.create.codeDiscarded":
    "The app was locked meanwhile, so the code shown before was discarded. {destroy} This is a new one: write down this one.",
  "auth.create.codeTitle": "Your recovery code",
  "auth.create.commit": "Create vault",
  "auth.create.committing": "Creating vault…",
  "auth.create.title": "Create vault {name}",
  "auth.create.quotedName": "“{name}”",
  "auth.create.nothingSaved": "Nothing is saved until you create it.",
  "auth.create.chooseAnother": "Choose another vault",
  "auth.create.lead":
    "Choose one master passphrase. It opens the vault; the passwords are generated from the vault's own random key, so changing the master passphrase later changes no password. Pick something you will remember: if you forget it, the recovery code you get in the next step is the only way back.",
  "auth.create.addKeyFile": "Add a key file (optional)",
  "auth.create.keyFileOn": "On",
  "auth.create.dontUseKeyFile": "Don’t use a key file",
  "auth.create.createKeyFile": "Create key file",
  "auth.create.preparing": "Preparing…",
  "auth.create.next": "Next: your recovery code",

  // recovery code
  "auth.recovery.destroySheet": "Destroy the sheet you just wrote; it does not open the vault.",
  "auth.recovery.onlyWayBack": "only way back",
  "auth.recovery.explainForgot":
    "If you ever forget your master passphrase, this code is the {onlyWayBack} into this vault. There is no reset by e-mail: without the code, a forgotten master passphrase means every password in the vault is lost for good.",
  "auth.recovery.writeOnPaper": "Write it on paper by hand",
  "auth.recovery.explainKeep":
    "{writeOnPaper} and keep it somewhere safe and offline, like a spare house key: with your important documents, for example, but not next to your computer or in your laptop bag. Not in a photo, a note app, a cloud document or an e-mail. Anyone with the code and a copy of your vault file can open the vault.",
  "auth.recovery.explainPrint":
    "Printing leaves copies outside Hatchlock: in the print queue, in the printer's memory, and a network or cloud printer passes it on. If you print it, use a printer connected directly to this computer, and never “Save as PDF”.",
  "auth.recovery.code": "Recovery code",
  "auth.recovery.sheetHead": "Hatchlock recovery code {sequence} of the vault “{name}”, {date}",
  "auth.recovery.groups": "The 11 groups of the code",
  "auth.recovery.groupChars": "Group {number}: {chars}",
  "auth.recovery.sheetFoot":
    "Type it in any case; O counts as 0, I and L as 1. Keep this sheet offline. A sheet with a lower number no longer opens the vault. Printed: only on a printer connected directly to the computer; “Save as PDF” would put the code on the disk.",
  "auth.recovery.typeBoth": "Type both groups.",
  "auth.recovery.lookAgain": "{message} Look at the code again if you need to.",
  "auth.recovery.save": "Save the recovery code",
  "auth.recovery.print": "Print",
  "auth.recovery.writtenDown": "I have written it down",
  "auth.recovery.confirmLead": "To confirm that you have it, type groups {first} and {second} of your recovery code as you wrote them down.",
  "auth.recovery.group": "Group {number}",
  "auth.recovery.showAgain": "Show the code again",
  "auth.recovery.savingSlow": "Saving – this takes a moment.",

  // recover ("Forgot your master passphrase?")
  "auth.recover.cancelled": "Nothing was changed. Your recovery code and master passphrase still work.",
  "auth.recover.typeCode": "Type your recovery code.",
  "auth.recover.chooseKeyFileOrRemove": "Choose the vault's key file, or remove it from the vault.",
  "auth.recover.doneNotice": "Your new master passphrase and your new recovery code are set up. Your passwords stay the same.",
  "auth.recover.titleDone": "Your vault is open again",
  "auth.recover.titleNewCode": "Your new recovery code",
  "auth.recover.titleMaster": "Choose a new master passphrase",
  "auth.recover.interrupted":
    "The recovery was interrupted before it was finished. Nothing was changed; start again with your recovery code.",
  "auth.recover.startAgain": "Start again",
  "auth.recover.codeLead":
    "Your recovery code opens the vault {name} once, to set a new master passphrase. You then get a new recovery code. Until both are set up at the end, nothing changes.",
  "auth.recover.codeHint":
    "The 11 groups from your sheet. Case, spaces and hyphens do not matter; O counts as 0, I and L as 1. If you have several sheets, use the one with the highest number.",
  "auth.recover.checking": "Checking…",
  "auth.recover.masterLead":
    "The recovery code is right. Choose a new master passphrase. Your passwords stay the same; the old master passphrase will no longer open this vault.",
  "auth.recover.keyFileKept": "This vault is protected with a key file and keeps it: choose it (saved as {fileName}).",
  "auth.recover.nextNewCode": "Next: your new recovery code",
  "auth.recover.commit": "Save and open the vault",
  "auth.recover.newCodeLead": "It replaces your current recovery code, which stops working once the new one is set up.",
  "auth.recover.done":
    "The new master passphrase and recovery code are set up. Your old master passphrase and your old recovery code no longer open this vault file. Copies of the file made before still open with the old master passphrase (and, if they were made after the vault had a recovery code, with the old recovery code).",
  "auth.recover.openVault": "Open the vault",

  // new passphrase fields
  "auth.newPassphrase.atLeast": { one: "At least {count} character", other: "At least {count} characters" },
  "auth.newPassphrase.tip": "Tip: {count} or more random words, e.g. picked with dice",
  "auth.newPassphrase.words": { one: "{count} word", other: "{count} words" },
  "auth.newPassphrase.suggest": "Suggest a passphrase",
  "auth.newPassphrase.suggestHint": "random words, made on this computer",
  "auth.newPassphrase.note": "Nobody can recover your master passphrase if you forget it.",
  "auth.newPassphrase.keyFileNote":
    " With a key file (below), the vault file alone is not enough to test guesses, so a weaker passphrase is less of a risk.",
  "auth.newPassphrase.match": "Passphrases match.",
  "auth.newPassphrase.noMatchYet": "Passphrases do not match yet.",
  "auth.newPassphrase.tooShort.master": {
    one: "The master passphrase needs at least {count} character.",
    other: "The master passphrase needs at least {count} characters.",
  },
  "auth.newPassphrase.tooShort.export": {
    one: "The export passphrase needs at least {count} character.",
    other: "The export passphrase needs at least {count} characters.",
  },
  "auth.newPassphrase.mismatch": "The two passphrases do not match.",
  "auth.newPassphrase.writeDown": "Write this passphrase down now and keep it somewhere safe:",
  "auth.newPassphrase.canChange": "You can change words or replace it before you continue.",
  "auth.newPassphrase.hidden": "The suggestion is hidden. Show it with the eye button of the field to write it down.",

  // strength
  "auth.strength.tooWeak": "Too weak",
  "auth.strength.fair": "Fair",
  "auth.strength.strong": "Strong",
  "auth.strength.veryStrong": "Very strong",
  "auth.strength.label": "Strength: {verdict}",
  "auth.strength.labelSentence": "Strength: {verdict}.",
  "auth.strength.suggestedDetail": {
    one: "· {count} random word – exact, not an estimate. Suggestion filled in; shown below.",
    other: "· {count} random words – exact, not an estimate. Suggestion filled in; shown below.",
  },
  "auth.strength.suggestedAnnouncement": "Strength: {verdict}, exact. Suggestion filled in; shown below.",
  "auth.strength.empty": "Strength: type a passphrase, or let the app suggest one.",
  "auth.strength.failed": "Strength could not be estimated (the strength checker did not load). Only the minimum length is checked.",
  "auth.strength.failedAnnouncement": "Strength could not be estimated. Only the minimum length is checked.",
  "auth.strength.estimating": "Estimating strength…",
  "auth.strength.tooWeakInline": " – too easy to guess, the app will not accept it",
  "auth.strength.tooWeakAnnouncement": "Too easy to guess, the app will not accept it.",
  "auth.strength.fairWarning.vault":
    "Fair is accepted, but someone with a copy of your vault file could guess it with enough effort. Try “Suggest a passphrase”.",
  "auth.strength.fairWarning.export":
    "Fair is accepted, but someone with a copy of your export file could guess it with enough effort. Try “Suggest a passphrase”.",
  "auth.strength.problem":
    "This passphrase is too weak: someone with a copy of the file it protects could guess it. Add more random words, or use “Suggest a passphrase”.",

  // leak check against the Pwned Passwords file of "Check passwords" (done by the app’s server; offLocked: no vault is open, so "Check passwords" cannot be reached)
  "auth.leakCheck.on": "Checked against your Pwned Passwords file {file} when you continue.",
  "auth.leakCheck.onIfChanged":
    "Checked against your Pwned Passwords file {file} when you continue, unless you keep the current master passphrase.",
  "auth.leakCheck.off": "Not checked against leaked passwords: no Pwned Passwords file is set (see “Check passwords”).",
  "auth.leakCheck.offLocked":
    "Not checked against leaked passwords: no Pwned Passwords file is set. Once a vault is open, you can choose one in “Check passwords” for later passphrases.",
  "auth.leakCheck.skipped": "The leak check was skipped: {reason} Choose the file again in “Check passwords”.",

  // change master passphrase
  "auth.change.sameMaster": "The new master passphrase is the same as the current one.",
  "auth.change.enterCurrent": "Enter your current master passphrase.",
  "auth.change.doneKeyFileRemoved": "Master passphrase changed and key file removed. Your passwords stay the same.",
  "auth.change.done": "Master passphrase changed. Your passwords stay the same.",
  "auth.change.currentWrong": "The current master passphrase is wrong.",
  "auth.change.lead": "Your passwords stay the same: only the encryption of the vault changes. Afterwards, unlock with the new passphrase.",
  "auth.change.keyFileRemoved": "It is removed from the vault.",
  "auth.change.keyFileStays": "It stays the same.",
  "auth.change.sameAsCurrent": "This is your current master passphrase. Choose a different one.",
  "auth.change.keepsKeyFile": "The vault keeps its key file.",
  "auth.change.reencrypting": "Re-encrypting the vault with Argon2id – this takes a few seconds.",
  "auth.change.changing": "Changing…",
  "auth.change.submit": "Change master passphrase",

  // zxcvbn's feedback on a passphrase (lib/strength.ts, keys of zxcvbn)
  "auth.zxcvbn.warning.straightRow": "Straight rows of keys on your keyboard are easy to guess.",
  "auth.zxcvbn.warning.keyPattern": "Short keyboard patterns are easy to guess.",
  "auth.zxcvbn.warning.simpleRepeat": "Repeated characters like “aaa” are easy to guess.",
  "auth.zxcvbn.warning.extendedRepeat": "Repeated character patterns like “abcabcabc” are easy to guess.",
  "auth.zxcvbn.warning.sequences": "Common character sequences like “abc” are easy to guess.",
  "auth.zxcvbn.warning.recentYears": "Recent years are easy to guess.",
  "auth.zxcvbn.warning.dates": "Dates are easy to guess.",
  "auth.zxcvbn.warning.topTen": "This is a heavily used password.",
  "auth.zxcvbn.warning.topHundred": "This is a frequently used password.",
  "auth.zxcvbn.warning.common": "This is a commonly used password.",
  "auth.zxcvbn.warning.similarToCommon": "This is similar to a commonly used password.",
  "auth.zxcvbn.warning.wordByItself": "Single words are easy to guess.",
  "auth.zxcvbn.warning.namesByThemselves": "Single names or surnames are easy to guess.",
  "auth.zxcvbn.warning.commonNames": "Common names and surnames are easy to guess.",
  "auth.zxcvbn.warning.userInputs": "There should not be any personal or page related data.",
  "auth.zxcvbn.warning.pwned": "This password was exposed by a data breach on the Internet.",
  "auth.zxcvbn.suggestion.l33t": "Avoid predictable letter substitutions like “@” for “a”.",
  "auth.zxcvbn.suggestion.reverseWords": "Avoid reversed spellings of common words.",
  "auth.zxcvbn.suggestion.allUppercase": "Capitalise some, but not all letters.",
  "auth.zxcvbn.suggestion.capitalization": "Capitalise more than the first letter.",
  "auth.zxcvbn.suggestion.dates": "Avoid dates and years that are associated with you.",
  "auth.zxcvbn.suggestion.recentYears": "Avoid recent years.",
  "auth.zxcvbn.suggestion.associatedYears": "Avoid years that are associated with you.",
  "auth.zxcvbn.suggestion.sequences": "Avoid common character sequences.",
  "auth.zxcvbn.suggestion.repeated": "Avoid repeated words and characters.",
  "auth.zxcvbn.suggestion.longerKeyboardPattern": "Use longer keyboard patterns and change typing direction multiple times.",
  "auth.zxcvbn.suggestion.anotherWord": "Add more words that are less common.",
  "auth.zxcvbn.suggestion.useWords": "Use multiple words, but avoid common phrases.",
  "auth.zxcvbn.suggestion.noNeed": "You can create strong passphrases without using symbols, numbers, or uppercase letters.",
  "auth.zxcvbn.suggestion.pwned": "If you use this password elsewhere, change it.",
} as const satisfies Record<string, Message>;
