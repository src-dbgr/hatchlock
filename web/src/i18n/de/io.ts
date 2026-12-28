import type { io as source } from "../en/io";
import type { Translation } from "../types";

export const io: Translation<typeof source> = {
  "io.exportPassphrase": "Export-Passphrase",
  "io.warnings": { one: "{count} Warnung", other: "{count} Warnungen" },

  // menu names of other apps stay as in their English UI
  "io.import.how.hatchlock": "Import / Export → Export… → Vollständig (JSON)",
  "io.import.how.bitwarden": "Tools → Export vault → .json, oder .json (Encrypted) mit «Password protected»; .csv geht auch",
  "io.import.how.onePassword": "File → Export → das Konto → «1PUX» (.1pux, mit Anhängen); CSV geht auch",
  "io.import.how.apple": "App «Passwörter»: File → Export All Passwords to File; Safari: File → Export → Passwords",
  "io.import.how.proton": "Einstellungen → Exportieren → „PGP-verschlüsselt“ oder „ZIP“, ohne Dateianhänge (.zip); CSV geht auch",
  "io.import.how.keepass": "Wählen Sie direkt die .kdbx-Datei – kein Export nötig (KDBX 4: KeePassXC, KeePass ab 2.35)",
  "io.import.how.chromium": "Settings → Passwords → Export passwords",
  "io.import.how.firefox": "Passwords → ⋯ → Export passwords",
  "io.import.source.other": "Andere",
  "io.import.how.other": "eine CSV-Datei mit Kopfzeile und den Spalten name/site, url, username und password",
  "io.import.jsonNote":
    "Ein JSON-Export enthält jede Art von Eintrag (Logins, Notizen, Karten, Identitäten, SSH-Schlüssel) mit seinen Feldern, " +
    "Ordner als Tags, Favoriten und frühere Passwörter. Passkeys gehören nicht dazu, Anhänge nur zu einem verschlüsselten vollständigen Export von Hatchlock.",

  "io.import.fileEmpty": "Die Datei ist leer.",
  "io.import.fileTooLarge": "Die Datei ist grösser als 5 MiB.",
  "io.import.fileTooLargeAge": "Die Datei ist grösser als 64 MiB, mehr als Hatchlock auf einmal importiert.",
  "io.import.fileTooLargeProton": "Die Datei ist grösser als 16 MiB. Exportieren Sie erneut aus Proton Pass, ohne Dateianhänge.",
  "io.import.fileTooLargeOnePassword":
    "Die Datei ist grösser als 16 MiB, mehr als Hatchlock auf einmal importiert. Entfernen Sie grosse Anhänge aus 1Password, oder exportieren Sie einen Tresor nach dem anderen.",
  "io.import.fileTooLargeKeePass": "Die Datenbank ist grösser als 40 MiB, mehr als Hatchlock auf einmal importiert. Entfernen Sie grosse Anhänge in KeePassXC oder KeePass, speichern Sie und importieren Sie erneut.",
  "io.import.encryptedKeePass": "{file} ist eine KeePass-Datenbank. Geben Sie ihr Passwort ein, wählen Sie ihre Schlüsseldatei, falls sie eine hat, oder beides. Aus KeePass muss nichts exportiert werden.",
  "io.import.keepassPassword": "Passwort der Datenbank",
  "io.import.keepassKeyFile": "Schlüsseldatei (nur wenn die Datenbank eine hat)",
  "io.import.keepassKeyFileHint": "Jede Datei, die KeePass als Schlüsseldatei verwendet (.keyx, .key oder eine andere), bis 1 MiB. Sie wird mit dem Passwort gesendet und nicht gespeichert.",
  "io.import.keepassKeyFileTooLarge": "Eine KeePass-Schlüsseldatei wird bis 1 MiB gelesen; diese Datei ist grösser.",
  "io.import.keepassKeyRequired": "Geben Sie das Passwort der Datenbank ein, wählen Sie ihre Schlüsseldatei oder beides.",
  "io.import.decryptingKeePass": "Die Datenbank wird geöffnet…",
  "io.import.keepassKey": "Der Schlüssel der Datenbank wird abgeleitet – etwa {seconds} s",
  "io.import.keepassWaiting": "Es wird gewartet, bis der vorherige Import beendet ist…",
  "io.import.keepassMaybeImported": "Der Import wurde möglicherweise abgeschlossen. Prüfen Sie den Tresor, bevor Sie die Datenbank erneut importieren.",
  "io.import.keepassReading": "Die Einträge werden gelesen…",
  "io.import.keepassProgress": "Fortschritt beim Öffnen der Datenbank",
  "io.import.openAndPreview": "Öffnen und Vorschau",
  "io.import.cancelled": "Abgebrochen. Es wurde nichts importiert.",
  "io.import.fileType": "Wählen Sie eine .json-, .csv-, .zip-, .1pux- oder .kdbx-Datei (oder einen verschlüsselten Export, .age oder .pgp).",
  "io.import.summary.found": { one: "{count} Eintrag gefunden", other: "{count} Einträge gefunden" },
  "io.import.summary.duplicates": "{count} bereits im Tresor",
  "io.import.summary.skipped": { one: "{count} Zeile übersprungen", other: "{count} Zeilen übersprungen" },
  // {what} and {unit} are English text from the server
  "io.import.notImportedLine.row": { one: "{what}: {count} Zeile", other: "{what}: {count} Zeilen" },
  "io.import.notImportedLine.item": { one: "{what}: {count} Eintrag", other: "{what}: {count} Einträge" },
  "io.import.nothing": "Nichts zu importieren",
  "io.import.button": { one: "{count} Eintrag importieren", other: "{count} Einträge importieren" },
  "io.import.result.imported": { one: "{count} Eintrag importiert{restored}.", other: "{count} Einträge importiert{restored}." },
  "io.import.result.restored": " (davon {count} wieder als generiert)",
  "io.import.result.duplicatesSkipped": { one: "{count} Duplikat übersprungen", other: "{count} Duplikate übersprungen" },
  "io.import.result.rowsSkipped": { one: "{count} unbrauchbare Zeile übersprungen", other: "{count} unbrauchbare Zeilen übersprungen" },
  "io.import.format.generic": "Allgemeines CSV",
  "io.import.format.hatchlock": "Hatchlock (vollständiger Export)",
  "io.import.duplicateSkipped": "Duplikat – übersprungen",
  "io.import.duplicateAdded": "Duplikat – erneut hinzugefügt",

  "io.import.title": "Aus Datei importieren",
  "io.import.encryptedAge":
    "{file} ist ein verschlüsselter Export (age-Format). Geben Sie die Passphrase ein, mit der exportiert wurde.",
  "io.import.encryptedBitwarden":
    "{file} ist ein passwortgeschützter Bitwarden-Export. Geben Sie das Passwort ein, das Sie beim Export aus Bitwarden gewählt haben.",
  "io.import.exportPassword": "Export-Passwort",
  "io.import.passphraseRequired": "Geben Sie die Passphrase des Exports ein.",
  "io.import.wrongPassphrase": "Falsche Passphrase für diese Datei.",
  "io.import.decryptingAge": "Wird entschlüsselt (scrypt) – das dauert einige Sekunden…",
  "io.import.decryptingBitwarden": "Wird entschlüsselt (Schlüsselableitung von Bitwarden) – das dauert einige Sekunden…",
  "io.import.encryptedProton":
    "{file} ist ein verschlüsselter Export von Proton Pass. Geben Sie die Passphrase ein, die Sie beim Export aus Proton Pass gewählt haben.",
  "io.import.decryptingProton": "Wird entschlüsselt (OpenPGP) – einen Moment…",
  "io.import.chooseAnother": "Andere Datei wählen",
  "io.import.decrypting": "Wird entschlüsselt…",
  "io.import.decryptAndPreview": "Entschlüsseln und Vorschau zeigen",
  "io.import.lead":
    "Wählen Sie einen Export von Hatchlock oder Bitwarden ({json}, auch passwortgeschützt), von Proton Pass ({zip}, auch PGP-verschlüsselt), von 1Password ({pux}, mit Anhängen), eine Datenbank von KeePass oder KeePassXC ({kdbx}, mit Anhängen), einen verschlüsselten Export von Hatchlock ({age}) oder einen CSV-Export eines anderen Passwort-Managers oder Browsers.",
  "io.import.plainWarning":
    "Ein unverschlüsselter Export enthält Ihre Passwörter im Klartext. Löschen Sie ihn nach dem Import (und leeren Sie den Papierkorb).",
  "io.import.fileLabel": "Zu importierende Datei",
  "io.import.fileHint": "Höchstens 5 MiB (ein Export von Proton Pass oder 1Password 16 MiB, eine KeePass-Datenbank 40 MiB, ein verschlüsselter Export von Hatchlock 64 MiB). Gespeichert wird erst, wenn Sie die Vorschau bestätigen.",
  "io.import.reading": "{fileName} wird gelesen…",
  "io.import.notTakenOver": "Nicht übernommen",
  "io.import.itemsLabel": "Einträge in der Datei",
  "io.import.more": "und {count} weitere",
  "io.import.duplicatesLegend": {
    one: "{count} Eintrag ist bereits im Tresor (dasselbe Konto: gleiche Website und gleicher Benutzername, oder gleicher Benutzername unter derselben Webadresse)",
    other: "{count} Einträge sind bereits im Tresor (dasselbe Konto: gleiche Website und gleicher Benutzername, oder gleicher Benutzername unter derselben Webadresse)",
  },
  "io.import.skipDuplicates": "Duplikate überspringen",
  "io.import.importDuplicates": "Duplikate auch importieren",
  "io.import.savedNote":
    "Importierte Passwörter werden verschlüsselt im Tresor gespeichert und als «gespeichert» markiert. Einträge, die aus diesem Tresor mit einem generierten Passwort exportiert wurden, kommen als generierte Einträge zurück. Nur ein Export von 1Password (.1pux), eine KeePass-Datenbank (.kdbx) und ein verschlüsselter vollständiger Export von Hatchlock bringen Anhänge mit; andere Exportdateien enthalten keine.",
  "io.import.importing": "Wird importiert…",
  "io.import.deleteReminder": "Löschen Sie jetzt die exportierte Datei – sie enthält Ihre Passwörter im Klartext.",

  "io.export.exported": {
    one: "{count} Eintrag nach {fileName} exportiert (in Ihren Downloads).",
    other: "{count} Einträge nach {fileName} exportiert (in Ihren Downloads).",
  },
  "io.export.title": "Einträge exportieren",
  "io.export.description":
    "Jeder Eintrag mit seinem aktuellen Passwort. Anhänge enthält nur der verschlüsselte vollständige Export: Der unverschlüsselte Export und die CSV lassen sie weg.",
  "io.export.content": "Inhalt",
  "io.export.json": "Vollständig (JSON, empfohlen)",
  "io.export.jsonHint":
    "Jeder Eintrag jeder Art mit seinen Feldern, Tags, Favoriten, früheren Passwörtern und (nur verschlüsselt) Anhängen, im JSON-Format von Bitwarden: hier ohne Verlust wieder importieren oder in Bitwarden (ohne die Anhänge).",
  "io.export.csv": "Logins und Notizen (CSV)",
  "io.export.csvHint":
    "Für 1Password, Proton Pass, Browser und andere Manager, die das CSV von Bitwarden lesen. Karten und Identitäten werden zu Logins, frühere Passwörter und Tags fallen weg.",
  "io.export.format": "Format",
  "io.export.encrypted": "Verschlüsselt (.age, empfohlen)",
  "io.export.encryptedHint":
    "Geschützt durch eine Passphrase Ihrer Wahl, im offenen age-Format. Hier wieder importieren oder mit dem Programm age öffnen: {command}",
  "io.export.plain": "Unverschlüsselt",
  "io.export.plainHint": "Für den Umzug zu einem anderen Passwort-Manager, der die Datei direkt liest.",
  "io.export.repeatPassphrase": "Export-Passphrase wiederholen",
  "io.export.passphraseNote":
    "Wer die Datei und diese Passphrase hat, sieht alle Ihre Passwörter. Verwenden Sie eine andere Passphrase als Ihr Master-Passwort: Vielleicht müssen Sie sie jemandem mitteilen oder bei der Datei aufbewahren.",
  "io.export.sameAsMaster": "Das ist das Master-Passwort, das Sie unten eingegeben haben. Eine andere Passphrase wird empfohlen.",
  "io.export.plainWarning":
    "Die Datei enthält {strong}. Wer sie erhält – über einen Sync-Ordner, eine Sicherung, einen anderen Benutzer dieses Computers –, kann sie lesen. Importieren Sie sie, wo Sie sie brauchen, löschen Sie sie danach und leeren Sie den Papierkorb.",
  "io.export.plainWarningStrong": "alle Passwörter im Klartext",
  "io.export.nameLabel": "Zur Bestätigung den Tresornamen ({vault}) eingeben",
  "io.export.nameRequired": "Geben Sie den Tresornamen ({vault}) ein, um den Export im Klartext zu bestätigen.",
  "io.export.master": "Master-Passwort",
  "io.export.masterHint":
    "Bestätigt, dass Sie es sind: Ein entsperrter Tresor allein genügt nicht, um alle Passwörter zu exportieren.",
  "io.export.masterRequired": "Geben Sie Ihr Master-Passwort ein.",
  "io.export.masterWrong": "Das Master-Passwort ist falsch.",
  "io.export.busyEncrypted": "Master-Passwort wird geprüft und verschlüsselt (Argon2id, dann scrypt) – das dauert einige Sekunden.",
  "io.export.busyPlain": "Master-Passwort wird geprüft (Argon2id) – das dauert einige Sekunden.",
  "io.export.exporting": "Wird exportiert…",
  "io.export.exportEncrypted": "Verschlüsselte Datei exportieren",
  "io.export.exportPlain": "{format} im Klartext exportieren",
  "io.export.skipped": "Nicht exportiert, weil beschädigt und nicht zu öffnen: {names}.",
  "io.exportSelected.title": "Ausgewählte Einträge exportieren",
  "io.exportSelected.description": {
    one: "Der ausgewählte Eintrag, vollständig und verschlüsselt: um ihn jemandem zu geben, der Hatchlock verwendet.",
    other: "Die {count} ausgewählten Einträge, vollständig und verschlüsselt: um sie jemandem zu geben, der Hatchlock verwendet.",
  },
  "io.exportSelected.listName": "Ausgewählte Einträge",
  "io.exportSelected.contains":
    "Mit allen Feldern, Einmalcodes, Tags, früheren Passwörtern und Anhängen. Nicht enthalten: alle anderen Einträge. Immer verschlüsselt: Eine Datei zum Weitergeben soll ihre Passwörter niemandem zeigen, der sie unterwegs in die Hände bekommt.",
  "io.exportSelected.reprompt": {
    one: "{count} davon fragt nach dem Master-Passwort, bevor Geheimnisse angezeigt werden: Das Master-Passwort unten bestätigt ihn.",
    other: "{count} davon fragen nach dem Master-Passwort, bevor Geheimnisse angezeigt werden: Das Master-Passwort unten bestätigt sie.",
  },
  "io.exportSelected.passphraseNote":
    "Die andere Person braucht diese Passphrase, um die Datei zu importieren. Verwenden Sie nicht Ihr Master-Passwort, und teilen Sie sie auf einem anderen Weg mit als die Datei: persönlich oder am Telefon, nicht in derselben Nachricht.",
  "io.exportSelected.masterHint":
    "Bestätigt, dass Sie es sind: Ein entsperrter Tresor allein genügt nicht, um Passwörter zu exportieren.",
  "io.exportSelected.export": { one: "{count} Eintrag exportieren", other: "{count} Einträge exportieren" },
  "io.exportSelected.exported": {
    one: "{count} Eintrag nach {fileName} exportiert (in Ihren Downloads). Die andere Person importiert ihn mit Import / Export → Aus einer Datei importieren… und der Passphrase.",
    other: "{count} Einträge nach {fileName} exportiert (in Ihren Downloads). Die andere Person importiert sie mit Import / Export → Aus einer Datei importieren… und der Passphrase.",
  },
  "io.export.plainReminder":
    "Die {format}-Datei enthält alle Ihre Passwörter im Klartext. Importieren Sie sie, wo Sie sie brauchen, und löschen Sie sie danach.",

  "io.health.title": "Passwörter prüfen",
  "io.health.description": "Nur auf diesem Computer geprüft: Nichts wird gesendet oder gespeichert.",
  "io.health.checking": "Passwörter werden geprüft…",
  "io.health.checked": { one: "{count} Passwort geprüft.", other: "{count} Passwörter geprüft." },
  "io.health.checkedWithFile": {
    one: "{count} Passwort geprüft, auch mit der Pwned-Passwords-Datei.",
    other: "{count} Passwörter geprüft, auch mit der Pwned-Passwords-Datei.",
  },
  "io.health.noneFoundWithFile": " Kein geleaktes, schwaches oder mehrfach verwendetes Passwort gefunden.",
  "io.health.noneFound": " Kein schwaches oder mehrfach verwendetes Passwort gefunden.",
  "io.health.leaked": "Geleakt ({count})",
  "io.health.leakedHint": "In bekannten Datenlecks gefunden: Angreifer probieren diese zuerst, egal wie stark sie aussehen.",
  "io.health.seen": { one: "{count}-mal gesehen", other: "{count}-mal gesehen" },
  "io.health.seenEarlier": "bei Ihrer letzten Prüfung mit der Datei seit dem Entsperren gefunden",
  "io.health.weak": "Schwach ({count})",
  "io.health.weakHint": "Mit gewöhnlicher Hardware zu erraten: ein häufiges Passwort, ein Muster oder zu wenige Zeichen.",
  "io.health.bits": "{bits} Bit",
  "io.health.aboutBits": "etwa {bits} Bit",
  "io.health.reused": "Mehrfach verwendet ({count})",
  "io.health.reusedHint": "Gelangt das Passwort bei einer dieser Websites in ein Leck, sind auch die anderen offen.",
  "io.health.sharedBy": { one: "Von {count} Eintrag verwendet", other: "Von {count} Einträgen verwendet" },
  "io.health.old": "Seit über einem Jahr nicht geändert ({count})",
  "io.health.oldHint":
    "Für sich keine Schwäche, aber älter als die Datenlecks des letzten Jahres: bei wichtigen Websites einen Blick wert.",
  "io.health.setAt": "gesetzt am {date}",
  "io.health.changeAdvice": "Ändern Sie das Passwort zuerst auf der Website, dann im Eintrag.",
  "io.health.duplicates": "Mögliche Duplikate ({count})",
  "io.health.duplicatesHint":
    "Derselbe Benutzername für dieselbe Website, nach Name oder Webadresse: oft Überbleibsel eines Imports aus mehreren Passwort-Managern. Behalten Sie den Eintrag, den Sie verwenden, und verschieben Sie die anderen in den Papierkorb.",
  "io.health.samePassword": "Gleiches Passwort",
  "io.health.differentPasswords": "Verschiedene Passwörter",
  "io.health.duplicatesLabel": "Mögliche Duplikate: {title}",
  "io.health.generated": "generiert",
  "io.health.saved": "gespeichert",
  "io.health.changed": "{kind} · geändert {date}",
  "io.health.skipped": "Nicht geprüft, das Passwort liess sich nicht öffnen: {names}.",
  "io.health.breachFile": "Pwned-Passwords-Datei",
  "io.health.breachHint":
    "Jedes Passwort zusätzlich in einer Kopie der Pwned Passwords von Have I Been Pwned (SHA-1, nach Hash sortiert) auf diesem Computer nachschlagen. Die Datei wird an Ort und Stelle durchsucht; nichts wird gesendet.",
  "io.health.checkingFile": "Wird geprüft…",
  "io.health.checkFile": "Mit Datei prüfen",
  "io.health.showEntry": "{title} anzeigen",
  "io.health.moveEntryToTrash": "{title} in den Papierkorb verschieben",
  "io.health.moveToTrash": "In den Papierkorb",
  "io.health.movedToTrash": "{title} in den Papierkorb verschoben.",
  "io.health.confirmTitle": "{title} in den Papierkorb verschieben?",
  "io.health.confirmBody": {
    one: "{title} ({username}{url}, geändert {date}) wird in den Papierkorb verschoben. Dort können Sie den Eintrag {count} Tag lang wiederherstellen; danach wird er endgültig gelöscht.",
    other: "{title} ({username}{url}, geändert {date}) wird in den Papierkorb verschoben. Dort können Sie den Eintrag {count} Tage lang wiederherstellen; danach wird er endgültig gelöscht.",
  },
};
