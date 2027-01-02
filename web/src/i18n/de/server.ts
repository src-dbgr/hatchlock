import type { server as source } from "../en/server";
import type { Translation } from "../types";

/** Was der Server meldet, nach seinem Code (docs/API.md, "Message codes"). */
export const server: Translation<typeof source> = {
  // ---- Fehler: Anfrage und App ----
  "server.BODY_TOO_LARGE": "Die Anfrage ist zu gross.",
  "server.UNSUPPORTED_MEDIA_TYPE": "Die App konnte die Anfrage nicht lesen (falscher Inhaltstyp).",
  "server.MALFORMED_REQUEST": "Die App konnte die Anfrage nicht lesen.",
  "server.METHOD_NOT_ALLOWED": "Diese Aktion bietet die App nicht an.",
  "server.NOT_FOUND": "Nicht gefunden.",
  "server.INTERNAL_ERROR": "In der App ist ein unerwarteter Fehler aufgetreten. Es wurde nichts geändert.",
  "server.TOO_EARLY": "Sehen Sie sich die Anfrage eine Sekunde lang an, bevor Sie sie erlauben.",
  "server.TEXT_NOT_UTF8": "Der Text ist kein gültiges UTF-8.",
  "server.WORD_LIST_UNAVAILABLE": "Die Wortliste für Vorschläge kann nicht gelesen werden. Installieren Sie die App neu.",
  "server.VALUE_REQUIRED.master": "Geben Sie das Master-Passwort ein.",
  "server.VALUE_REQUIRED.newMaster": "Geben Sie das neue Master-Passwort ein.",
  "server.VALUE_REQUIRED.exportPassphrase": "Geben Sie die Export-Passphrase ein.",
  "server.VALUE_REQUIRED.kind": "Wählen Sie die Art des Eintrags.",
  "server.VALUE_REQUIRED.fieldKind": "Wählen Sie die Art des Felds.",
  "server.VALUE_REQUIRED.keyFile": "Wählen Sie die Schlüsseldatei.",
  "server.VALUE_REQUIRED.files": "Wählen Sie mindestens eine Datei.",
  "server.VALUE_REQUIRED.order": "Die neue Reihenfolge der Felder fehlt.",
  "server.VALUE_REQUIRED.enabled": "Die neue Einstellung fehlt.",
  "server.VALUE_REQUIRED.breachFile": "Geben Sie den Pfad der Pwned-Passwords-Datei ein.",
  "server.VALUE_REQUIRED.characterClasses": "Wählen Sie mindestens eine Zeichenart.",
  "server.VALUE_REQUIRED.policy": "Die Passwortregeln fehlen.",
  "server.VALUE_REQUIRED.file": "Wählen Sie eine der möglichen Konfliktkopien des Tresorordners.",
  "server.VALUE_REQUIRED.sha256": "Führen Sie die Datei zuerst zusammen.",
  "server.VALUE_REQUIRED.folder": "Geben Sie den vollständigen Pfad des Sync-Ordners ein.",
  "server.VALUE_REQUIRED.exchange": "Geben Sie einen Namen für den Ordner des Tresors im Sync-Ordner ein.",

  // ---- Fehler: Zustand des Tresors ----
  "server.NO_VAULT": "Der Tresor existiert noch nicht.",
  "server.VAULT_ALREADY_CREATED": "Der Tresor existiert bereits.",
  "server.VAULT_LOCKED": "Der Tresor ist gesperrt.",
  "server.VAULT_STATE": "Der Tresor kann das gerade nicht (er wurde inzwischen gesperrt oder geändert). Versuchen Sie es nochmals.",
  "server.RECOVERING":
    "Der Tresor wird wiederhergestellt: Legen Sie ein neues Master-Passwort fest und bestätigen Sie den neuen Wiederherstellungscode, oder brechen Sie ab.",
  "server.LOCK_FIRST": "Sperren Sie den Tresor, bevor Sie ihn wiederherstellen.",
  "server.NOT_RECOVERING": "Der Tresor wird nicht wiederhergestellt.",
  "server.VAULT_TOO_NEW":
    "Dieser Tresor wurde von einem neueren Hatchlock erstellt oder aktualisiert (Tresorformat {format}). Diese Version kann ihn nicht öffnen; es wurde nichts geändert.",
  "server.VAULT_CORRUPTED": "Die Daten des Tresors haben die Integritätsprüfung nicht bestanden – sie wurden möglicherweise manipuliert.",
  "server.VAULT_STORAGE": "Die Tresordatei konnte nicht gelesen oder geschrieben werden.",
  "server.SETTING_NOT_CHANGED": "Die Einstellung auf diesem Computer konnte nicht geändert werden: Hatchlock kann nicht in seinen privaten Ordner schreiben.",
  "server.MEMORY_LOW":
    "Hatchlock hat im Moment zu wenig freien Arbeitsspeicher für diese Datei. Es wurde nichts geändert. Starten Sie Hatchlock neu und versuchen Sie es nochmals.",
  "server.KDF_MEMORY_LOW":
    "Nicht genug Arbeitsspeicher: Das braucht {needed} MiB, die App hat {total} MiB und belegt {used} MiB. Starten Sie die App neu, oder verwenden Sie die Befehlszeile hatch.",
  "server.VAULT_READ_ONLY.BACKUP_COPY":
    "Diese Datei ist eine Kopie, die Hatchlock gespeichert hat (in {folder}/); sie wird schreibgeschützt geöffnet. Um sie als Tresor zu verwenden, übernehmen Sie sie mit «hatch vaults restore» unter einem neuen Namen.",
  "server.VAULT_READ_ONLY.NOT_WRITABLE.file":
    "Die Tresordatei kann nicht geschrieben werden (schreibgeschütztes Medium oder schreibgeschützter Ordner); der Tresor ist darum schreibgeschützt geöffnet.",
  "server.VAULT_READ_ONLY.NOT_WRITABLE.folder":
    "Der Tresorordner kann nicht geschrieben werden (schreibgeschütztes Medium oder schreibgeschützter Ordner); der Tresor ist darum schreibgeschützt geöffnet.",
  "server.VAULT_READ_ONLY.NEWER_SLOT":
    "Dieser Tresor lässt sich auf eine Art entsperren, die nur ein neueres Hatchlock kennt; diese Version öffnet ihn darum schreibgeschützt. Installieren Sie das neueste Hatchlock, um ihn zu ändern.",
  "server.NEWER_SLOT.master": "Das Master-Passwort dieses Tresors wurde von einem neueren Hatchlock gesetzt. Installieren Sie die neueste Version.",
  "server.NEWER_SLOT.recovery": "Der Wiederherstellungscode dieses Tresors wurde von einem neueren Hatchlock gesetzt. Installieren Sie die neueste Version.",
  "server.NO_TRASH": "Dieser Tresor hat keinen Papierkorb.",

  // ---- Fehler: Master-Passwort, Schlüsseldatei, erneute Eingabe ----
  "server.WRONG_MASTER": "Falsches Master-Passwort.",
  "server.WRONG_KEY_FILE": "Falsche Schlüsseldatei.",
  "server.KEY_FILE_REQUIRED": "Dieser Tresor braucht seine Schlüsseldatei.",
  "server.NO_ENTRIES_SELECTED": "Wählen Sie mindestens einen Eintrag für den Export aus.",
  "server.NO_KEY_FILE": "Dieser Tresor hat keine Schlüsseldatei.",
  "server.NO_KEY_FILE_GIVEN": "Die App wurde ohne Schlüsseldatei gestartet (--keyfile).",
  "server.KEY_FILE_INVALID.notKeyFile": "Das ist keine Schlüsseldatei von Hatchlock.",
  "server.KEY_FILE_INVALID.characters": "Die Schlüsseldatei enthält ungültige Zeichen.",
  "server.KEY_FILE_INVALID.incomplete": "Die Schlüsseldatei ist unvollständig.",
  "server.KEY_FILE_INVALID.checksum": "Die Schlüsseldatei ist beschädigt (ihre Prüfsumme stimmt nicht).",
  "server.KEY_FILE_UNREADABLE": "Die Schlüsseldatei {file} kann nicht gelesen werden.",
  "server.MASTER_TOO_SHORT": "Das Master-Passwort braucht mindestens {min} Zeichen – besser mehrere zufällige Wörter.",
  "server.PASSPHRASE_BREACHED": {
    one: "Zu schwach: Diese Passphrase kommt {count}-mal in Ihrer Pwned-Passwords-Datei geleakter Passwörter vor. Wählen Sie eine andere; «Passphrase vorschlagen» erstellt eine.",
    other: "Zu schwach: Diese Passphrase kommt {count}-mal in Ihrer Pwned-Passwords-Datei geleakter Passwörter vor. Wählen Sie eine andere; «Passphrase vorschlagen» erstellt eine.",
  },
  "server.SAME_MASTER": "Das neue Master-Passwort ist dasselbe wie das aktuelle.",
  "server.MASTER_REQUIRED": "Dieses Token wurde ausserhalb des Tresors erstellt; geben Sie das Master-Passwort ein, um es zu importieren.",
  "server.MASTER_RE_ENTRY_ONLY": "Diese Version bestätigt heikle Aktionen nur mit dem Master-Passwort.",
  "server.NO_MASTER": "Dieser Tresor wird mit einem Passkey entsperrt. Verwenden Sie die Hatchlock-Version, die Passkeys eingeführt hat, oder eine neuere, oder Ihren Wiederherstellungscode.",
  "server.SLOT_NOT_FOUND": "Der Tresor hat dieses Gerät nicht mehr (es wurde vielleicht inzwischen entfernt). Nichts wurde geändert.",
  "server.SLOT_NOT_REMOVABLE.master": "Das Master-Passwort wird hier nicht entfernt: Legen Sie stattdessen ein neues fest. Nichts wurde geändert.",
  "server.SLOT_NOT_REMOVABLE.recovery": "Der Wiederherstellungscode wird nie entfernt, nur durch einen neuen ersetzt. Nichts wurde geändert.",
  "server.SLOT_NOT_REMOVABLE.passkey": "Diese Version entfernt keine Passkeys. Nichts wurde geändert.",
  "server.SLOT_NOT_REMOVABLE.newer": "Diesen Zugang zum Tresor hat eine neuere Hatchlock-Version hinzugefügt; diese Version lässt ihn unverändert. Nichts wurde geändert.",
  "server.SLOT_POLICY.unknownSlot": "Der Tresor lässt sich auf eine Art entsperren, die diese Version nicht kennt.",
  "server.SLOT_POLICY.tooMany": "Der Tresor hätte zu viele Zugänge derselben Art.",
  "server.SLOT_POLICY.noRecovery": "Der Tresor braucht einen Wiederherstellungscode und ein Master-Passwort.",
  "server.SLOT_POLICY.noMaster": "Der Tresor braucht neben seinem Wiederherstellungscode ein Master-Passwort.",
  "server.RE_ENTRY_REQUIRED.reprompt": "«{title}» verlangt zuerst nochmals das Master-Passwort.",
  "server.RE_ENTRY_REQUIRED.recoveryCode": "Ein neuer Wiederherstellungscode ersetzt den aktuellen: Bestätigen Sie ihn mit Ihrem Master-Passwort.",
  "server.RE_ENTRY_REQUIRED.browser": "«{title}» verlangt das Master-Passwort in der App, bevor der Browser es erhält.",
  "server.WORD_COUNT": "Die Anzahl Wörter muss zwischen {min} und {max} liegen.",

  // ---- Fehler: Wiederherstellungscode ----
  "server.RECOVERY_CODE_TYPO.LENGTH": "Ein Wiederherstellungscode hat 55 Zeichen (11 Gruppen zu 5); dieser hat {length}.",
  "server.RECOVERY_CODE_TYPO.CHARACTER": "Ein Wiederherstellungscode enthält nur die Ziffern 0–9 und die Buchstaben A–Z ausser U.",
  "server.RECOVERY_CODE_TYPO.CHARACTER.group":
    "Ein Wiederherstellungscode enthält nur die Ziffern 0–9 und die Buchstaben A–Z ausser U. Prüfen Sie Gruppe {group}.",
  "server.RECOVERY_CODE_TYPO.CHARACTER.letterU": "U kommt in Wiederherstellungscodes nicht vor.",
  "server.RECOVERY_CODE_TYPO.CHARACTER.letterU.group": "U kommt in Wiederherstellungscodes nicht vor. Prüfen Sie Gruppe {group}.",
  "server.RECOVERY_CODE_TYPO.CHECKSUM": "Dieser Wiederherstellungscode enthält einen Tippfehler. Prüfen Sie ihn Gruppe für Gruppe.",
  "server.RECOVERY_CODE_TYPO.CHECKSUM.group": "Dieser Wiederherstellungscode enthält einen Tippfehler. Prüfen Sie Gruppe {group}.",
  "server.RECOVERY_CODE_CONFIRMATION": {
    one: "Gruppe {groups} stimmt nicht mit dem Wiederherstellungscode überein. Prüfen Sie, was Sie notiert haben.",
    other: "Die Gruppen {groups} stimmen nicht mit dem Wiederherstellungscode überein. Prüfen Sie, was Sie notiert haben.",
  },
  "server.RECOVERY_CONFIRMATION_REQUIRED": "Bestätigen Sie den Wiederherstellungscode, indem Sie zwei seiner Gruppen eintippen.",
  "server.WRONG_RECOVERY_CODE": "Dieser Wiederherstellungscode öffnet diesen Tresor nicht. Wenn Sie mehrere Blätter haben, verwenden Sie das neueste.",
  "server.NO_RECOVERY_CODE": "Dieser Tresor hat keinen Wiederherstellungscode und kann darum nicht damit wiederhergestellt werden. Öffnen Sie ihn mit dem Master-Passwort und erstellen Sie unter Sicherheit einen Wiederherstellungscode.",
  "server.RECOVERY_CODE_EXPIRED":
    "Der angezeigte Wiederherstellungscode ist nicht mehr gültig (der Tresor wurde inzwischen gesperrt). Es wurde nichts gespeichert. Vernichten Sie das eben beschriebene Blatt; es öffnet den Tresor nicht. Beginnen Sie von vorn, um einen neuen Code zu erhalten.",
  "server.RECOVERY_CODE_NOT_SAVED":
    "Der neue Wiederherstellungscode konnte nicht gespeichert werden. Der angezeigte Code wurde nicht abgelegt und öffnet nichts: Vernichten Sie das eben beschriebene Blatt. Ihr bisheriger Wiederherstellungscode bleibt gültig.",
  "server.RECOVERY_CODE_EXHAUSTED": "Der Wiederherstellungscode kann nicht mehr ersetzt werden.",

  // ---- Fehler: Tresore ----
  "server.NO_SUCH_VAULT": "Dieser Tresor existiert nicht.",
  "server.VAULT_EXISTS": "Ein Tresor mit diesem Namen existiert bereits.",
  "server.VAULT_IN_USE": "Der Tresor ist in einer anderen Instanz geöffnet (Browser-App oder Befehlszeile).",
  "server.CURRENT_VAULT": "Der geöffnete Tresor kann nicht gelöscht werden; wechseln Sie zuerst zu einem anderen Tresor.",
  "server.UNFINISHED_TRANSACTION":
    "Der Tresor «{name}» hat eine nicht abgeschlossene Änderung (zum Beispiel nach einem Absturz). Öffnen und entsperren Sie ihn einmal, dann versuchen Sie es nochmals.",
  "server.COPY_CHANGED":
    "Die Datei «{file}» hat sich seit dem Zusammenführen geändert, vermutlich durch Ihren Synchronisationsdienst. Sie wurde nicht verschoben. Führen Sie sie zuerst nochmals zusammen.",
  "server.COPY_UNFINISHED":
    "Neben der Datei «{file}» liegt «{file}-journal» mit einer nicht abgeschlossenen Änderung. Die Datei wurde nicht verschoben. Arbeitet Ihr Synchronisationsdienst noch, versuchen Sie es später nochmals; sonst verschieben Sie beide Dateien selbst.",
  "server.VAULT_NAME_INVALID": "Ein Tresorname hat 1–40 Zeichen: a–z, 0–9, - und _, am Anfang ein Buchstabe oder eine Ziffer.",
  "server.VAULT_NAME_OF_COPY":
    "«{name}» sieht aus wie der Name einer Kopie, die Hatchlock speichert und schreibgeschützt öffnet. Wählen Sie einen anderen Namen.",
  "server.SAME_NAME": "Der neue Name ist der alte.",

  // ---- Fehler: Synchronisation über einen Ordner ----
  "server.SYNC_OFF": "Dieser Computer synchronisiert den Tresor nicht.",
  "server.SYNC_DEVICE_REFUSED.NOT_SYNCED":
    "Änderungen von jenem Computer sind vielleicht noch nicht hier angekommen. Es wurde nichts entfernt. Synchronisieren Sie und versuchen Sie es nochmals, oder entfernen Sie ihn trotzdem.",
  "server.SYNC_DEVICE_REFUSED.GONE": "Jener Computer ist nicht mehr in der Synchronisation.",
  "server.SYNC_DEVICE_REFUSED.REMOVED": "Dieser Computer wurde selbst aus der Synchronisation entfernt. Es wurde nichts geändert.",
  "server.SYNC_DEVICE_REFUSED.REMOVED_FULL":
    "Der Tresor kann keine weiteren entfernten Entsperrmethoden vermerken. Es wurde nichts entfernt.",
  "server.SYNC_DEVICE_REFUSED.LEAVING": "Dieser Computer beendet die Synchronisation gerade. Es wurde nichts geändert.",
  "server.SLOT_CHANGE_REFUSED.GONE":
    "Diese Änderung wartet nicht mehr: Sie wurde übernommen, ersetzt oder zurückgezogen. Sehen Sie die Liste nochmals an.",
  "server.SLOT_CHANGE_REFUSED.NOT_POSSIBLE": "Diese Änderung ist auf diesem Computer nicht möglich.",
  "server.SLOT_CHANGE_REFUSED.REMOVED_FULL":
    "Der Tresor kann keine weiteren entfernten Entsperrmethoden vermerken. Es wurde nichts geändert.",
  "server.SLOT_CHANGE_REFUSED.REMOVED": "Dieser Computer wurde aus der Synchronisation entfernt. Es wurde nichts geändert.",
  "server.SLOT_CHANGE_REFUSED.LEAVING":
    "Dieser Computer beendet die Synchronisation gerade. Es wurde nichts geändert.",
  "server.SYNC_FOLDER_INVALID.network":
    "Hatchlock öffnet keine Netzwerkadressen. Verbinden Sie den Netzwerkordner zuerst in Ihrem System und geben Sie dann seinen Pfad auf diesem Computer ein (unter Windows mit einem Laufwerksbuchstaben).",
  "server.SYNC_FOLDER_INVALID.relative": "Geben Sie den vollständigen Pfad des Ordners ein, ab dem Laufwerk oder dem obersten Ordner.",
  "server.SYNC_FOLDER_INVALID.path": "Das ist kein gültiger Pfad.",
  "server.SYNC_SETUP_REFUSED.LABEL":
    "Der Name dieses Computers darf nicht leer sein und hat höchstens 48 Bytes (etwa 48 Buchstaben, weniger mit Umlauten oder Symbolen).",
  "server.SYNC_SETUP_REFUSED.FOLDER": "Der Sync-Ordner existiert nicht, ist kein Ordner oder lässt sich nicht lesen.",
  "server.SYNC_SETUP_REFUSED.NO_ANSWER":
    "Der Ordner antwortet nicht. Prüfen Sie, ob das Laufwerk oder der Netzwerkordner verbunden ist, und versuchen Sie es nochmals.",
  "server.SYNC_SETUP_REFUSED.BUSY":
    "Hatchlock wartet noch auf die Antwort anderer Ordner. Versuchen Sie es später nochmals, oder starten Sie Hatchlock neu.",
  "server.SYNC_SETUP_REFUSED.VAULT_IN_FOLDER":
    "Der Tresor selbst darf nicht im Sync-Ordner liegen, und der Sync-Ordner nicht bei den eigenen Dateien von Hatchlock. Wählen Sie einen anderen Ordner, oder verschieben Sie zuerst den Tresor.",
  "server.SYNC_SETUP_REFUSED.EXCHANGE":
    "Der Ordner des Tresors im Sync-Ordner lässt sich nicht verwenden. Prüfen Sie den Pfad und ob Sie dort lesen und schreiben dürfen, oder wählen Sie einen anderen Ordner.",
  "server.SYNC_SETUP_REFUSED.EXCHANGE_TAKEN": "In diesem Ordner liegt bereits ein synchronisierter Tresor. Wählen Sie einen anderen Namen.",
  "server.SYNC_SETUP_REFUSED.REGISTRY_FULL":
    "Der Tresor wurde bereits auf so vielen Computern eingerichtet, wie er aufnehmen kann, frühere eingeschlossen.",
  "server.SYNC_SETUP_REFUSED.NO_ROOM": "Im Tresor ist kein Platz mehr für die Sync-Einstellungen.",
  "server.SYNC_SETUP_REFUSED.DAMAGED_STATE": "Die Sync-Einstellungen im Tresor sind beschädigt.",
  "server.SYNC_SETUP_REFUSED.NO_SNAPSHOT":
    "In diesem Ordner liegt kein synchronisierter Tresor. Wählen Sie den Ordner des Tresors innerhalb des Sync-Ordners.",
  "server.SYNC_SETUP_REFUSED.NOT_DOWNLOADED":
    "Die Dateien in diesem Ordner sind noch nicht heruntergeladen. Warten Sie, bis Ihr Synchronisationsdienst fertig ist, und versuchen Sie es nochmals.",
  "server.SYNC_SETUP_REFUSED.DAMAGED_SNAPSHOT":
    "Die Datei im Ordner ist beschädigt oder wurde verändert.",
  "server.SYNC_SETUP_REFUSED.NAME_A_FILE":
    "Hatchlock konnte nicht entscheiden, welche Datei es öffnen soll. Wählen Sie die Datei eines Ihrer Computer.",
  "server.SYNC_SETUP_REFUSED.NOT_ALL_TRIED":
    "Keine Datei liess sich öffnen, es konnten aber nicht alle versucht werden. Prüfen Sie Master-Passwort und Schlüsseldatei, warten Sie, bis Ihr Synchronisationsdienst fertig ist, oder wählen Sie eine Datei.",
  "server.SYNC_SETUP_REFUSED.REMOVED": "Dieser Computer wurde auf einem anderen Computer aus der Synchronisation entfernt. Nichts wurde geändert.",
  "server.SYNC_REKEY_REFUSED": "Diese Datei kann nicht übernommen werden. Nichts wurde geändert.",
  "server.SYNC_REKEY_REFUSED.FORMER_MASTER":
    "Dieses Master-Passwort galt schon vor dem Neuverschlüsseln. Geben Sie das ein, das dabei neu gewählt wurde. Öffnet wirklich das bisherige die Datei, hat sie vielleicht jemand gefälscht. Nichts wurde geändert.",
  "server.SYNC_REKEY_REFUSED.FORMER_KEY_FILE_NEEDED":
    "Wählen Sie auch die Schlüsseldatei, mit der Sie diesen Tresor auf diesem Computer entsperren. Ohne sie lässt sich nicht prüfen, ob die Datei echt ist.",
  "server.SYNC_REKEY_REFUSED.WAITING_MASTER":
    "Ein anderer Computer hat vorher das Master-Passwort geändert, und hier wurde noch nicht darüber entschieden. Entscheiden Sie zuerst darüber. Geht das nicht, fügen Sie den synchronisierten Tresor neu hinzu.",
  "server.SYNC_REKEY_REFUSED.NOT_THIS_VAULT": "Die Datei gehört zu einem anderen Tresor. Nichts wurde geändert.",
  "server.SYNC_REKEY_REFUSED.TOO_FAR_BEHIND":
    "Der Tresor wurde zu oft neu verschlüsselt, seit dieser Computer zuletzt synchronisiert hat. Fügen Sie den synchronisierten Tresor neu hinzu.",
  "server.SYNC_REKEY_REFUSED.CHANGED_MEANWHILE": "Dieser Tresor hat sich inzwischen geändert. Versuchen Sie es nochmals.",
  "server.SYNC_REKEY_REFUSED.ANOTHER_SNAPSHOT": "Im Ordner liegt inzwischen ein anderer Stand. Sehen Sie ihn zuerst an. Nichts wurde geändert.",
  "server.SYNC_REKEY_REFUSED.GONE": "Diese Angaben sind nicht mehr aktuell. Sehen Sie die Datei nochmals an.",
  "server.SYNC_REKEY_RUNNING":
    "Hatchlock prüft noch eine Datei im Synchronisationsordner oder wartet auf den Ordner. Versuchen Sie es später nochmals, oder starten Sie Hatchlock neu.",
  "server.SYNC_JOINING":
    "Hatchlock fügt noch einen anderen synchronisierten Tresor hinzu oder wartet auf dessen Ordner. Versuchen Sie es später nochmals, oder starten Sie Hatchlock neu.",
  "server.SYNC_JOIN_CHOICE": "Der Ordner enthält möglicherweise mehr als einen Stand des Tresors. Wählen Sie, mit welchem Sie weiterarbeiten.",
  "server.FILE_EXISTS": "Die Datei {file} existiert bereits.",
  "server.NOT_A_COPY": "{file} ist keine Kopie dieses Tresors.",

  // ---- Fehler: Einträge ----
  "server.ENTRY_NOT_FOUND": "Der Eintrag wurde nicht gefunden (vielleicht wurde er inzwischen gelöscht).",
  "server.NO_SUCH_PREVIOUS_PASSWORD": "Dieses frühere Passwort gibt es nicht mehr.",
  "server.TITLE_REQUIRED": "Geben Sie einen Titel ein.",
  "server.TEXT_TOO_LONG.site": "Der Titel darf höchstens {max} Zeichen haben.",
  "server.TEXT_TOO_LONG.url": "Die Website darf höchstens {max} Zeichen haben.",
  "server.TEXT_TOO_LONG.username": "Der Benutzername darf höchstens {max} Zeichen haben.",
  "server.TEXT_TOO_LONG.notes": "Die Notizen dürfen höchstens {max} Zeichen haben.",
  "server.VALUE_INVALID_CHARACTER": "Der Text enthält ein ungültiges Zeichen.",
  "server.WHITE_SPACE_AROUND.title": "Der Titel darf nicht mit einem Leerzeichen beginnen oder enden.",
  "server.WHITE_SPACE_AROUND.username": "Der Benutzername darf nicht mit einem Leerzeichen beginnen oder enden.",
  "server.WHITE_SPACE_AROUND.url": "Eine Website darf nicht mit einem Leerzeichen beginnen oder enden.",
  "server.WHITE_SPACE_AROUND.tag": "Ein Tag darf nicht mit einem Leerzeichen beginnen oder enden.",
  "server.ENTRY_TOO_LARGE": "Der Eintrag ist zu gross zum Speichern ({bytes} Bytes, höchstens {max}). Kürzen Sie die Notizen oder die Felder.",
  "server.ENTRY_TOO_LARGE.notes": "Der Eintrag ist zu gross zum Speichern ({bytes} Bytes, höchstens {max}; Emojis belegen 12 Bytes). Kürzen Sie die Notizen.",
  "server.ENTRY_TOO_LARGE.fields": "Der Eintrag ist zu gross zum Speichern ({bytes} Bytes, höchstens {max}; Emojis belegen 12 Bytes). Kürzen Sie die Felder.",
  "server.ENTRY_TOO_LARGE.urls": "Der Eintrag ist zu gross zum Speichern ({bytes} Bytes, höchstens {max}; Emojis belegen 12 Bytes). Kürzen Sie die Websites.",
  "server.ENTRY_TOO_LARGE.tags": "Der Eintrag ist zu gross zum Speichern ({bytes} Bytes, höchstens {max}; Emojis belegen 12 Bytes). Kürzen Sie die Tags.",
  "server.ENTRY_TOO_LARGE.title": "Der Eintrag ist zu gross zum Speichern ({bytes} Bytes, höchstens {max}; Emojis belegen 12 Bytes). Kürzen Sie den Titel.",
  "server.ENTRY_TOO_LARGE.username":
    "Der Eintrag ist zu gross zum Speichern ({bytes} Bytes, höchstens {max}; Emojis belegen 12 Bytes). Kürzen Sie den Benutzernamen.",
  "server.ENTRY_TOO_LARGE.attachments": "Der Eintrag ist zu gross zum Speichern ({bytes} Bytes, höchstens {max}). Er hat zu viele Anhänge.",
  "server.ENTRY_TOO_LARGE.ext":
    "Der Eintrag ist zu gross zum Speichern ({bytes} Bytes, höchstens {max}). Den grössten Teil belegen Eigenschaften eines neueren Hatchlock.",
  "server.ENTRY_CHANGED": "«{title}» wurde anderswo geändert, während Sie den Eintrag bearbeitet haben, zum Beispiel in einem anderen Tab. Schliessen Sie dieses Fenster und bearbeiten Sie den Eintrag nochmals.",
  "server.ENTRY_CHANGED_TOO_OFTEN": "Der Eintrag wurde zu oft geändert, um nochmals geändert zu werden.",
  "server.TEXT_LENGTH.title": "Der Titel muss {min} bis {max} Zeichen haben.",
  "server.TEXT_LENGTH.username": "Der Benutzername darf höchstens {max} Zeichen haben.",
  "server.TEXT_LENGTH.url": "Eine Website muss {min} bis {max} Zeichen haben.",
  "server.TEXT_LENGTH.notes": "Die Notizen dürfen höchstens {max} Zeichen haben.",
  "server.TEXT_LENGTH.label": "Eine Feldbezeichnung darf höchstens {max} Zeichen haben.",
  "server.TEXT_LENGTH.textValue": "Der Wert eines Textfelds darf höchstens {max} Zeichen haben.",
  "server.TEXT_LENGTH.hint": "Ein Hinweis darf höchstens {max} Zeichen haben.",
  "server.TEXT_LENGTH.tag": "Ein Tag muss {min} bis {max} Zeichen haben.",
  "server.TEXT_LENGTH.value": "Ein Wert muss {min} bis {max} Zeichen haben.",
  "server.TOO_MANY.urls": "Ein Eintrag darf höchstens {max} Websites haben.",
  "server.TOO_MANY.history": "Ein Eintrag behält höchstens {max} frühere Passwörter.",
  "server.TOO_MANY.fields": "Ein Eintrag darf höchstens {max} Felder haben.",
  "server.TOO_MANY.attachments": "Ein Eintrag darf höchstens {max} Anhänge haben.",
  "server.TOO_MANY.tags": "Ein Eintrag darf höchstens {max} Tags haben.",
  "server.DATE_INVALID.expiry": "Das Ablaufdatum ist kein gültiges Datum.",
  "server.DATE_INVALID.field": "Der Wert eines Datumsfelds ist kein gültiges Datum.",
  "server.ENTRY_IN_TRASH": "«{title}» liegt im Papierkorb: Stellen Sie den Eintrag wieder her, um ihn zu ändern.",
  "server.ENTRY_IN_TRASH_ALREADY": "Der Eintrag liegt bereits im Papierkorb.",
  "server.ENTRY_NOT_IN_TRASH": "Der Eintrag liegt nicht im Papierkorb.",
  "server.ENTRY_READ_ONLY":
    "«{title}» wurde von einem neueren Hatchlock mit Eigenschaften geschrieben, die diese Version nicht kennt: Er kann hier gelesen, aber nicht geändert werden. Installieren Sie das neueste Hatchlock, um ihn zu ändern.",
  "server.NOT_A_LOGIN":
    "«{title}» ist von der Art {kind}, kein Login: Seine Login-Werte und Passwörter können so nicht geändert werden.",
  "server.FIELD_READ_ONLY": "Das Feld «{label}» wurde von einem neueren Hatchlock geschrieben und kann hier nicht geändert oder entfernt werden.",
  "server.UNKNOWN_KIND": "Einen Eintrag der Art {kind} kann diese Version nicht schreiben.",
  "server.KIND_NOT_CHANGEABLE": "Ein Eintrag der Art {from} kann nicht zu einem der Art {to} werden.",
  "server.USERNAME_ONLY_LOGIN": "Nur ein Login hat einen Benutzernamen; verwenden Sie dafür ein Feld.",
  "server.LOGIN_NEEDS_PASSWORD": "Ein Login wird mit seinem Passwort erstellt.",
  "server.ONLY_LOGIN_HAS_PASSWORD": "Nur ein Login wird mit einem Passwort erstellt; ein Eintrag der Art {kind} hat keines.",
  "server.URL_NOT_REMOVABLE":
    "Dieser Eintrag hat {count} Websites; seine Website kann darum hier nicht entfernt werden, sonst nähme die nächste ihren Platz ein. Ändern Sie sie stattdessen.",
  "server.NO_PASSWORD": "Dieser Eintrag hat kein Passwort.",
  "server.GENERATED_PASSWORD": "Ein generiertes Passwort kann nicht ersetzt werden; generieren Sie stattdessen ein neues.",
  "server.PASSWORD_EMPTY": "Das Passwort darf nicht leer sein.",
  "server.PASSWORD_TOO_LONG": "Das Passwort darf höchstens {max} Zeichen haben.",
  "server.PASSWORD_INVALID_CHARACTER": "Das Passwort enthält ein ungültiges Zeichen.",
  "server.CHARACTER_CLASS_REQUIRED": "Wählen Sie mindestens eine Zeichenart.",
  "server.POLICY_LENGTH": "Die Länge muss zwischen {min} und {max} liegen.",
  "server.POLICY_TOO_WEAK": "Diese Regeln sind zu schwach (weniger als {bits} Bit): Verwenden Sie mehr Zeichen oder Zeichenarten.",
  "server.INVALID_TOKEN.prefix": "Ein Token beginnt mit «spm1:».",
  "server.INVALID_TOKEN.characters": "Das Token enthält ungültige Zeichen.",
  "server.INVALID_TOKEN.length": "Das Token hat die falsche Länge – ist die Kopie unvollständig?",
  "server.INVALID_TOKEN.checksum": "Die Prüfsumme des Tokens stimmt nicht – enthält es einen Tippfehler?",
  "server.INVALID_TOKEN.version": "Diese Token-Version wird nicht unterstützt.",
  "server.INVALID_TOKEN.parameters": "Das Token hat Parameter, die diese Version nicht unterstützt.",
  "server.TOKEN_OWN_SALT": "Dieses Token kann nicht importiert werden: Sein Salt ist einer der eigenen Schlüssel des Tresors.",
  "server.NO_KEY_FOR_TOKEN": "Der Tresor hat keinen Schlüssel für dieses Token.",
  "server.REKEY_OFFER_MISMATCH":
    "Das Neuverschlüsseln verlangt ein anderes neues Master-Passwort, eine andere Schlüsseldatei oder ein anderes Entfernen von Zugängen als das, wofür der Wiederherstellungscode angeboten wurde. Nichts wurde geändert; beginnen Sie das Neuverschlüsseln von vorn.",
  "server.NO_ROTATION": "Es gibt keine Rotationsliste: Der Tresor wurde nicht neu verschlüsselt, oder seine Liste wurde abgeschlossen.",
  "server.REKEY_KEYRING_FULL":
    "Der Tresor kann den Schlüssel der Passwörter von vor dem Neuverschlüsseln nicht aufbewahren: Sein Schlüsselbund ist voll ({max} Schlüssel). Schliessen Sie die Rotation des vorherigen Neuverschlüsselns ab («Passwörter von vor dem Neuverschlüsseln vergessen») oder löschen Sie Einträge mit Tokens, die ausserhalb des Tresors entstanden sind, und verschlüsseln Sie dann neu.",
  "server.REKEY_WHILE_SYNCING":
    "Der Tresor wird über einen Ordner synchronisiert, und die anderen Geräte könnten ihn nach dem Neuverschlüsseln nicht öffnen. Beenden Sie die Synchronisation auf jedem Gerät, verschlüsseln Sie neu und richten Sie sie danach wieder ein.",
  "server.REKEY_REMOVES_SLOTS":
    "Das Neuverschlüsseln entfernt die {passkeys} Passkey(s) und {devices} Gerät(e), die diesen Tresor öffnen; diese Version kann sie nicht behalten. Bestätigen Sie, dass sie entfernt werden (fügen Sie sie danach wieder hinzu).",
  "server.ROTATION_OPEN": "{open} Einträge stehen noch auf der Rotationsliste: Ändern Sie zuerst ihre Passwörter auf den Websites und haken Sie sie ab.",
  "server.MERGE_REFUSED":
    "Die Kopie konnte nicht zusammengeführt werden: Der zusammengeführte Tresor würde eine Grenze des Formats überschreiten. Nichts wurde geändert.",
  "server.MERGE_REFUSED.other-key":
    "Die Kopie wurde unter einem anderen Schlüssel angelegt (dieser Tresor wurde seither neu verschlüsselt, oder es ist ein anderer Tresor): Sie kann nicht zusammengeführt werden. Nichts wurde geändert.",
  "server.MERGE_REFUSED.damaged": "Die Kopie ist beschädigt oder gehört nicht zu diesem Tresor. Nichts wurde geändert.",
  "server.MERGE_REFUSED.unfinished":
    "Neben der Datei «{file}» liegt «{file}-journal» mit einer nicht abgeschlossenen Änderung. Die Datei wurde nicht zusammengeführt. Arbeitet Ihr Synchronisationsdienst noch, versuchen Sie es später nochmals; sonst finden Sie die nötigen Schritte im Benutzerhandbuch.",
  "server.MERGE_REFUSED.too-large": "Die Kopie ist grösser als 128 MiB, mehr als Hatchlock zusammenführt. Nichts wurde geändert.",
  "server.MERGE_REFUSED.attachment-limit":
    "Tresor und Kopie enthalten zusammen mehr als 32 MiB Anhänge. Löschen Sie zuerst Anhänge im Tresor oder in der Kopie. Nichts wurde geändert.",
  "server.MERGE_REFUSED.keyring-conflict":
    "Die Schlüssel der in Tresor und Kopie importierten Tokens passen nicht zusammen. Nichts wurde geändert.",
  "server.MERGE_REFUSED.keyring-full":
    "Tresor und Kopie enthalten zusammen die Schlüssel von zu vielen ausserhalb erzeugten Tokens. Nichts wurde geändert.",
  "server.NOT_A_CONFLICT_COPY": "Der Eintrag «{title}» ist keine zweite Fassung aus einer Zusammenführung.",
  "server.KEYRING_FULL":
    "Der Tresor kann die Schlüssel von höchstens {max} verschiedenen Tokens aufnehmen, die ausserhalb entstanden sind. Löschen Sie Einträge mit solchen Tokens, oder fügen Sie das Passwort mit einem neuen Token hinzu.",
  "server.TAG_EMPTY.tag": "Wählen Sie den Tag, den Sie umbenennen möchten.",
  "server.TAG_EMPTY.newName": "Geben Sie den neuen Namen des Tags ein.",
  "server.TAG_TOO_LONG": "Ein Tag darf höchstens {max} Zeichen haben.",
  "server.TAG_INVALID_CHARACTER": "Ein Tag darf kein Komma, kein Steuerzeichen und kein unsichtbares Zeichen enthalten.",
  "server.TAG_TWICE": "Der Tag «{tag}» kommt zweimal vor.",

  // ---- Fehler: Felder ----
  "server.UNKNOWN_FIELD_KIND": "Ein Feld ist Text, verborgen, Einmalcode oder Datum, nicht «{kind}».",
  "server.FIELD_NEEDS_VALUE": "Ein Feld dieser Art braucht einen Wert.",
  "server.FIELD_ORDER_INVALID": "Die neue Reihenfolge muss jedes Feld des Eintrags genau einmal nennen.",
  "server.FIELD_NOT_HIDDEN": "Das Feld «{label}» ist nicht verborgen: Sein Wert wird mit dem Eintrag angezeigt.",
  "server.FIELD_NOT_OTP": "Das Feld «{label}» ist kein Einmalcode.",
  "server.HIDDEN_VALUE_EMPTY": "Ein verborgener Wert darf nicht leer sein.",
  "server.HIDDEN_VALUE_TOO_LONG": "Ein verborgener Wert darf höchstens {max} Zeichen haben.",
  "server.NOTE_TOO_LARGE": "Eine geheime Notiz darf höchstens {max} Bytes haben.",
  "server.OTP_NOT_COMPUTABLE": "Der Einmalcode «{label}» kann nicht berechnet werden: Sein Schlüssel ist ungültig.",
  "server.OTP_DAMAGED": "Der Einmalcode «{label}» ist beschädigt.",

  // ---- Fehler: Schlüssel und Adressen von Einmalcodes ----
  "server.OTP_EMPTY": "Geben Sie den Schlüssel oder die otpauth://-Adresse des Einmalcodes ein.",
  "server.OTP_KEY_LENGTH": "Der Schlüssel muss {min} bis {max} Zeichen haben (A–Z, 2–7), nicht {length}.",
  "server.OTP_KEY_CHARACTERS": "Der Schlüssel darf nur die Buchstaben A–Z und die Ziffern 2–7 enthalten.",
  "server.OTP_NOT_TOTP_URI": "Nur zeitbasierte Codes (otpauth://totp/) werden unterstützt.",
  "server.OTP_HOTP": "Zählerbasierte Codes (otpauth://hotp/) werden nicht unterstützt, nur zeitbasierte (otpauth://totp/).",
  "server.OTP_VENDOR": "Herstellerspezifische Codes (zum Beispiel Steam) werden nicht unterstützt.",
  "server.OTP_NO_PARAMETERS": "Die otpauth://-Adresse hat keine Parameter.",
  "server.OTP_NO_SECRET": "Die otpauth://-Adresse hat kein Geheimnis (secret).",
  "server.OTP_PARAMETER_SYNTAX": "Ein Parameter der otpauth://-Adresse hat nicht die Form Name=Wert.",
  "server.OTP_PARAMETER_TWICE": "Die otpauth://-Adresse hat den Parameter {name} zweimal.",
  "server.OTP_FRAGMENT": "Die otpauth://-Adresse darf kein # enthalten.",
  "server.OTP_TOO_LONG": "Die otpauth://-Adresse ist länger als {max} Bytes.",
  "server.OTP_PERCENT": "Im Teil {part} der otpauth://-Adresse folgen auf ein % nicht zwei Hexadezimalziffern.",
  "server.OTP_NOT_UTF8": "Der Teil {part} der otpauth://-Adresse ist kein gültiges UTF-8.",
  "server.OTP_CONTROL_CHARACTER": "Der Teil {part} der otpauth://-Adresse enthält ein Steuerzeichen.",
  "server.OTP_ALGORITHM": "Der Algorithmus muss SHA1, SHA256 oder SHA512 sein.",
  "server.OTP_DIGITS": "Die Anzahl Ziffern muss 6, 7 oder 8 sein.",
  "server.OTP_PERIOD": "Die Periode muss {min} bis {max} Sekunden betragen.",

  // ---- Fehler: Anhänge ----
  "server.ATTACHMENT_DAMAGED":
    "Der Anhang «{name}» ist beschädigt und kann nicht gelesen werden; nichts davon wurde herausgegeben. Der Rest des Tresors ist nicht betroffen.",
  "server.ATTACHMENT_EXISTS": "Der Eintrag hat bereits einen Anhang namens «{name}».",
  "server.ATTACHMENT_TOO_LARGE": "Eine Datei darf höchstens 1 MiB haben; diese hat {size} Bytes.",
  "server.TOO_MANY_ATTACHMENTS": "Ein Eintrag darf höchstens {max} Anhänge haben.",
  "server.ATTACHMENTS_FULL":
    "Die Anhänge eines Tresors dürfen zusammen höchstens 32 MiB haben, die im Papierkorb eingeschlossen; {left} Bytes sind noch frei.",
  "server.ATTACHMENT_NAME_REQUIRED": "Ein Anhang braucht einen Namen.",
  "server.ATTACHMENT_NAME_TOO_LONG": "Der Name eines Anhangs darf höchstens {max} Zeichen haben.",
  "server.ATTACHMENT_NAME_INVALID.dots": "Ein Anhang darf nicht «.» oder «..» heissen.",
  "server.ATTACHMENT_NAME_INVALID.character": "Der Name des Anhangs enthält ein ungültiges Zeichen.",
  "server.ATTACHMENT_NAME_INVALID.control": "Der Name eines Anhangs darf keine Steuer- oder Formatzeichen enthalten.",
  "server.ATTACHMENT_NAME_INVALID.reserved": "Der Name eines Anhangs darf keines der Zeichen / \\ : \" * ? < > | enthalten.",

  // ---- Fehler: Passwort-Check ----
  "server.BREACH_FILE_INVALID.notAFile": "{file} ist keine Datei.",
  "server.BREACH_FILE_INVALID.ntlm": "{file} ist die NTLM-Version von Pwned Passwords; laden Sie die SHA-1-Version herunter.",
  "server.BREACH_FILE_INVALID.format": "{file} ist keine Pwned-Passwords-Datei (SHA-1, nach Hash sortiert).",
  "server.BREACH_FILE_INVALID.incomplete": "{file} ist unvollständig: Ein Teil der Hashes fehlt. Laden Sie die Datei erneut herunter.",
  "server.BREACH_FILE_INVALID.path": "«{file}» ist kein gültiger Pfad.",
  "server.BREACH_FILE_INVALID.unreadable": "Die Pwned-Passwords-Datei {file} kann nicht gelesen werden.",

  // ---- Fehler: Import und Export ----
  "server.IMPORT_FILE_TOO_LARGE": "Die Datei ist grösser als {max} MiB.",
  "server.IMPORT_TOO_MANY_ITEMS": "Die Datei hat mehr als {max} Einträge.",
  "server.IMPORT_ITEM_FAILED": "Eintrag {item} der Datei kann nicht importiert werden: {cause}",
  "server.CSV_EMPTY": "Die CSV-Datei ist leer.",
  "server.CSV_UNKNOWN_FORMAT":
    "Unbekanntes CSV-Format: Die erste Zeile muss eine Kopfzeile mit einer Passwortspalte und einer Spalte für Name, Titel, Site, URL oder Website sein.",
  "server.CSV_INVALID.utf8": "Die CSV-Datei ist kein gültiges UTF-8 (Zeile {line}).",
  "server.CSV_INVALID.afterQuote": "Fehlerhaftes CSV in Zeile {line}: unerwartetes Zeichen nach einem schliessenden Anführungszeichen.",
  "server.CSV_INVALID.openQuote": "Fehlerhaftes CSV: Das Feld in Anführungszeichen ab Zeile {line} wird nicht geschlossen.",
  "server.CSV_INVALID.longField": "Ein Feld in Zeile {line} ist länger als {max} Zeichen.",
  "server.CSV_INVALID.longRow": "Die Zeile ab Zeile {line} ist länger als {max} Zeichen.",
  "server.CSV_INVALID.manyFields": "Die Zeile ab Zeile {line} hat mehr als {max} Felder.",
  "server.CSV_INVALID.manyRows": "Die CSV-Datei hat mehr als {max} Zeilen (Zeile {line}).",
  "server.JSON_INVALID.notAnObject": "Die Datei ist kein JSON-Objekt.",
  "server.JSON_INVALID.dataAfterEnd": "Die JSON-Datei hat nach ihrem Ende noch Daten.",
  "server.JSON_INVALID.syntax": "Die Datei ist kein gültiges JSON ({detail}).",
  "server.JSON_INVALID.tooManyValues": "Die JSON-Datei hat mehr als {max} Werte.",
  "server.JSON_INVALID.tooDeep": "Die JSON-Datei ist zu tief verschachtelt.",
  "server.JSON_INVALID.longKey": "Die JSON-Datei hat einen Schlüssel mit mehr als {max} Zeichen.",
  "server.JSON_INVALID.duplicateKey": "Die JSON-Datei hat den Schlüssel «{key}» zweimal in einem Objekt.",
  "server.JSON_INVALID.unreadable": "Die JSON-Datei konnte nicht gelesen werden.",
  "server.NOT_A_BITWARDEN_EXPORT": "Diese JSON-Datei ist kein Bitwarden-Export (sie hat keine «items»).",
  "server.BITWARDEN_ACCOUNT_RESTRICTED":
    "Dieser Bitwarden-Export ist mit dem Schlüssel Ihres Bitwarden-Kontos verschlüsselt: Nur Bitwarden kann ihn öffnen. Exportieren Sie in Bitwarden nochmals als «JSON (Encrypted)» mit dem Typ «Password protected», oder als «JSON».",
  "server.EXPORT_NEEDS_PASSWORD": "Dieser Export ist verschlüsselt: Geben Sie seine Passphrase oder sein Passwort ein.",
  "server.EXPORT_NOT_PASSWORD_PROTECTED": "Dieser Bitwarden-Export ist nicht passwortgeschützt.",
  "server.EXPORT_DAMAGED": "Der verschlüsselte Export ist beschädigt oder wurde verändert.",
  "server.NOT_A_PROTON_PASS_EXPORT": "Diese Datei ist kein Export von Proton Pass.",
  "server.NOT_A_ONE_PASSWORD_EXPORT": "Diese Datei ist kein Export von 1Password (1PUX).",
  "server.ZIP_INVALID.damaged": "Die ZIP-Datei ist beschädigt oder unvollständig.",
  "server.ZIP_INVALID.zip64": "Diese ZIP-Datei verwendet ZIP64, das Hatchlock nicht liest.",
  "server.ZIP_INVALID.split": "Diese ZIP-Datei ist auf mehrere Dateien verteilt; Hatchlock liest nur eine einzelne Datei.",
  "server.ZIP_INVALID.encrypted": "Diese ZIP-Datei ist mit einem ZIP-Passwort geschützt, das Hatchlock nicht liest.",
  "server.ZIP_INVALID.method": "Diese ZIP-Datei ist mit einem Verfahren komprimiert, das Hatchlock nicht liest.",
  "server.ZIP_INVALID.tooManyFiles": "Die ZIP-Datei enthält mehr als {max} Dateien.",
  "server.ZIP_INVALID.twice": "Die ZIP-Datei enthält dieselbe Datei zweimal.",
  "server.ZIP_INVALID.path": "Die ZIP-Datei enthält einen Dateinamen, der aus dem Archiv hinauszeigt (ein absoluter Pfad oder «..»), und wird abgelehnt.",
  "server.PGP_UNSUPPORTED.noIntegrity":
    "Die Datei ist ohne Integritätsschutz verschlüsselt (ein altes OpenPGP-Format, das sich unbemerkt verändern lässt) und wird abgelehnt.",
  "server.PGP_UNSUPPORTED.publicKey":
    "Die Datei ist für einen OpenPGP-Schlüssel verschlüsselt, nicht mit einer Passphrase. Exportieren Sie erneut mit einer Passphrase.",
  "server.PGP_UNSUPPORTED.signed": "Die verschlüsselte Datei enthält eine signierte Nachricht, die Hatchlock nicht liest.",
  "server.PGP_UNSUPPORTED.notPassphrase": "Die Datei ist keine mit einer Passphrase verschlüsselte OpenPGP-Nachricht.",
  "server.PGP_UNSUPPORTED.algorithm": "Die verschlüsselte Datei verwendet ein Verfahren, das Hatchlock nicht liest.",
  "server.KDF_PARAMETER":
    "Die Schlüsselableitungs-Einstellung {parameter} der Datei ({value}) liegt ausserhalb dessen, was Hatchlock annimmt ({min} bis {max}). Exportieren Sie nochmals mit den Standardeinstellungen.",
  "server.WRONG_EXPORT_PASSPHRASE": "Falsche Passphrase für diese Datei.",
  "server.NOT_AN_AGE_FILE": "Das ist kein verschlüsselter Export (age-Datei).",
  "server.AGE_UNSUPPORTED": "Hatchlock kann diese age-Datei nicht öffnen: Nur mit einer Passphrase verschlüsselte Dateien werden unterstützt.",
  "server.AGE_WORK_FACTOR_TOO_HIGH":
    "Diese Datei wurde mit einem für die App zu hohen Arbeitsfaktor verschlüsselt. Entschlüsseln Sie sie mit «age -d» und importieren Sie das CSV.",
  "server.AGE_DAMAGED": "Die verschlüsselte Datei ist beschädigt oder wurde verändert.",
  "server.AGE_TOO_LARGE": "Die verschlüsselte Datei ist zu gross für den Import.",
  "server.EXPORT_PASSPHRASE_TOO_SHORT": "Die Export-Passphrase braucht mindestens {min} Zeichen; mehrere zufällige Wörter sind am besten.",

  // ---- Warnungen eines CSV-Imports (je Zeile der Datei) ----
  "server.ROW_EXTRA_FIELDS":
    "Zeile {line}: übersprungen, {fields} Felder, aber die Kopfzeile hat {header} (ein Trennzeichen in einem Wert ohne Anführungszeichen?).",
  "server.ROW_FEW_FIELDS": "Zeile {line}: {fields} Felder, aber die Kopfzeile hat {header}; die fehlenden gelten als leer.",
  "server.ROW_NOT_LOGIN": "Zeile {line}: übersprungen, kein Login.",
  "server.ROW_ARCHIVED": "Zeile {line}: übersprungen, archiviertes Element.",
  "server.ROW_NO_PASSWORD": "Zeile {line}: übersprungen, kein Passwort.",
  "server.ROW_URLS_TO_NOTES": {
    one: "Zeile {line}: {count} weitere Website in die Notizen verschoben.",
    other: "Zeile {line}: {count} weitere Websites in die Notizen verschoben.",
  },
  "server.ROW_OTP_TOO_LARGE": "Zeile {line}: Einmalcode nicht importiert, der Eintrag würde zu gross.",
  "server.ROW_TAGS_TOO_LARGE": "Zeile {line}: Tags nicht importiert, der Eintrag würde zu gross.",
  "server.ROW_TAG_SHORTENED": "Zeile {line}: ein Tag auf {max} Zeichen gekürzt.",
  "server.ROW_TAGS_BEYOND": "Zeile {line}: Tags über {max} hinaus nicht importiert.",
  "server.ROW_OTP_INVALID": "Zeile {line}: Einmalcode nicht importiert. {cause}",
  "server.ROW_BAD_TOKEN": "Zeile {line}: Das Hatchlock-Token ist nicht lesbar; als gespeichertes Passwort importiert.",
  "server.ROW_TRUNCATED.site": "Zeile {line}: Name auf {max} Zeichen gekürzt.",
  "server.ROW_TRUNCATED.url": "Zeile {line}: Website auf {max} Zeichen gekürzt.",
  "server.ROW_TRUNCATED.username": "Zeile {line}: Benutzername auf {max} Zeichen gekürzt.",
  "server.ROW_TRUNCATED.notes": "Zeile {line}: Notizen auf {max} Zeichen gekürzt.",
  "server.ROW_SHORTENED.site": "Zeile {line}: Name gekürzt, damit er in den Tresor passt (zu viele Sonderzeichen).",
  "server.ROW_SHORTENED.url": "Zeile {line}: Website gekürzt, damit sie in den Tresor passt (zu viele Sonderzeichen).",
  "server.ROW_SHORTENED.username": "Zeile {line}: Benutzername gekürzt, damit er in den Tresor passt (zu viele Sonderzeichen).",
  "server.ROW_SHORTENED.notes": "Zeile {line}: Notizen gekürzt, damit sie in den Tresor passen (zu viele Sonderzeichen).",

  // ---- Warnungen eines JSON-Imports (je Element) ----
  "server.where": "Element {item}",
  "server.where.title": "Element {item} ({title})",
  "server.ITEM_NOT_AN_OBJECT": "{where}: kein Objekt, übersprungen.",
  "server.ITEM_BREAKS_RULE": "{where}: nicht importiert. {cause}",
  "server.ITEM_IN_TRASH": "{where}: im Bitwarden-Papierkorb, übersprungen.",
  "server.ITEM_UNKNOWN_TYPE": "{where}: ein Typ, den diese Version nicht kennt ({type}), übersprungen.",
  "server.ITEM_IN_TRASH.protonPass": "{where}: im Papierkorb von Proton Pass, übersprungen.",
  "server.ITEM_IN_TRASH.onePassword": "{where}: im Papierkorb von 1Password, übersprungen.",
  "server.ITEM_ARCHIVED": "{where}: in 1Password archiviert, mit dem Tag «archived» importiert.",
  "server.ITEM_UNKNOWN_CATEGORY":
    "{where}: eine Kategorie von 1Password, die diese Version nicht kennt ({type}), als Eintrag der Art Sonstiges importiert.",
  "server.ITEM_ATTACHMENT_LEFT_OUT.missing": "{where}: ein Anhang, den die Exportdatei nicht enthält, nicht importiert.",
  "server.ITEM_ATTACHMENT_LEFT_OUT.tooLarge": "{where}: ein Anhang grösser als 1 MiB nicht importiert.",
  "server.ITEM_ATTACHMENT_LEFT_OUT.beyond": "{where}: ein Anhang über die 10 hinaus, die ein Eintrag haben darf, nicht importiert.",
  "server.ITEM_ATTACHMENT_LEFT_OUT.vaultFull": "{where}: ein Anhang über die 32 MiB hinaus, die ein Tresor fassen darf, nicht importiert.",
  "server.ITEM_ATTACHMENT_LEFT_OUT.damaged":
    "{where}: ein Anhang, dessen Inhalt nicht zu seiner Grösse oder seinem SHA-512 passt, nicht importiert (die Datei ist beschädigt oder wurde verändert).",
  "server.ATTACHMENTS_WITHOUT_ITEM": {
    one: "{count} Anhang ohne Eintrag in der Datei nicht importiert.",
    other: "{count} Anhänge ohne Eintrag in der Datei nicht importiert.",
  },
  "server.ITEM_ATTACHMENTS.protonPass": { one: "{where}: {count} Anhang nicht importiert.", other: "{where}: {count} Anhänge nicht importiert." },
  "server.ITEM_UNKNOWN_FIELD_TYPE": "{where}: ein benutzerdefiniertes Feld eines Typs, den diese Version nicht kennt, nicht importiert.",
  "server.ITEM_ATTACHMENTS": {
    one: "{where}: {count} Anhang nicht importiert (eine Exportdatei enthält keine Anhänge).",
    other: "{where}: {count} Anhänge nicht importiert (eine Exportdatei enthält keine Anhänge).",
  },
  "server.ITEM_PASSKEY": "{where}: Passkey nicht importiert (Hatchlock speichert noch keine Passkeys).",
  "server.ITEM_KIND_MISMATCH": "{where}: Die Art in {field} passt nicht zum Element, importiert als {kind}.",
  "server.ITEM_LOGIN_WITHOUT_PASSWORD": "{where}: ein Login ohne Passwort, importiert als Eintrag der Art Sonstiges.",
  "server.ITEM_LAYOUT_MISMATCH": "{where}: Die Feldanordnung in {field} passt nicht zum Element, Felder in der Reihenfolge von Bitwarden importiert.",
  "server.ITEM_HISTORY_NOT_LOGIN": {
    one: "{where}: {count} früheres Passwort nicht importiert (nur ein Login behält sie).",
    other: "{where}: {count} frühere Passwörter nicht importiert (nur ein Login behält sie).",
  },
  "server.ITEM_HISTORY_BEYOND": "{where}: frühere Passwörter über die neuesten {max} hinaus nicht importiert.",
  "server.ITEM_TOKEN_IGNORED": "{where}: {field} ignoriert, der Eintrag hat kein Passwort.",
  "server.ITEM_TOKEN_INVALID": "{where}: {field} ist kein gültiges Token, das Passwort wird als gespeichertes importiert.",
  "server.ITEM_FIELDS_BEYOND": {
    one: "{where}: {count} Feld über die {max} eines Eintrags hinaus nicht importiert.",
    other: "{where}: {count} Felder über die {max} eines Eintrags hinaus nicht importiert.",
  },
  "server.ITEM_SHORTENED.title": "{where}: Titel auf {max} Zeichen gekürzt.",
  "server.ITEM_SHORTENED.username": "{where}: Benutzername auf {max} Zeichen gekürzt.",
  "server.ITEM_URL_TOO_LONG": "{where}: eine Website mit mehr als {max} Zeichen nicht importiert.",
  "server.ITEM_URLS_BEYOND": "{where}: Websites über {max} hinaus nicht importiert.",
  "server.ITEM_EXPIRY_INVALID": "{where}: {field} ist kein Datum (JJJJ-MM-TT oder JJJJ-MM), ignoriert.",
  "server.ITEM_TAGS_BEYOND": "{where}: Tags über {max} hinaus nicht importiert.",
  "server.ITEM_TAG_CHANGED": "{where}: ein Tag wurde an die Regeln für Tags angepasst.",
  "server.ITEM_TAG_SHORTENED": "{where}: ein Tag auf {max} Zeichen gekürzt.",
  "server.ITEM_FIELD_TWICE": "{where}: Das Feld {field} kommt zweimal vor, das zweite wird ignoriert.",
  "server.ITEM_LABEL_SHORTENED": "{where}: eine Feldbezeichnung auf {max} Zeichen gekürzt.",
  "server.ITEM_TEXT_AS_HIDDEN": "{where}: Der Wert des Felds «{label}» ist länger als {max} Zeichen, als verborgen importiert.",
  "server.ITEM_HIDDEN_SPLIT": "{where}: Der Wert des Felds «{label}» ist länger als {max} Zeichen, auf mehrere verborgene Felder aufgeteilt.",
  "server.ITEM_OTP_INVALID": "{where}: Einmalcode «{label}» nicht importiert. {cause}",
  "server.ITEM_NOTES_AS_BODY": "{where}: Die Notizen sind länger als {max} Zeichen, als geheimer Text der Notiz importiert.",
  "server.ITEM_NOTES_AS_FIELDS": "{where}: Die Notizen sind länger als {max} Zeichen, als verborgene Felder «Notes» importiert.",

  // ---- Warnungen eines Exports ----
  "server.EXPORT_FIELD_OF_NEWER_VERSION": {
    one: "{title}: 1 Feld einer neueren Hatchlock-Version wird nicht exportiert ({labels}). Öffnen Sie den Tresor mit dieser Version, um es zu exportieren.",
    other: "{title}: {count} Felder einer neueren Hatchlock-Version werden nicht exportiert ({labels}). Öffnen Sie den Tresor mit dieser Version, um sie zu exportieren.",
  },
  "server.EXPORT_MORE_WARNINGS": {
    one: "1 weitere Warnung ({total} insgesamt); der Export auf der Kommandozeile (hatch export) zeigt alle.",
    other: "{count} weitere Warnungen ({total} insgesamt); der Export auf der Kommandozeile (hatch export) zeigt alle.",
  },
  "server.EXPORT_TOO_LARGE_TO_IMPORT":
    "Der Export hat {size} MiB, mehr als Hatchlock importiert ({max} MiB): Er kann nicht als eine Datei in Hatchlock importiert werden. Bewahren Sie eine Sicherung der Tresordatei auf, um ihn wiederherzustellen.",
  "server.EXPORT_TITLE_TOO_LONG": "{title}: Der Titel ist länger, als Bitwarden importiert.",
  "server.EXPORT_VALUE_TOO_LONG.password":
    "{title}: Das Passwort ist länger, als Bitwarden importiert ({max} Bytes); Bitwarden lehnt die ganze Datei ab, Hatchlock importiert sie.",
  "server.EXPORT_VALUE_TOO_LONG.previousPassword":
    "{title}: Ein früheres Passwort ist länger, als Bitwarden importiert ({max} Bytes); Bitwarden lehnt die ganze Datei ab, Hatchlock importiert sie.",

  // ---- was ein Import nicht übernimmt (notImported) ----
  "server.LOST_EXTRA_FIELDS": "Zeilen mit mehr Feldern als die Kopfzeile",
  "server.LOST_ARCHIVED": "Archivierte Elemente",
  "server.LOST_NO_PASSWORD": "Zeilen ohne Passwort",
  "server.LOST_INVALID_OTP": "Ungültige Einmalcodes",
  "server.LOST_OTP_TOO_LARGE": "Einmalcodes (der Eintrag würde zu gross)",
  "server.LOST_TAGS_TOO_LARGE": "Tags (der Eintrag würde zu gross)",
  "server.LOST_TAGS_BEYOND": "Tags über {max} je Eintrag hinaus",
  "server.LOST_SHORTENED_ROW": "Gekürzter Text, damit er in den Tresor passt (Name, Website, Benutzername, Notizen oder Tag)",
  "server.LOST_SHORTENED_ITEM": "Gekürzter Text, damit er in den Tresor passt (Titel, Benutzername, Tag oder Feldbezeichnung)",
  "server.LOST_BAD_TOKEN": "Nicht lesbare Hatchlock-Tokens (als gespeicherte Passwörter importiert)",
  "server.LOST_ITEM_TYPE.note": "Sichere Notizen (kein Login)",
  "server.LOST_ITEM_TYPE.card": "Karten (kein Login)",
  "server.LOST_ITEM_TYPE.identity": "Identitäten (kein Login)",
  "server.LOST_ITEM_TYPE.alias": "E-Mail-Aliasse (kein Login)",
  "server.LOST_ITEM_TYPE.sshKey": "SSH-Schlüssel (kein Login)",
  "server.LOST_ITEM_TYPE.wifi": "WLAN-Netze (kein Login)",
  "server.LOST_ITEM_TYPE.other": "Andere Elemente (kein Login)",
  "server.LOST_CUSTOM_FIELDS": "Benutzerdefinierte Felder",
  "server.LOST_CUSTOM_FIELDS.column": "Benutzerdefinierte Felder (Spalte {column})",
  "server.LOST_COLUMN": "Spalte «{column}»",
  "server.LOST_COLUMN_NO_HEADER": "Spalte {column} (ohne Kopfzeile)",
  "server.LOST_KNOWN_COLUMNS.autofill": "Einstellungen zum automatischen Ausfüllen von Websites (Spalten {columns})",
  "server.LOST_KNOWN_COLUMNS.times": "Zeitpunkte der Erstellung und Änderung (Spalten {columns})",
  "server.LOST_KNOWN_COLUMNS.realms": "HTTP-Authentifizierungsbereiche (Spalten {columns})",
  "server.LOST_KNOWN_COLUMNS.formAddresses": "Formularadressen (Spalten {columns})",
  "server.LOST_KNOWN_COLUMNS.usageTimes": "Zeitpunkte der Erstellung, Verwendung und Änderung (Spalten {columns})",
  "server.LOST_KNOWN_COLUMNS.other": "Andere Daten (Spalten {columns})",
  "server.LOST_NOT_AN_OBJECT": "Elemente, die kein JSON-Objekt sind",
  "server.LOST_IN_TRASH": "Elemente im Bitwarden-Papierkorb",
  "server.LOST_UNKNOWN_TYPE": "Elemente eines Typs, den diese Version nicht kennt",
  "server.LOST_BREAKS_RULE": "Elemente, die eine Regel des Tresors verletzen (zum Beispiel zu gross)",
  "server.LOST_ATTACHMENTS": "Anhänge (nicht Teil einer Exportdatei)",
  "server.LOST_PASSKEYS": "Passkeys",
  "server.LOST_HISTORY_NOT_LOGIN": "Frühere Passwörter von Einträgen, die keine Logins sind",
  "server.LOST_OLD_HISTORY": "Frühere Passwörter über die neuesten {max} hinaus",
  "server.LOST_MANY_FIELDS": "Felder über {max} je Eintrag hinaus",
  "server.LOST_LONG_URL": "Websites mit mehr als {max} Zeichen",
  "server.LOST_MANY_URLS": "Websites über {max} je Eintrag hinaus",
  "server.LOST_BAD_EXPIRY": "Ablaufdaten, die keine Daten sind ({field})",
  "server.LOST_DATES": "Erstellungs- und Änderungsdaten",
  "server.LOST_MATCH_RULES": "Regeln für den Abgleich von Websites",
  "server.LOST_IN_TRASH.protonPass": "Elemente im Papierkorb von Proton Pass",
  "server.LOST_IN_TRASH.onePassword": "Elemente im Papierkorb von 1Password",
  "server.LOST_ATTACHMENT_FILES.missing": "Anhänge, die in der Exportdatei fehlen",
  "server.LOST_ATTACHMENT_FILES.tooLarge": "Anhänge grösser als 1 MiB",
  "server.LOST_ATTACHMENT_FILES.beyond": "Anhänge über 10 pro Eintrag hinaus",
  "server.LOST_ATTACHMENT_FILES.vaultFull": "Anhänge über die 32 MiB hinaus, die ein Tresor fassen darf",
  "server.LOST_ATTACHMENT_FILES.damaged": "Anhänge, deren Inhalt nicht zu Grösse oder SHA-512 passt",
  "server.LOST_ATTACHMENTS.protonPass": "Anhänge (Proton Pass exportiert sie als eigene Dateien, nicht importiert)",
  "server.LOST_ALIASES": "Alias-Einstellungen (nur die Alias-Adresse wird übernommen; der Alias bleibt bei Proton)",
  "server.LOST_ANDROID_APPS": "Verknüpfte Android-Apps",
  "server.LOST_UNKNOWN_FIELD_TYPE": "Benutzerdefinierte Felder eines Typs, den diese Version nicht kennt",

  // ---- die Browser-Verbindung (GET /api/browsers, /api/browsers/hosts) ----
  "server.BRIDGE_NOT_STARTED": "Die Browser-Verbindung wurde noch nicht gestartet.",
  "server.BRIDGE_PAIRINGS_FOLDER": "Die Browser-Verbindung ist aus: Der Ordner für Browser-Kopplungen kann nicht verwendet werden.",
  "server.BRIDGE_INSTANCE_FOLDER": "Die Browser-Verbindung ist aus: Der Instanzordner kann nicht verwendet werden.",
  "server.BRIDGE_START_INSTANCE_FOLDER":
    "Die Browser-Verbindung konnte nicht starten: Der Instanzordner kann nicht verwendet werden.",
  "server.BRIDGE_FOLDER_NOT_PRIVATE": "Die Browser-Verbindung ist aus: Der Ordner {folder} ist nicht privat.",
  "server.BRIDGE_INSTANCE_FOLDER_NOT_PRIVATE":
    "Die Browser-Verbindung ist aus: Der Ordner {folder} ist nicht privat (er ist ein Link, gehört einem anderen Benutzer, oder andere können ihn ändern). Die hatch-Befehle funktionieren.",
  "server.BRIDGE_NO_RUNTIME_FOLDER":
    "Die Browser-Verbindung ist aus: Der Pfad des Instanzordners ist für einen Socket zu lang, und es gibt keinen privaten Laufzeitordner.",
  "server.BRIDGE_PATH_TOO_LONG": "Die Browser-Verbindung ist aus: Kein Ordner hat einen genügend kurzen Pfad für den Socket.",
  "server.BRIDGE_FILE_NOT_WRITTEN": "Die Browser-Verbindung konnte nicht starten: Die Datei der Verbindung konnte nicht geschrieben werden.",
  "server.BRIDGE_START_FAILED": "Die Browser-Verbindung konnte nicht starten ({exception}).",
  "server.BRIDGE_SOCKET_LOST": "Die Browser-Verbindung wurde beendet: Der Socket der Verbindung konnte nicht erneut gebunden werden.",
  "server.BRIDGE_STOPPED": "Die Browser-Verbindung wurde beendet.",
  "server.HOSTS_NOT_PUBLISHED":
    "Die Hatchlock-Browser-Erweiterung ist noch nicht veröffentlicht, deshalb registriert diese Version keinen Browser: Deren Erweiterungs-IDs sind noch Platzhalter, und eine Platzhalter-Add-on-ID könnte von einem fremden Add-on beansprucht werden.",
  "server.HOSTS_NOT_PUBLISHED_DEVELOPMENT":
    "Die Hatchlock-Browser-Erweiterung ist noch nicht veröffentlicht. Die entsprechend markierten Browser sind für deren Entwicklungsversion eingerichtet (hatch browser setup --dev); die normale Einrichtung registriert keinen Browser, bis die Erweiterung veröffentlicht ist, weil eine Platzhalter-Add-on-ID von einem fremden Add-on beansprucht werden könnte.",
  "server.HOSTS_NOT_INSTALLED":
    "Browser lassen sich nur aus einem installierten Hatchlock einrichten (dem Paket .dmg, .msi, .zip, .deb oder .tar.gz), nicht aus dem JAR oder einer Entwicklungsversion.",
  "server.HOSTS_INSTALLATION_REFUSED.mac": "{cause} Verschieben Sie Hatchlock zuerst in «Programme», dann richten Sie die Browser erneut ein.",
  "server.HOSTS_INSTALLATION_REFUSED.windows":
    "{cause} Verschieben Sie Hatchlock nach %LOCALAPPDATA%\\Programs\\Hatchlock (oder installieren Sie es mit der .msi-Datei), dann richten Sie die Browser erneut ein.",
  "server.HOSTS_INSTALLATION_REFUSED.linux":
    "{cause} Installieren Sie das .deb-Paket oder entpacken Sie die .tar.gz-Datei nach ~/.local/opt/hatchlock, dann richten Sie die Browser erneut ein.",
  "server.INSTALLATION_PATH.notAbsolute": "{path} ist kein absoluter Pfad.",
  "server.INSTALLATION_PATH.notInApplications": "{path} liegt nicht in /Applications oder ~/Applications.",
  "server.INSTALLATION_PATH.relayMissing": "{path} fehlt (das Relay).",
  "server.INSTALLATION_PATH.cannotCheck": "{path} kann nicht geprüft werden.",
  "server.INSTALLATION_PATH.notRealFolder": "{path} ist kein echter Ordner.",
  "server.INSTALLATION_PATH.notRealFile": "{path} ist keine echte Datei.",
  "server.INSTALLATION_PATH.missing": "{path} fehlt.",
  "server.INSTALLATION_PATH.link": "{path} ist ein Link oder eine Verzeichnisverbindung.",
  "server.INSTALLATION_PATH.tooManyFiles": "{path} enthält zu viele Dateien.",
  "server.INSTALLATION_PATH.specialFile": "{path} ist eine Verzeichnisverbindung oder Spezialdatei.",
  "server.INSTALLATION_PATH.linkLeaves": "{path} ist ein Link, der aus der Installation hinausführt.",
  "server.INSTALLATION_PATH.owner": "{path} gehört {owner}.",
  "server.INSTALLATION_PATH.everyoneWrites": "{path} ist für alle beschreibbar.",
  "server.INSTALLATION_PATH.groupWrites": "{path} ist für die Gruppe {groupName} beschreibbar.",
  "server.INSTALLATION_PATH.acl": "{path} hat eine Zugriffssteuerungsliste (setfacl), die anderen das Schreiben erlauben könnte.",
  "server.INSTALLATION_PATH.othersRename": "Andere können den Inhalt von {path} umbenennen.",
  "server.INSTALLATION_PATH.noSecurityInfo": "{path} hat keine Sicherheitsinformationen.",
  "server.INSTALLATION_PATH.otherAccount": "{path} gehört einem anderen Konto.",
  "server.INSTALLATION_PATH.othersChange": "Andere können {path} ändern.",
  "server.INSTALLATION_PATH.othersReplace": "Andere können {path} umbenennen oder die Berechtigungen von {path} ändern.",
  "server.INSTALLATION_PATH.othersRemove": "Andere können den Inhalt von {path} entfernen.",
  "server.INSTALLATION_PATH.noAccessList": "Alle können {path} ändern (keine Zugriffsliste).",
  "server.INSTALLATION_PATH.unknownAccessEntry": "{path} hat einen Zugriffseintrag, der nicht geprüft werden kann.",
  "server.HOST_SET_UP": "{browser}: eingerichtet ({manifest})",
  "server.HOST_SET_UP_DEVELOPMENT": "{browser}: eingerichtet für die Entwicklungsversion ({manifest})",
  "server.HOST_NOT_SET_UP": "{browser}: nicht eingerichtet. {cause}",
  "server.HOST_SETUP_FAILED": "{browser}: konnte nicht eingerichtet werden ({detail})",
  "server.HOSTS_NO_BROWSER":
    "Für diesen Benutzer wurde kein unterstützter Browser gefunden (Chrome, Edge, Brave, Chromium, Firefox). Starten Sie den Browser einmal, dann richten Sie ihn erneut ein.",
  "server.HOST_REMOVED": "{browser}: entfernt",
  "server.HOST_REMOVE_FAILED": "{browser}: konnte nicht entfernt werden ({detail})",
  "server.HOSTS_NOTHING_REGISTERED": "Es war nichts registriert.",
  "server.HOST_REMOVED_AT_START.unreadable": "Hatchlock hat seine Registrierung für {browser} entfernt: Das Manifest kann nicht gelesen werden.",
  "server.HOST_REMOVED_AT_START.notRelay":
    "Hatchlock hat seine Registrierung für {browser} entfernt: {relay} ist nicht das Relay einer Hatchlock-Installation.",
  "server.HOST_REMOVED_AT_START.foreignManifest":
    "Hatchlock hat seine Registrierung für {browser} entfernt: Das Manifest stammt nicht von Hatchlock (andere Erweiterungs-IDs oder andere Felder).",
  "server.HOST_REMOVED_AT_START.placeholderIds":
    "Hatchlock hat seine Registrierung für {browser} entfernt: Das Manifest erlaubt die Platzhalter-Erweiterungs-IDs.",
  "server.HOST_REMOVED_AT_START.refused": "Hatchlock hat seine Registrierung für {browser} entfernt: {cause}",
  "server.HOST_REMOVED_AT_START.checkFailed":
    "Hatchlock hat seine Registrierung für {browser} entfernt oder es versucht: Die Registrierung konnte nicht geprüft oder entfernt werden ({detail}).",
};
