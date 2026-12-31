import type { app as source } from "../en/app";
import type { Translation } from "../types";

export const app: Translation<typeof source> = {
  "app.loading": "Verbinden…",
  "app.noToken.title": "Starten Sie die App, um Ihren Tresor zu öffnen",
  "app.noToken.text":
    "Diese Seite funktioniert nur in dem Tab, den die App für Sie öffnet. Starten Sie die App (oder starten Sie sie erneut, falls sie bereits läuft) und verwenden Sie den Tab, den sie öffnet.",
  "app.locking.title": "Tresor wird gesperrt …",
  "app.locking.failed": "Ihre Einträge sind ausgeblendet, aber die App hat die Sperre noch nicht bestätigt. Dieser Tab versucht es alle paar Sekunden erneut. Hält das an, beenden Sie Hatchlock.",
  "app.closed.title": "Die App wurde beendet",
  "app.closed.text":
    "Der Tresor ist gesperrt. Dieser Tab leert sich in wenigen Sekunden; starten Sie Hatchlock wieder über Ihre Programme, wenn Sie es brauchen.",
  "app.fatal.session.title": "Dieser Tab ist nicht mehr verbunden",
  "app.fatal.session.text":
    "Starten Sie die App erneut. Sie öffnet einen neuen Tab mit einer gültigen Sitzung; diesen hier können Sie schliessen.",
  "app.fatal.shutdown.title": "Die App wurde gestoppt",
  "app.fatal.shutdown.text":
    "Die App wird beendet und hat den Tresor gesperrt. Dieser Tab leert sich in wenigen Sekunden; starten Sie Hatchlock wieder über Ihre Programme, um fortzufahren.",
  "app.fatal.unverified.title": "Hatchlock wurde beendet",
  "app.fatal.unverified.text":
    "Unter der Adresse dieses Tabs antwortet jetzt etwas anderes; der Tab hat ihm nichts gesendet. Starten Sie Hatchlock erneut über Ihre Programme. Dieser Tab leert sich in wenigen Sekunden.",
  "app.fatal.network.title": "Hatchlock wurde beendet",
  "app.fatal.network.text":
    "Starten Sie Hatchlock erneut über Ihre Programme. Dieser Tab verbindet sich nicht mehr mit der App; Sie können ihn schliessen.",

  "app.tooNew.needsVersion": "Hatchlock {version} oder neuer",
  "app.tooNew.needsNewer": "eine neuere Version von Hatchlock",
  "app.tooNew.title": "{vault} benötigt {needs}",
  "app.tooNew.text":
    "Dieser Tresor wurde von einer neueren Version von Hatchlock erstellt oder geändert. Diese Version kann ihn nicht öffnen.",
  "app.tooNew.textWithFormat":
    "Dieser Tresor wurde von einer neueren Version von Hatchlock erstellt oder geändert (Tresorformat {format}). Diese Version kann ihn nicht öffnen.",
  "app.tooNew.nothingChanged": "Es wurde nichts geändert.",
  "app.tooNew.install":
    "Installieren Sie {needs}, um ihn zu öffnen: {link}. Ihre anderen Tresore sind nicht betroffen: Wechseln Sie im Tresormenü oben zu einem davon oder legen Sie einen neuen Tresor an.",
  "app.tooNew.latestRelease": "neueste Version",
  "app.quit.button": "App beenden",
  "app.quit.title": "App beenden?",
  "app.quit.confirm": "Beenden",
  "app.quit.text": "Die App wird beendet. Starten Sie sie wieder, wenn Sie Ihre Passwörter brauchen.",

  "app.version.development": "Hatchlock (Entwicklungsversion)",
  "app.version.releaseNotes": "Versionshinweise",
  "app.version.checkForUpdates": "Nach Updates suchen",

  "app.toast.dismiss": "Schliessen",

  "app.readOnly.hint": "Nicht verfügbar: Der Tresor ist schreibgeschützt.",
  "app.readOnly.bannerLabel": "Schreibgeschützter Tresor",
  "app.readOnly.bannerTitle": "Schreibgeschützt.",
  "app.readOnly.bannerText": "Sie können Passwörter anzeigen, kopieren und exportieren, aber nichts ändern.",
  "app.readOnly.fieldEmpty": "{label} ist leer.",
  "app.readOnly.copiedSecret": "{label} kopiert. Die Zwischenablage wird in 20 s geleert.",
  "app.readOnly.copied": "{label} kopiert.",
  "app.readOnly.copyFailed": "Kopieren in die Zwischenablage nicht möglich.",
  "app.readOnly.nothingSaved": "Es wurde nichts gespeichert. Kopieren Sie Ihre Eingaben, um sie zu behalten:",
  "app.readOnly.partlySaved": "Nur ein Teil wurde gespeichert. Kopieren Sie Ihre Eingaben, um sie zu behalten:",
  "app.readOnly.copyField": "{label} kopieren",

  "app.class.l": "Kleinbuchstaben",
  "app.class.u": "Grossbuchstaben",
  "app.class.d": "Ziffern",
  "app.class.s": "Sonderzeichen",
  "app.policySummary": "{length} Zeichen · {classes} · {bits} Bit",
  "app.kind.stored.label": "gespeichert",
  "app.kind.stored.explanation":
    "Gespeichert: ein importiertes oder von Hand eingegebenes Passwort, verschlüsselt im Tresor gespeichert.",
  "app.kind.generated.label": "generiert",
  "app.kind.generated.explanation":
    "Generiert: aus dem Schlüssel des Tresors und dem Token erzeugt – das Passwort selbst wird nie gespeichert, und eine Änderung Ihres Master-Passworts ändert es nicht.",
  "app.duration.minutes": { one: "{count} Minute", other: "{count} Minuten" },
  "app.duration.seconds": { one: "{count} Sekunde", other: "{count} Sekunden" },
  "app.lock.away": "Gesperrt, während dieser Tab im Hintergrund war",
  "app.lock.idle": "Gesperrt (nach {duration} ohne Aktivität)",

  "app.vaultName.rule": "1–40 Zeichen: a–z, 0–9, - und _, beginnend mit einem Buchstaben oder einer Ziffer.",
  "app.vaultName.empty": "Geben Sie einen Namen ein.",
  "app.vaultName.tooLong": "Höchstens 40 Zeichen.",
  "app.vaultName.lowercase": "Verwenden Sie nur Kleinbuchstaben.",
  "app.vaultName.characters": "Erlaubt sind nur a–z, 0–9, - und _.",
  "app.vaultName.start": "Beginnen Sie mit einem Buchstaben oder einer Ziffer.",

  "app.vaultFailure.inUse": "{name} ist in einer anderen Instanz geöffnet (Browser-App oder Befehlszeile).",
  "app.vaultFailure.noSuchVault": "{name} existiert nicht mehr.",
  "app.vaultFailure.exists": "Ein Tresor mit dem Namen {name} existiert bereits.",
  "app.vaultFailure.invalidName": "«{name}» ist kein gültiger Tresorname.",
  "app.vaultFailure.currentVault": "{name} ist der geöffnete Tresor. Wechseln Sie zuerst zu einem anderen Tresor.",
  "app.vaultFailure.unfinished":
    "{name} hat eine unvollendete Änderung (zum Beispiel nach einem Absturz). Öffnen und entsperren Sie ihn einmal und versuchen Sie es dann erneut.",

  "app.unlockFailure.keyFileRequired": "Dieser Tresor benötigt seine Schlüsseldatei",
  "app.unlockFailure.wrongKeyFile": "Falsche Schlüsseldatei",
  "app.unlockFailure.wrongMaster": "Falsches Master-Passwort",

  "app.network.interrupted": "Die Verbindung zur App wurde unterbrochen. Versuchen Sie es erneut.",
  "app.http.0": "Die App ist nicht erreichbar. Starten Sie die App erneut.",
  "app.http.400": "Ungültige Eingabe.",
  "app.http.401": "Falsches Master-Passwort.",
  "app.http.403": "Diese Sitzung ist nicht mehr gültig. Starten Sie die App erneut.",
  "app.http.404": "Eintrag nicht gefunden.",
  "app.http.409": "Konflikt mit dem aktuellen Zustand des Tresors.",
  "app.http.413": "Die Anfrage ist zu gross.",
  "app.http.421": "Die App konnte nicht bestätigt werden; es wurde nichts gesendet. Starten Sie die App erneut.",
  "app.http.423": "Der Tresor ist gesperrt.",
  "app.http.429": "Zurzeit zu viele Anfragen; es wurde nichts ausgeführt. Versuchen Sie es gleich noch einmal.",
  "app.http.503": "Die App wird beendet. Starten Sie sie erneut.",
  "app.http.other": "Unerwarteter Fehler (HTTP {status}).",
  "app.http.badAnswer": "Unerwartete Antwort der App.",
};
