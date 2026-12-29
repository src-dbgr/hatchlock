import type { auth as source } from "../en/auth";
import type { Translation } from "../types";

export const auth: Translation<typeof source> = {
  // shared labels
  "auth.master.label": "Master-Passwort",
  "auth.master.repeatLabel": "Master-Passwort wiederholen",
  "auth.master.newLabel": "Neues Master-Passwort",
  "auth.master.repeatNewLabel": "Neues Master-Passwort wiederholen",
  "auth.master.currentLabel": "Aktuelles Master-Passwort",
  "auth.master.forgot": "Master-Passwort vergessen?",
  "auth.master.removeKeyFile": "Schlüsseldatei aus diesem Tresor entfernen",
  "auth.master.removeKeyFileWarning":
    "Der Tresor ist dann nur noch durch Ihr Master-Passwort geschützt. Eine gestohlene Tresordatei kann angegriffen werden, indem das Master-Passwort erraten wird.",

  // passphrase input
  "auth.passphrase.optional": " optional",
  "auth.passphrase.show": "{label} anzeigen",
  "auth.passphrase.hide": "{label} verbergen",

  // key file
  "auth.keyFile.label": "Schlüsseldatei",
  "auth.keyFile.choose": "Wählen Sie Ihre Schlüsseldatei.",
  "auth.keyFile.notAKeyFile": "Das sieht nicht nach einer Schlüsseldatei aus.",
  "auth.keyFile.hint": "Dieser Tresor ist mit einer Schlüsseldatei geschützt – wählen Sie seine Schlüsseldatei (gespeichert als {fileName}).",
  "auth.keyFile.explainer":
    "Eine Schlüsseldatei ist ein zweites Geheimnis, gespeichert als kleine Datei, zum Beispiel auf einem USB-Stick. Ohne sie ist eine gestohlene Tresordatei nutzlos.",
  "auth.keyFile.learnMore": "Mehr erfahren",
  "auth.keyFile.learnMoreGuesses":
    "Mit einer Schlüsseldatei kann niemand an einer gestohlenen Tresordatei ausprobieren, ob ein geratenes Master-Passwort stimmt – ganz gleich, wie viel Rechenleistung zur Verfügung steht. Der Preis: Ohne die Schlüsseldatei lässt sich der Tresor nicht öffnen. Bewahren Sie deshalb eine Sicherung auf – einen zweiten USB-Stick oder den ausgedruckten Schlüsseltext.",
  "auth.keyFile.learnMoreSwitch":
    "Das Ein- oder Ausschalten ändert nie ein Passwort; nur die Verschlüsselung des Tresors ändert sich. Ohne Schlüsseldatei ist der Tresor allein durch Ihr Master-Passwort und Argon2id geschützt.",
  "auth.keyFile.creating": "Schlüsseldatei wird erstellt…",
  "auth.keyFile.copied": "Schlüsseltext kopiert. Die Zwischenablage wird in 20 s geleert.",
  "auth.keyFile.copyFailed": "Kopieren in die Zwischenablage nicht möglich.",
  "auth.keyFile.saving":
    "Ihr Browser speichert {fileName}. Legen Sie die Datei auf einen USB-Stick und bewahren Sie eine Sicherung auf – zum Beispiel diesen Schlüsseltext auf Papier.",
  "auth.keyFile.kept": "Diese Schlüsseldatei haben Sie bereits als {fileName} gespeichert. Sie bleibt die Datei für diesen Tresor.",
  "auth.keyFile.keyText": "Schlüsseltext",
  "auth.keyFile.downloadAgain": "Erneut herunterladen",
  "auth.keyFile.saved": "Ich habe die Schlüsseldatei gespeichert",

  // unlock
  "auth.unlock.title": "{name} entsperren",
  "auth.unlock.lead": "Geben Sie Ihr Master-Passwort ein, um fortzufahren.",
  "auth.unlock.enterMaster": "Geben Sie Ihr Master-Passwort ein.",
  "auth.unlock.keyFilePreloaded": "Schlüsseldatei aus dem Startbefehl geladen",
  "auth.unlock.unlocking": "Wird entsperrt…",
  "auth.unlock.submit": "Entsperren",
  "auth.unlock.quit": "App beenden",
  "auth.unlock.quitTitle": "App beenden?",
  "auth.unlock.quitConfirm": "Beenden",
  "auth.unlock.quitBody": "Die App wird beendet. Starten Sie sie wieder, wenn Sie Ihre Passwörter brauchen.",

  // create vault
  "auth.create.saveKeyFileFirst": "Speichern Sie zuerst die Schlüsseldatei und kreuzen Sie «{label}» an.",
  "auth.create.codeKept": "Ihr Wiederherstellungscode bleibt derselbe: Behalten Sie den notierten. Sie tippen zwei seiner Gruppen erneut.",
  "auth.create.codeDiscarded":
    "Die App wurde zwischenzeitlich gesperrt, deshalb wurde der zuvor angezeigte Code verworfen. {destroy} Hier ist ein neuer: Schreiben Sie diesen auf.",
  "auth.create.codeTitle": "Ihr Wiederherstellungscode",
  "auth.create.commit": "Tresor erstellen",
  "auth.create.committing": "Tresor wird erstellt…",
  "auth.create.title": "Tresor {name} erstellen",
  "auth.create.quotedName": "«{name}»",
  "auth.create.nothingSaved": "Es wird nichts gespeichert, bevor Sie ihn erstellen.",
  "auth.create.chooseAnother": "Anderen Tresor wählen",
  "auth.create.lead":
    "Wählen Sie ein Master-Passwort. Es öffnet den Tresor; die Passwörter werden aus dem eigenen Zufallsschlüssel des Tresors generiert, ein späterer Wechsel des Master-Passworts ändert also kein Passwort. Wählen Sie etwas, das Sie sich merken können: Wenn Sie es vergessen, ist der Wiederherstellungscode, den Sie im nächsten Schritt erhalten, der einzige Weg zurück.",
  "auth.create.addKeyFile": "Schlüsseldatei hinzufügen (optional)",
  "auth.create.keyFileOn": "Ein",
  "auth.create.dontUseKeyFile": "Keine Schlüsseldatei verwenden",
  "auth.create.createKeyFile": "Schlüsseldatei erstellen",
  "auth.create.preparing": "Wird vorbereitet…",
  "auth.create.next": "Weiter: Ihr Wiederherstellungscode",

  // recovery code
  "auth.recovery.destroySheet": "Vernichten Sie das Blatt, das Sie eben beschrieben haben; es öffnet den Tresor nicht.",
  "auth.recovery.onlyWayBack": "einzige Weg zurück",
  "auth.recovery.explainForgot":
    "Falls Sie Ihr Master-Passwort je vergessen, ist dieser Code der {onlyWayBack} in diesen Tresor. Es gibt kein Zurücksetzen per E-Mail: Ohne den Code bedeutet ein vergessenes Master-Passwort, dass jedes Passwort im Tresor endgültig verloren ist.",
  "auth.recovery.writeOnPaper": "Schreiben Sie ihn von Hand auf Papier",
  "auth.recovery.explainKeep":
    "{writeOnPaper} und bewahren Sie ihn sicher und offline auf, wie einen Ersatz-Hausschlüssel: zum Beispiel bei Ihren wichtigen Dokumenten, aber nicht neben Ihrem Computer oder in Ihrer Laptoptasche. Nicht in einem Foto, einer Notiz-App, einem Cloud-Dokument oder einer E-Mail. Wer den Code und eine Kopie Ihrer Tresordatei hat, kann den Tresor öffnen.",
  "auth.recovery.explainPrint":
    "Drucken hinterlässt Kopien ausserhalb von Hatchlock: in der Druckwarteschlange, im Speicher des Druckers, und ein Netzwerk- oder Cloud-Drucker gibt den Code weiter. Wenn Sie ihn drucken, verwenden Sie einen direkt an diesen Computer angeschlossenen Drucker und niemals «Als PDF sichern».",
  "auth.recovery.code": "Wiederherstellungscode",
  "auth.recovery.sheetHead": "Hatchlock-Wiederherstellungscode {sequence} des Tresors «{name}», {date}",
  "auth.recovery.groups": "Die 11 Gruppen des Codes",
  "auth.recovery.groupChars": "Gruppe {number}: {chars}",
  "auth.recovery.sheetFoot":
    "Gross- oder Kleinschreibung spielt keine Rolle; O zählt als 0, I und L als 1. Bewahren Sie dieses Blatt offline auf. Ein Blatt mit einer tieferen Nummer öffnet den Tresor nicht mehr. Gedruckt: nur auf einem direkt an den Computer angeschlossenen Drucker; «Als PDF sichern» würde den Code auf der Festplatte ablegen.",
  "auth.recovery.typeBoth": "Geben Sie beide Gruppen ein.",
  "auth.recovery.lookAgain": "{message} Sehen Sie sich den Code bei Bedarf nochmals an.",
  "auth.recovery.save": "Wiederherstellungscode speichern",
  "auth.recovery.print": "Drucken",
  "auth.recovery.writtenDown": "Ich habe ihn aufgeschrieben",
  "auth.recovery.confirmLead":
    "Geben Sie zur Bestätigung die Gruppen {first} und {second} Ihres Wiederherstellungscodes so ein, wie Sie sie aufgeschrieben haben.",
  "auth.recovery.group": "Gruppe {number}",
  "auth.recovery.showAgain": "Code nochmals anzeigen",
  "auth.recovery.savingSlow": "Wird gespeichert – das dauert einen Moment.",

  // recover ("Forgot your master passphrase?")
  "auth.recover.cancelled": "Es wurde nichts geändert. Ihr Wiederherstellungscode und Ihr Master-Passwort funktionieren weiterhin.",
  "auth.recover.typeCode": "Geben Sie Ihren Wiederherstellungscode ein.",
  "auth.recover.chooseKeyFileOrRemove": "Wählen Sie die Schlüsseldatei des Tresors, oder entfernen Sie sie aus dem Tresor.",
  "auth.recover.doneNotice":
    "Ihr neues Master-Passwort und Ihr neuer Wiederherstellungscode sind eingerichtet. Ihre Passwörter bleiben dieselben.",
  "auth.recover.titleDone": "Ihr Tresor ist wieder offen",
  "auth.recover.titleNewCode": "Ihr neuer Wiederherstellungscode",
  "auth.recover.titleMaster": "Neues Master-Passwort wählen",
  "auth.recover.interrupted":
    "Die Wiederherstellung wurde unterbrochen, bevor sie abgeschlossen war. Es wurde nichts geändert; beginnen Sie erneut mit Ihrem Wiederherstellungscode.",
  "auth.recover.startAgain": "Neu beginnen",
  "auth.recover.codeLead":
    "Ihr Wiederherstellungscode öffnet den Tresor {name} einmalig, damit Sie ein neues Master-Passwort festlegen können. Danach erhalten Sie einen neuen Wiederherstellungscode. Bis am Schluss beide eingerichtet sind, ändert sich nichts.",
  "auth.recover.codeHint":
    "Die 11 Gruppen von Ihrem Blatt. Gross-/Kleinschreibung, Leerzeichen und Bindestriche spielen keine Rolle; O zählt als 0, I und L als 1. Wenn Sie mehrere Blätter haben, verwenden Sie dasjenige mit der höchsten Nummer.",
  "auth.recover.checking": "Wird geprüft…",
  "auth.recover.masterLead":
    "Der Wiederherstellungscode ist richtig. Wählen Sie ein neues Master-Passwort. Ihre Passwörter bleiben dieselben; das alte Master-Passwort öffnet diesen Tresor nicht mehr.",
  "auth.recover.keyFileKept":
    "Dieser Tresor ist mit einer Schlüsseldatei geschützt und behält sie: Wählen Sie sie aus (gespeichert als {fileName}).",
  "auth.recover.nextNewCode": "Weiter: Ihr neuer Wiederherstellungscode",
  "auth.recover.commit": "Speichern und Tresor öffnen",
  "auth.recover.newCodeLead":
    "Er ersetzt Ihren bisherigen Wiederherstellungscode, der nicht mehr funktioniert, sobald der neue eingerichtet ist.",
  "auth.recover.done":
    "Das neue Master-Passwort und der neue Wiederherstellungscode sind eingerichtet. Ihr altes Master-Passwort und Ihr alter Wiederherstellungscode öffnen diese Tresordatei nicht mehr. Früher erstellte Kopien der Datei lassen sich weiterhin mit dem alten Master-Passwort öffnen (und, falls sie erstellt wurden, nachdem der Tresor einen Wiederherstellungscode hatte, auch mit dem alten Wiederherstellungscode).",
  "auth.recover.openVault": "Tresor öffnen",

  // new passphrase fields
  "auth.newPassphrase.atLeast": { one: "Mindestens {count} Zeichen", other: "Mindestens {count} Zeichen" },
  "auth.newPassphrase.tip": "Tipp: {count} oder mehr zufällige Wörter, z. B. mit Würfeln ausgewählt",
  "auth.newPassphrase.words": { one: "{count} Wort", other: "{count} Wörter" },
  "auth.newPassphrase.suggest": "Passphrase vorschlagen",
  "auth.newPassphrase.suggestHint": "zufällige Wörter, erzeugt auf diesem Computer",
  "auth.newPassphrase.note": "Niemand kann Ihr Master-Passwort wiederherstellen, wenn Sie es vergessen.",
  "auth.newPassphrase.keyFileNote":
    " Mit einer Schlüsseldatei (unten) reicht die Tresordatei allein nicht aus, um geratene Passwörter auszuprobieren; ein schwächeres Passwort ist dann ein kleineres Risiko.",
  "auth.newPassphrase.match": "Die Eingaben stimmen überein.",
  "auth.newPassphrase.noMatchYet": "Die Eingaben stimmen noch nicht überein.",
  "auth.newPassphrase.tooShort.master": {
    one: "Das Master-Passwort muss mindestens {count} Zeichen lang sein.",
    other: "Das Master-Passwort muss mindestens {count} Zeichen lang sein.",
  },
  "auth.newPassphrase.tooShort.export": {
    one: "Die Export-Passphrase muss mindestens {count} Zeichen lang sein.",
    other: "Die Export-Passphrase muss mindestens {count} Zeichen lang sein.",
  },
  "auth.newPassphrase.mismatch": "Die beiden Eingaben stimmen nicht überein.",
  "auth.newPassphrase.writeDown": "Schreiben Sie diese Passphrase jetzt auf und bewahren Sie sie an einem sicheren Ort auf:",
  "auth.newPassphrase.canChange": "Sie können Wörter ändern oder sie ersetzen, bevor Sie fortfahren.",
  "auth.newPassphrase.hidden": "Der Vorschlag ist verborgen. Zeigen Sie ihn mit dem Augen-Symbol des Feldes an, um ihn aufzuschreiben.",

  // strength
  "auth.strength.tooWeak": "Zu schwach",
  "auth.strength.fair": "Mittel",
  "auth.strength.strong": "Stark",
  "auth.strength.veryStrong": "Sehr stark",
  "auth.strength.label": "Stärke: {verdict}",
  "auth.strength.labelSentence": "Stärke: {verdict}.",
  "auth.strength.suggestedDetail": {
    one: "· {count} zufälliges Wort – exakt, keine Schätzung. Vorschlag eingefüllt; unten angezeigt.",
    other: "· {count} zufällige Wörter – exakt, keine Schätzung. Vorschlag eingefüllt; unten angezeigt.",
  },
  "auth.strength.suggestedAnnouncement": "Stärke: {verdict}, exakt. Vorschlag eingefüllt; unten angezeigt.",
  "auth.strength.empty": "Stärke: Geben Sie eine Passphrase ein oder lassen Sie die App eine vorschlagen.",
  "auth.strength.failed":
    "Die Stärke konnte nicht geschätzt werden (die Stärkeprüfung wurde nicht geladen). Nur die Mindestlänge wird geprüft.",
  "auth.strength.failedAnnouncement": "Die Stärke konnte nicht geschätzt werden. Nur die Mindestlänge wird geprüft.",
  "auth.strength.estimating": "Stärke wird geschätzt…",
  "auth.strength.tooWeakInline": " – zu leicht zu erraten, die App akzeptiert sie nicht",
  "auth.strength.tooWeakAnnouncement": "Zu leicht zu erraten, die App akzeptiert sie nicht.",
  "auth.strength.fairWarning.vault":
    "«Mittel» wird akzeptiert, aber wer eine Kopie Ihrer Tresordatei hat, könnte sie mit genügend Aufwand erraten. Versuchen Sie «Passphrase vorschlagen».",
  "auth.strength.fairWarning.export":
    "«Mittel» wird akzeptiert, aber wer eine Kopie Ihrer Exportdatei hat, könnte sie mit genügend Aufwand erraten. Versuchen Sie «Passphrase vorschlagen».",
  "auth.strength.problem":
    "Diese Passphrase ist zu schwach: Wer eine Kopie der damit geschützten Datei hat, könnte sie erraten. Fügen Sie weitere zufällige Wörter hinzu oder verwenden Sie «Passphrase vorschlagen».",

  // Prüfung mit der Pwned-Passwords-Datei von «Passwörter prüfen» (durch den Server der App; offLocked: kein Tresor ist offen, «Passwörter prüfen» also nicht erreichbar)
  "auth.leakCheck.on": "Wird beim Fortfahren mit Ihrer Pwned-Passwords-Datei {file} abgeglichen.",
  "auth.leakCheck.onIfChanged":
    "Wird beim Fortfahren mit Ihrer Pwned-Passwords-Datei {file} abgeglichen, ausser Sie behalten das aktuelle Master-Passwort.",
  "auth.leakCheck.off": "Nicht auf geleakte Passwörter geprüft: Keine Pwned-Passwords-Datei festgelegt (siehe «Passwörter prüfen»).",
  "auth.leakCheck.offLocked":
    "Nicht auf geleakte Passwörter geprüft: Keine Pwned-Passwords-Datei festgelegt. Sobald ein Tresor geöffnet ist, können Sie in «Passwörter prüfen» eine für spätere Passphrasen wählen.",
  "auth.leakCheck.skipped": "Die Prüfung auf geleakte Passwörter wurde übersprungen: {reason} Wählen Sie die Datei in «Passwörter prüfen» erneut.",

  // change master passphrase
  "auth.change.sameMaster": "Das neue Master-Passwort ist dasselbe wie das aktuelle.",
  "auth.change.enterCurrent": "Geben Sie Ihr aktuelles Master-Passwort ein.",
  "auth.change.doneKeyFileRemoved": "Master-Passwort geändert und Schlüsseldatei entfernt. Ihre Passwörter bleiben dieselben.",
  "auth.change.done": "Master-Passwort geändert. Ihre Passwörter bleiben dieselben.",
  "auth.change.currentWrong": "Das aktuelle Master-Passwort ist falsch.",
  "auth.change.lead":
    "Ihre Passwörter bleiben dieselben: Nur die Verschlüsselung des Tresors ändert sich. Entsperren Sie danach mit dem neuen Master-Passwort.",
  "auth.change.keyFileRemoved": "Sie wird aus dem Tresor entfernt.",
  "auth.change.keyFileStays": "Sie bleibt dieselbe.",
  "auth.change.sameAsCurrent": "Das ist Ihr aktuelles Master-Passwort. Wählen Sie ein anderes.",
  "auth.change.keepsKeyFile": "Der Tresor behält seine Schlüsseldatei.",
  "auth.change.reencrypting": "Der Tresor wird mit Argon2id neu verschlüsselt – das dauert einige Sekunden.",
  "auth.change.changing": "Wird geändert…",
  "auth.change.submit": "Master-Passwort ändern",

  // Rückmeldungen von zxcvbn zu einer Passphrase (lib/strength.ts)
  "auth.zxcvbn.warning.straightRow": "Gerade Tastenreihen auf der Tastatur sind leicht zu erraten.",
  "auth.zxcvbn.warning.keyPattern": "Kurze Tastaturmuster sind leicht zu erraten.",
  "auth.zxcvbn.warning.simpleRepeat": "Wiederholte Zeichen wie «aaa» sind leicht zu erraten.",
  "auth.zxcvbn.warning.extendedRepeat": "Wiederholte Zeichenmuster wie «abcabcabc» sind leicht zu erraten.",
  "auth.zxcvbn.warning.sequences": "Häufige Zeichenfolgen wie «abc» sind leicht zu erraten.",
  "auth.zxcvbn.warning.recentYears": "Jahreszahlen der letzten Jahre sind leicht zu erraten.",
  "auth.zxcvbn.warning.dates": "Daten sind leicht zu erraten.",
  "auth.zxcvbn.warning.topTen": "Das ist ein sehr häufig verwendetes Passwort.",
  "auth.zxcvbn.warning.topHundred": "Das ist ein oft verwendetes Passwort.",
  "auth.zxcvbn.warning.common": "Das ist ein häufig verwendetes Passwort.",
  "auth.zxcvbn.warning.similarToCommon": "Das ähnelt einem häufig verwendeten Passwort.",
  "auth.zxcvbn.warning.wordByItself": "Einzelne Wörter sind leicht zu erraten.",
  "auth.zxcvbn.warning.namesByThemselves": "Einzelne Vor- oder Nachnamen sind leicht zu erraten.",
  "auth.zxcvbn.warning.commonNames": "Häufige Vor- und Nachnamen sind leicht zu erraten.",
  "auth.zxcvbn.warning.userInputs": "Persönliche oder seitenbezogene Angaben gehören nicht hinein.",
  "auth.zxcvbn.warning.pwned": "Dieses Passwort wurde bei einem Datenleck im Internet veröffentlicht.",
  "auth.zxcvbn.suggestion.l33t": "Vermeiden Sie vorhersehbare Ersetzungen wie «@» für «a».",
  "auth.zxcvbn.suggestion.reverseWords": "Vermeiden Sie rückwärts geschriebene häufige Wörter.",
  "auth.zxcvbn.suggestion.allUppercase": "Schreiben Sie einige, aber nicht alle Buchstaben gross.",
  "auth.zxcvbn.suggestion.capitalization": "Schreiben Sie mehr als den ersten Buchstaben gross.",
  "auth.zxcvbn.suggestion.dates": "Vermeiden Sie Daten und Jahreszahlen, die mit Ihnen zu tun haben.",
  "auth.zxcvbn.suggestion.recentYears": "Vermeiden Sie Jahreszahlen der letzten Jahre.",
  "auth.zxcvbn.suggestion.associatedYears": "Vermeiden Sie Jahreszahlen, die mit Ihnen zu tun haben.",
  "auth.zxcvbn.suggestion.sequences": "Vermeiden Sie häufige Zeichenfolgen.",
  "auth.zxcvbn.suggestion.repeated": "Vermeiden Sie wiederholte Wörter und Zeichen.",
  "auth.zxcvbn.suggestion.longerKeyboardPattern": "Verwenden Sie längere Tastaturmuster und wechseln Sie mehrmals die Tipprichtung.",
  "auth.zxcvbn.suggestion.anotherWord": "Fügen Sie weitere, weniger häufige Wörter hinzu.",
  "auth.zxcvbn.suggestion.useWords": "Verwenden Sie mehrere Wörter, aber keine gängigen Redewendungen.",
  "auth.zxcvbn.suggestion.noNeed": "Starke Passphrasen gelingen auch ohne Sonderzeichen, Ziffern oder Grossbuchstaben.",
  "auth.zxcvbn.suggestion.pwned": "Wenn Sie dieses Passwort anderswo verwenden, ändern Sie es.",
};
