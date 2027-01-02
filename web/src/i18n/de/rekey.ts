import type { rekey as en } from "../en/rekey";
import type { Translation } from "../types";

export const rekey: Translation<typeof en> = {
  "rekey.section.heading": "Ist etwas bekannt geworden?",
  "rekey.section.text":
    "Wenn eine Kopie der Tresordatei zusammen mit einem Geheimnis, das sie öffnet, in fremde Hände gelangt sein kann, oder wenn Schadsoftware lief, während der Tresor entsperrt war: Geben Sie dem Tresor einen neuen Schlüssel und ändern Sie Ihre Passwörter.",
  "rekey.section.open": "Etwas ist bekannt geworden…",
  "rekey.section.rotation": {
    one: "{count} Eintrag von vor dem Neuverschlüsseln steht noch auf der Rotationsliste.",
    other: "{count} Einträge von vor dem Neuverschlüsseln stehen noch auf der Rotationsliste.",
  },
  "rekey.section.openRotation": "Rotationsliste öffnen",

  "rekey.title": "Ist etwas bekannt geworden?",
  "rekey.known.lead": "Was könnte bekannt geworden sein? Die Abhilfe ist unterschiedlich.",
  "rekey.known.secret": "Nur mein Master-Passwort oder mein Wiederherstellungscode wurde gesehen, und keine Kopie der Tresordatei kann diesen Computer verlassen haben.",
  "rekey.known.copy":
    "Eine Kopie der Tresordatei könnte anderswo sein (Cloud-Synchronisation, Backups, ein verlorener Laptop), oder Schadsoftware lief, während der Tresor entsperrt war.",
  "rekey.known.secretAdvice":
    "Dann genügt es, das Gesehene zu ersetzen: Der Datenschlüssel des Tresors war nicht offengelegt. Ändern Sie das Master-Passwort oder erstellen Sie einen neuen Wiederherstellungscode. Kein Passwort ändert sich.",
  "rekey.known.changeMaster": "Master-Passwort ändern",
  "rekey.known.newRecoveryCode": "Neuen Wiederherstellungscode erstellen",
  "rekey.known.continue": "Weiter",

  "rekey.explain.heading": "Was das Neuverschlüsseln bewirkt",
  "rekey.explain.does":
    "Der Tresor erhält in einem Schritt einen neuen Datenschlüssel, ein neues Master-Passwort und einen neuen Wiederherstellungscode. Jedes Passwort bleibt vorerst genau gleich, es geht also nichts kaputt.",
  "rekey.explain.protects":
    "Danach geschützt: Wer den bisherigen Schlüssel, das alte Master-Passwort oder den alten Wiederherstellungscode oder eine Kopie der Datei von vorher hat, kann den Tresor von nun an nicht mehr öffnen, auch nichts, was Sie später hinzufügen oder ändern.",
  "rekey.explain.notProtected":
    "Nicht geschützt: Eine Kopie von vorher (ein Backup, der Verlauf einer Synchronisation, ein verlorener Laptop) öffnet sich weiterhin mit den Geheimnissen ihrer Zeit, und die Passwörter darin bleiben auf den Websites gültig, bis Sie sie dort ändern.",
  "rekey.explain.sync":
    "Liegt der Ordner der Tresordatei selbst in einem Cloud-Speicher (iCloud, Dropbox, OneDrive …), pausieren Sie jetzt dessen Synchronisation und setzen Sie sie nach dem Neuverschlüsseln fort. Sein Versionsverlauf behält Kopien von vorher ohnehin.",
  "rekey.explain.rotate":
    "Das Leck ist erst geschlossen, wenn jede Website ein neues Passwort hat. Nach dem Neuverschlüsseln steht jeder Eintrag auf einer Rotationsliste, die Sie abarbeiten.",
  "rekey.form.keyFileStays": "Die Schlüsseldatei bleibt dieselbe.",
  "rekey.form.keyFileRemoved": "Die Schlüsseldatei wird aus dem Tresor entfernt.",
  "rekey.form.otherSlots": "Dieser Tresor öffnet sich auch mit {passkeys} Passkey(s) und {devices} Gerät(en). Diese Version kann sie nicht behalten: Das Neuverschlüsseln entfernt sie. Fügen Sie sie danach wieder hinzu.",
  "rekey.form.otherSlotsConsent": "Diese Passkeys und Geräte entfernen",
  "rekey.form.otherSlotsRequired": "Bestätigen Sie, dass die Passkeys und Geräte entfernt werden.",
  "rekey.form.sameMaster": "Das Neuverschlüsseln braucht ein neues Master-Passwort: Auch das aktuelle könnte bekannt geworden sein.",
  "rekey.form.submit": "Weiter zum neuen Wiederherstellungscode",
  "rekey.form.checking": "Wird geprüft…",
  "rekey.code.lead": "Ihr neuer Wiederherstellungscode. Sobald Sie ihn bestätigt haben, wird der Tresor neu verschlüsselt; der alte Code öffnet ihn dann nicht mehr.",
  "rekey.code.commit": "Jetzt neu verschlüsseln",
  "rekey.code.busy": "Wird neu verschlüsselt…",
  "rekey.code.back": "Zurück",
  "rekey.code.slow": "Jeder Datensatz des Tresors wird unter dem neuen Schlüssel versiegelt. Bei einem grossen Tresor kann das eine Weile dauern.",

  // A vault that syncs
  "rekey.sync.heading": "Ihre anderen Computer",
  "rekey.sync.before": "Dieser Tresor wird synchronisiert. Ihre anderen Computer übernehmen keine Änderungen mehr, bis Sie dort den neu verschlüsselten Tresor übernehmen, mit dem neuen Master-Passwort. Was bis dahin dort geändert wird, schützt nur der frühere Schlüssel; es wird zur Prüfung hinzugefügt.",
  "rekey.sync.first": "Synchronisieren Sie zuerst. Änderungen eines anderen Computers, die noch nicht hier angekommen sind, sind verloren, wenn jener Computer weg ist.",
  "rekey.sync.missing": "Von diesen Computern wurde noch nicht alles übernommen: {names}",
  "rekey.sync.otherKey": "Eine Datei im Synchronisationsordner hat schon einen anderen Schlüssel. Haben Sie diesen Tresor auf einem anderen Computer neu verschlüsselt, schliessen Sie dies, und übernehmen Sie jenen unter «Sync». Verschlüsseln Sie auch hier neu, kann nur einer der beiden bleiben.",
  "rekey.sync.removed": "Dieser Computer wurde aus der Synchronisation entfernt, oder er ist dabei, sie zu beenden. Die anderen erfahren darum nichts von diesem Neuverschlüsseln. Synchronisiert noch ein anderer Ihrer Computer, verschlüsseln Sie dort neu. Sonst tun Sie es hier, beenden danach die Synchronisation und richten sie über denselben Ordner neu ein.",
  "rekey.sync.removedAfter": "Ihre anderen Computer erfahren nichts davon und arbeiten mit dem früheren Schlüssel weiter, denn dieser Computer synchronisiert nicht mit ihnen. Beenden Sie unter «Sync» die Synchronisation, und richten Sie sie über denselben Ordner neu ein.",
  "rekey.sync.neverUsed": "Wählen Sie ein Master-Passwort, das Sie für diesen Tresor noch auf keinem Computer verwendet haben. Ihre anderen Computer lehnen ein früheres ab.",
  "rekey.sync.inFolder": "Der neu verschlüsselte Tresor ist im Synchronisationsordner. Ihr Synchronisationsdienst muss ihn noch auf die anderen Computer bringen.",
  "rekey.sync.notYet": "Der neu verschlüsselte Tresor ist noch nicht im Synchronisationsordner. Bis dahin erfahren Ihre anderen Computer nichts davon und arbeiten mit dem früheren Schlüssel weiter.",
  "rekey.sync.after": "Öffnen Sie auf jedem anderen Computer «Sync», und wählen Sie «Neu verschlüsselten Tresor ansehen …». Hatchlock fragt dort nach dem neuen Master-Passwort. Unter «Sync» auf diesem Computer sehen Sie, welche ihn noch nicht übernommen haben.",
  "rekey.sync.lost": "Ist einer davon verloren? Dann entfernen Sie ihn aus der Synchronisation.",
  "rekey.sync.copies": "Ihr Synchronisationsdienst behält vielleicht frühere Dateien des Ordners. Sie öffnen sich weiterhin mit den früheren Geheimnissen.",

  "rekey.unknown.title": "Wurde der Tresor neu verschlüsselt?",
  "rekey.unknown.lead": "Es kam keine Antwort. Ob der Tresor neu verschlüsselt wurde, ist darum nicht bekannt. Vernichten Sie noch kein Blatt mit einem Wiederherstellungscode, weder das neue noch das bisherige.",
  "rekey.unknown.locked": "Ob dieser Tresor neu verschlüsselt wurde, ist nicht bekannt. Öffnet ihn das bisherige Master-Passwort nicht, verwenden Sie das neue. Vernichten Sie kein Blatt mit einem Wiederherstellungscode, bis Sie es wissen: Öffnet das neue Master-Passwort den Tresor, gilt das neue Blatt, sonst das bisherige.",
  "rekey.unknown.how": "Sperren Sie den Tresor, und entsperren Sie ihn mit dem neuen Master-Passwort. Öffnet es ihn, ist er neu verschlüsselt, und das eben geschriebene Blatt gilt: Vernichten Sie das bisherige. Öffnet ihn nur das bisherige Master-Passwort, wurde nichts geändert: Vernichten Sie das neue Blatt, und beginnen Sie nochmals.",
  "rekey.unknown.lock": "Tresor sperren",
  "rekey.done.title": "Tresor neu verschlüsselt",
  "rekey.done.lead": "Der Tresor hat einen neuen Datenschlüssel, ein neues Master-Passwort und den Wiederherstellungscode {sequence}. Jedes Passwort ist noch dasselbe.",
  "rekey.done.rotation": {
    one: "{count} Eintrag war mit dem bisherigen Schlüssel lesbar. Sein Passwort bleibt auf der Website gültig, bis Sie es dort ändern.",
    other: "{count} Einträge waren mit dem bisherigen Schlüssel lesbar. Ihre Passwörter bleiben auf den Websites gültig, bis Sie sie dort ändern.",
  },
  "rekey.done.removedSlots": "{passkeys} Passkey(s) und {devices} Gerät(e) öffnen den Tresor nicht mehr.",
  "rekey.done.backupHeading": "Neues Backup erstellen",
  "rekey.done.backupText":
    "Backups von vor dem Neuverschlüsseln öffnen sich weiterhin mit dem alten Master-Passwort und dem alten Wiederherstellungscode und geben alles preis, was sie enthielten. Erstellen Sie jetzt ein Backup des neu verschlüsselten Tresors und entfernen Sie die alten dort, wo Sie sie aufbewahren.",
  "rekey.done.backup": "Jetzt ein Backup erstellen",
  "rekey.done.backingUp": "Backup wird erstellt…",
  "rekey.done.backedUp": "Backup gespeichert: {file}",
  "rekey.done.openRotation": "Rotationsliste öffnen",
  "rekey.notify.done": "Der Tresor ist neu verschlüsselt. Arbeiten Sie jetzt die Rotationsliste ab.",

  "rekey.banner.text": {
    one: "{count} Passwort von vor dem Neuverschlüsseln muss noch auf seiner Website geändert werden.",
    other: "{count} Passwörter von vor dem Neuverschlüsseln müssen noch auf ihren Websites geändert werden.",
  },
  "rekey.banner.done": "Jeder Eintrag von vor dem Neuverschlüsseln ist abgehakt. Vergessen Sie die Passwörter von vorher.",
  "rekey.banner.open": "Rotationsliste",

  "rotation.title": "Rotationsliste",
  "rotation.lead":
    "Diese Einträge waren mit dem bisherigen Schlüssel lesbar. Für jeden: Passwort im Tresor rotieren (das alte bleibt im Verlauf einen Klick entfernt), auf der Website ändern, dann abhaken.",
  "rotation.since": "Neu verschlüsselt am {date}.",
  "rotation.open": {
    one: "{count} offen",
    other: "{count} offen",
  },
  "rotation.loading": "Wird geladen…",
  "rotation.list": "Offene Einträge",
  "rotation.noUsername": "(kein Benutzername)",
  "rotation.openSite": "Website von {title} öffnen",
  "rotation.state.toRotate": "Zu rotieren",
  "rotation.state.rotated": "Im Tresor rotiert: jetzt auf der Website ändern",
  "rotation.state.source": "Geheimnisse an ihrer Quelle ändern",
  "rotation.state.trashed": "Im Papierkorb",
  "rotation.state.readOnly": "Von einem neueren Hatchlock geschrieben: dort ändern",
  "rotation.rotate": "Rotieren",
  "rotation.rotateLabel": "Passwort von {title} rotieren",
  "rotation.rotated": "Neues Passwort für {title}. Ändern Sie es jetzt auf der Website.",
  "rotation.copy": "Passwort kopieren",
  "rotation.copyLabel": "Passwort von {title} kopieren",
  "rotation.copied": "Passwort von {title} kopiert.",
  "rotation.done": "Auf der Website geändert",
  "rotation.doneLabel": "{title}: auf der Website geändert",
  "rotation.checkedOff": "{title} ist abgehakt.",
  "rotation.unused": "Nicht mehr verwendet",
  "rotation.unusedLabel": "{title} wird nicht mehr verwendet",
  "rotation.unusedConfirm": "«{title}» mit seinen Passwörtern, Feldern und Anhängen endgültig löschen? Das kann nicht rückgängig gemacht werden. Das Löschen ändert das Passwort auf der Website nicht: Besteht das Konto noch, ändern Sie dort das Passwort oder schliessen Sie das Konto.",
  "rotation.unusedYes": "Endgültig löschen",
  "rotation.deleted": "«{title}» wurde gelöscht. Schliessen Sie auch das Konto auf der Website, falls es noch besteht.",
  "rotation.notesHint":
    "Notizen, Karten und andere Einträge: Geheimnisse darin (Sicherheitsantworten, Wiederherstellungscodes anderer Dienste, Schlüssel für Einmalcodes) waren auf die gleiche Weise offengelegt. Ändern Sie sie an ihrer Quelle und haken Sie den Eintrag dann ab.",
  "rotation.empty": "Jeder Eintrag ist abgehakt.",
  "rotation.forget.heading": "Passwörter von vor dem Neuverschlüsseln vergessen",
  "rotation.forget.text":
    "Entfernt die früheren Passwörter jedes Eintrags von vor dem Neuverschlüsseln endgültig. Der Tresor enthält dann nichts mehr, was vom bisherigen Schlüssel abgeleitet ist, ausser ein aktuelles Passwort braucht ihn noch.",
  "rotation.forget.start": "Passwörter von vor dem Neuverschlüsseln vergessen…",
  "rotation.forget.confirm": "Das kann nicht rückgängig gemacht werden. Die früheren Passwörter jetzt entfernen?",
  "rotation.forget.yes": "Endgültig entfernen",
  "rotation.forget.busy": "Wird entfernt…",
  "rotation.forget.done": {
    one: "{count} früheres Passwort entfernt; die Rotationsliste ist abgeschlossen.",
    other: "{count} frühere Passwörter entfernt; die Rotationsliste ist abgeschlossen.",
  },
  "rotation.forget.stillOld": {
    one: "{count} Eintrag verwendet noch ein Passwort von vor dem Neuverschlüsseln.",
    other: "{count} Einträge verwenden noch ein Passwort von vor dem Neuverschlüsseln.",
  },
  "rotation.forget.keysKept": "Der Tresor behält die Schlüssel, die diese Passwörter brauchen.",
  "rotation.closed": "Es gibt keine Rotationsliste (mehr).",
};
