import type { sync as en } from "../en/sync";
import type { Translation } from "../types";

export const sync: Translation<typeof en> = {
  "sync.title": "Synchronisation",
  "sync.header": "Sync",
  "sync.button.synced": "Synchronisation: aktuell",
  "sync.button.syncing": "Synchronisation: läuft",
  "sync.button.paused": "Synchronisation: angehalten",
  "sync.button.off": "Synchronisation: nicht eingerichtet",
  "sync.loading": "Wird geladen …",

  "sync.setUp.lead":
    "Hatchlock kann diesen Tresor auf mehreren Computern gleich halten: über einen Ordner, den Ihr Synchronisationsdienst (zum Beispiel Dropbox, iCloud Drive oder Syncthing) oder ein Netzlaufwerk auf die anderen bringt. Hatchlock selbst verbindet sich nie mit dem Internet.",
  "sync.setUp.security":
    "Der Ordner enthält dann vollständige verschlüsselte Kopien dieses Tresors, und Ihr Synchronisationsdienst behält vielleicht alte davon. Sie lassen sich mit dem Master-Passwort ihrer Zeit öffnen. Wer den Ordner lesen kann, kann es also zu erraten versuchen. Verwenden Sie ein langes, oder fügen Sie eine Schlüsseldatei hinzu, die nicht in diesem Ordner liegt.",
  "sync.setUp.vaultCopied":
    "Die Tresordatei selbst liegt offenbar in einem Ordner, der auf andere Computer kopiert wird ({service}). Ändern zwei Computer dieselbe Datei, können Änderungen verloren gehen. Verschieben Sie den Tresor aus diesem Ordner; nur der Synchronisationsordner gehört dorthin.",
  "sync.service.ICLOUD": "iCloud",
  "sync.service.DROPBOX": "Dropbox",
  "sync.service.ONEDRIVE": "OneDrive",
  "sync.service.SYNCTHING": "Syncthing",
  "sync.service.CLOUD_STORAGE": "Cloud-Speicher",
  "sync.service.NETWORK": "Netzlaufwerk",
  "sync.setUp.folder": "Synchronisationsordner",
  "sync.setUp.folderHint": "Der vollständige Pfad eines bestehenden Ordners auf diesem Computer, z. B. /home/ich/Dropbox oder C:\\Users\\ich\\Dropbox.",
  "sync.setUp.folderMissing": "Geben Sie den Synchronisationsordner ein.",
  "sync.setUp.exchange": "Name des Tresorordners darin",
  "sync.setUp.exchangeHint": "Hatchlock legt diesen Ordner an. Alle Computer verwenden denselben.",
  "sync.setUp.label": "Name dieses Computers",
  "sync.setUp.labelHint": "Ihre anderen Computer zeigen ihn an, z. B. «MacBook».",
  "sync.setUp.labelMissing": "Geben Sie einen Namen für diesen Computer ein.",
  "sync.setUp.submit": "Synchronisation starten",
  "sync.setUp.running": "Der Ordner wird geprüft …",
  "sync.setUp.done": "Dieser Computer synchronisiert den Tresor jetzt.",

  "sync.status.synced": "Aktuell",
  "sync.status.syncing": "Wird synchronisiert …",
  "sync.status.paused": "Angehalten",
  "sync.status.complete": "Zuletzt synchronisiert: {time}.",
  "sync.status.waiting": "Eine Änderung von hier ist noch nicht im Ordner.",
  "sync.status.now": "Jetzt synchronisieren",
  "sync.status.nowDone": "Synchronisation gestartet.",
  "sync.status.folder": "Ordner",
  "sync.status.devices": "Computer",
  "sync.status.self": "dieser Computer",
  "sync.status.added": "seit {date}",
  "sync.status.nameless": "Ein Computer ohne Namen",
  "sync.status.unnamed": "Computer ohne Namen ({id})",
  "sync.problem.NO_FOLDER":
    "Der Synchronisationsordner lässt sich nicht öffnen. Prüfen Sie, ob das Laufwerk verbunden ist und Ihr Synchronisationsdienst läuft.",
  "sync.problem.REMOVED":
    "Dieser Computer wurde auf einem anderen Computer aus der Synchronisation entfernt. Beenden Sie die Synchronisation hier, oder richten Sie sie neu ein.",
  "sync.problem.LEAVING":
    "Das Beenden der Synchronisation ist nicht abgeschlossen. Versuchen Sie es nochmals, oder beenden Sie, ohne es den anderen Computern zu melden.",
  "sync.problem.SPLIT":
    "Ein anderer Computer synchronisiert, als wäre er dieser, vermutlich mit einer Kopie der Dateien dieses Computers. Beenden Sie die Synchronisation hier, und richten Sie sie dann neu ein.",
  "sync.problem.OWN_FILE_UNREAD":
    "Die eigene Datei dieses Computers im Ordner lässt sich noch nicht lesen. Warten Sie, bis Ihr Synchronisationsdienst fertig ist.",
  "sync.problem.NO_MEMORY": "Hatchlock hat zu wenig freien Speicher. Beenden Sie es, und starten Sie es neu.",
  "sync.problem.VAULT_REFUSED": "Der Tresor lässt sich so nicht synchronisieren: Er überschreitet eine Grenze oder ist beschädigt.",
  "sync.problem.REGISTRY": "Der Tresor hat keinen Platz für einen weiteren Computer, oder seine Synchronisationsdaten sind beschädigt.",
  "sync.problem.TOO_LARGE": "Der Tresor ist zu gross für die Synchronisation. Entfernen Sie grosse Anhänge.",
  "sync.problem.CANNOT_PUBLISH":
    "Hatchlock kann nicht in den Synchronisationsordner schreiben. Prüfen Sie den freien Platz und Ihre Berechtigungen.",
  "sync.problem.LOCAL_FILES":
    "Hatchlock kann seine eigenen Dateien auf diesem Computer nicht lesen oder schreiben. Prüfen Sie den freien Platz und Ihre Berechtigungen.",
  "sync.problem.READ_ONLY": "Der Tresor ist hier schreibgeschützt, darum wird nichts synchronisiert.",
  "sync.problem.UNEXPECTED": "Ein unerwarteter Fehler hat die Synchronisation angehalten. Hatchlock versucht es von selbst wieder.",

  "sync.leave.open": "Hier beenden …",
  "sync.leave.title": "Synchronisation auf diesem Computer beenden?",
  "sync.leave.text":
    "Der Tresor bleibt auf diesem Computer, und die anderen synchronisieren weiter. Spätere Änderungen von hier bleiben nur hier.",
  "sync.leave.held": {
    one: "Eine Änderung einer Entsperrmethode von einem anderen Computer wartet noch auf Sie. Sie verfällt.",
    other: "{count} Änderungen von Entsperrmethoden von anderen Computern warten noch auf Sie. Sie verfallen.",
  },
  "sync.leave.confirm": "Synchronisation beenden",
  "sync.leave.done": "Dieser Computer synchronisiert den Tresor nicht mehr.",
  "sync.leave.running": "Hatchlock bringt noch Ihre letzten Änderungen in den Ordner und beendet dann.",
  "sync.leave.failed":
    "Die letzten Änderungen konnten nicht in den Ordner gebracht werden, darum synchronisiert dieser Computer weiterhin. Versuchen Sie es später nochmals, oder beenden Sie sofort: Dann fehlen den anderen Computern vielleicht die letzten Änderungen von hier, und sie zeigen diesen Computer weiterhin an.",
  "sync.leave.anyway": "Sofort beenden",

  "sync.held.banner": {
    one: "Eine Entsperrmethode dieses Tresors wurde auf einem anderen Computer geändert.",
    other: "{count} Entsperrmethoden dieses Tresors wurden auf einem anderen Computer geändert.",
  },
  "sync.held.review": "Prüfen",
  "sync.held.heading": "Auf einem anderen Computer geändert",
  "sync.held.lead":
    "Diese Änderungen bestimmen, wer den Tresor öffnen kann. Darum gelten sie hier erst, wenn Sie sagen, dass sie von Ihnen sind.",
  "sync.held.from": "{device}, {time}",
  "sync.held.fromUnknown": "von einem unbekannten Computer",
  "sync.held.addedMaster": "Neues Master-Passwort",
  "sync.held.addedRecovery": "Neuer Wiederherstellungscode",
  "sync.held.addedPasskey": "Passkey hinzugefügt: {name}",
  "sync.held.addedDevice": "Gerät hinzugefügt: {name}",
  "sync.held.addedUnknown": "Neue Entsperrmethode, die diese Version nicht kennt",
  "sync.held.removedMaster": "Master-Passwort entfernt",
  "sync.held.removedRecovery": "Wiederherstellungscode entfernt",
  "sync.held.removedPasskey": "Passkey entfernt: {name}",
  "sync.held.removedDevice": "Gerät entfernt: {name}",
  "sync.held.removedUnknown": "Entsperrmethode entfernt, die diese Version nicht kennt",
  "sync.held.unnamed": "ohne Namen",
  "sync.held.decide": "Entscheiden …",
  "sync.held.decideLabel": "Entscheiden: {change}",
  "sync.held.notPossible":
    "Das lässt sich auf diesem Computer nicht übernehmen. Eine neuere Version kann es vielleicht, oder ändern Sie es hier selbst unter «Sicherheit».",
  "sync.held.title": "Waren Sie das?",
  "sync.held.notYou":
    "Nicht von Ihnen? Dann übernehmen Sie nichts: Jemand anderes kann eine Kopie dieses Tresors öffnen. Beenden Sie die Synchronisation auf allen Computern, und wählen Sie dann unter «Sicherheit» «Ist etwas bekannt geworden?».",
  "sync.held.masterText":
    "Geben Sie das neue Master-Passwort ein, um es auch hier zu verwenden. Danach öffnet das bisherige den Tresor auf diesem Computer nicht mehr.",
  "sync.held.newMaster": "Neues Master-Passwort",
  "sync.held.newKeyFile": "Die Schlüsseldatei dazu",
  "sync.held.newKeyFileHint": "Die Schlüsseldatei, die zum neuen Master-Passwort gehört.",
  "sync.held.enterNew": "Geben Sie das neue Master-Passwort ein.",
  "sync.held.wrongNew": "Das ist nicht das neue Master-Passwort vom anderen Computer.",
  "sync.held.dropsKeyFile":
    "Das neue Master-Passwort kommt ohne Schlüsseldatei aus. Übernehmen Sie es, lässt sich dieser Tresor auf diesem Computer ohne seine Schlüsseldatei öffnen.",
  "sync.held.conflict.master": "Das Master-Passwort wurde auch auf diesem Computer geändert. Wählen Sie, welches bleibt.",
  "sync.held.conflict.recovery":
    "Auch auf diesem Computer wurde ein neuer Wiederherstellungscode erstellt. Wählen Sie, welcher bleibt: Nur dessen Blatt gilt danach noch.",
  "sync.held.recoveryText":
    "Der Wiederherstellungscode vom anderen Computer ersetzt dann den von diesem Computer. Vernichten Sie das alte Blatt.",
  "sync.held.addedText": "Damit lässt sich der Tresor dann auch auf diesem Computer öffnen.",
  "sync.held.removedText": "Damit lässt sich der Tresor dann auf diesem Computer nicht mehr öffnen.",
  "sync.held.take": "Ja, übernehmen",
  "sync.held.takeOther": "Vom anderen Computer übernehmen",
  "sync.held.keep": "Von diesem Computer behalten",
  "sync.held.taken": "Die Änderung gilt jetzt auch auf diesem Computer.",
  "sync.held.kept": "Auf diesem Computer bleibt es, wie es ist.",
  "sync.held.currentMaster": "Master-Passwort auf diesem Computer",

  "sync.join.menu": "Synchronisierten Tresor hinzufügen …",
  "sync.join.title": "Synchronisierten Tresor hinzufügen",
  "sync.join.lead":
    "Ein anderer Computer synchronisiert bereits einen Tresor über einen Ordner? Hatchlock legt hier eine Kopie davon an und hält beide danach gleich.",
  "sync.join.folder": "Ordner des Tresors",
  "sync.join.folderHint": "Der vollständige Pfad des Tresorordners im Synchronisationsordner, z. B. /home/ich/Dropbox/familie.",
  "sync.join.folderMissing": "Geben Sie den Ordner des Tresors ein.",
  "sync.join.name": "Name des Tresors auf diesem Computer",
  "sync.join.master": "Master-Passwort dieses Tresors",
  "sync.join.masterMissing": "Geben Sie das Master-Passwort ein.",
  "sync.join.keyFile": "Schlüsseldatei (nur wenn dieser Tresor eine hat)",
  "sync.join.keyFileHint": "Die Schlüsseldatei, die der Tresor auf dem anderen Computer verwendet.",
  "sync.join.file": "Datei (nur wenn Sie eine bestimmte wählen wollen)",
  "sync.join.fileHint": "Der Name einer Datei im Ordner des Tresors; er endet mit .hlsync.",
  "sync.join.submit": "Tresor hinzufügen",
  "sync.join.running": "Der Ordner wird gelesen und der Tresor geöffnet. Das kann eine Weile dauern.",
  "sync.join.cancel": "Abbrechen und sperren",
  "sync.join.cancelHint": "Falls der Ordner nicht antwortet: Das beendet den Vorgang und sperrt Hatchlock.",
  "sync.join.ended": "Hatchlock wurde gesperrt oder ein anderer Tresor geöffnet. Der Tresor wurde darum nicht hinzugefügt.",
  "sync.join.done": "Der Tresor wurde hinzugefügt, wie ihn {device} am {time} hatte. Neuere Änderungen folgen von selbst.",
  "sync.join.doneRemoved":
    "Eine andere Datei sagt, dass dieser Computer aus der Synchronisation entfernt wurde. Prüfen Sie, ob der Tresor aktuell ist.",
  "sync.join.choice.lead":
    "Der Ordner enthält vielleicht mehr als einen Stand des Tresors. Es wurde noch nichts hinzugefügt. Hier steht, was die Dateien über sich selbst sagen.",
  "sync.join.choice.legend": "Mit welchem wollen Sie weiterfahren?",
  "sync.join.choice.option": "{device}, {time}",
  "sync.join.choice.keyFile": "mit Schlüsseldatei",
  "sync.join.choice.recovery": "Wiederherstellungscode {sequence}",
  "sync.join.choice.passkeys": { one: "{count} Passkey", other: "{count} Passkeys" },
  "sync.join.choice.devices": { one: "{count} Gerät", other: "{count} Geräte" },
  "sync.join.choice.replaces":
    "Sagt, dass er einen anderen Stand in diesem Ordner mit einem neuen Schlüssel ersetzt hat (nach «Ist etwas bekannt geworden?»).",
  "sync.join.choice.otherVault": "Ist ein anderer Tresor als ein anderer Stand in diesem Ordner.",
  "sync.join.choice.removed": "Dieser Computer wurde seither aus der Synchronisation entfernt.",
  "sync.join.choice.unopened": {
    one: "{count} weiterer Stand lässt sich mit diesem Master-Passwort nicht öffnen. Haben Sie das Passwort anderswo geändert, gehen Sie zurück und geben Sie das neue ein.",
    other: "{count} weitere Stände lassen sich mit diesem Master-Passwort nicht öffnen. Haben Sie das Passwort anderswo geändert, gehen Sie zurück und geben Sie das neue ein.",
  },
  "sync.join.choice.unread": {
    one: "{count} Datei liess sich nicht lesen: noch nicht heruntergeladen oder beschädigt. Sie enthält vielleicht einen neueren Stand.",
    other: "{count} Dateien liessen sich nicht lesen: noch nicht heruntergeladen oder beschädigt. Sie enthalten vielleicht einen neueren Stand.",
  },
  "sync.join.choice.tooMany": "Der Ordner enthält mehr Dateien, als Hatchlock angesehen hat.",
  "sync.join.choice.missing": "Wählen Sie einen Stand.",
  "sync.join.choice.submit": "Mit diesem weiterfahren",

  "sync.unlock.waiting": "Das Master-Passwort wurde auf einem anderen Computer geändert. Sie können hier schon das neue eingeben.",
  "sync.unlock.waitingKeyFile":
    "Das Master-Passwort wurde auf einem anderen Computer geändert. Sie können hier schon das neue eingeben, mit seiner Schlüsseldatei.",
  "sync.unlock.takenOver": "Das neue Master-Passwort vom anderen Computer gilt jetzt auch hier.",
  "sync.unlock.waits":
    "Sie haben mit dem neuen Master-Passwort eines anderen Computers entsperrt. Bis Sie es übernehmen, fragt Hatchlock beim Bestätigen noch nach dem bisherigen.",
};
