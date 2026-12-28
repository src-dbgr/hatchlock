import type { security as source } from "../en/security";
import type { Translation } from "../types";

export const security: Translation<typeof source> = {
  // Security dialog: titles and actions
  "security.title": "Sicherheit",
  "security.title.removeKeyFile": "Schlüsseldatei entfernen?",
  "security.title.copies": "Kopien des Tresors",
  "security.title.newRecoveryCode": "Neuer Wiederherstellungscode",
  "security.action.addKeyFile": "Schlüsseldatei hinzufügen",
  "security.action.replaceKeyFile": "Schlüsseldatei ersetzen",
  "security.action.removeKeyFile": "Schlüsseldatei entfernen",
  "security.action.changeMaster": "Master-Passwort ändern",
  "security.action.newRecoveryCode": "Neuen Wiederherstellungscode erstellen",
  "security.action.showNewCode": "Neuen Code anzeigen",
  "security.action.protecting": "Wird geschützt…",
  "security.action.useNewKeyFile": "Neue Schlüsseldatei verwenden",
  "security.action.protectVault": "Tresor schützen",

  // Security dialog: re-entry fields and errors
  "security.field.currentMaster": "Aktuelles Master-Passwort",
  "security.field.currentKeyFile": "Aktuelle Schlüsseldatei",
  "security.field.keyFile": "Schlüsseldatei",
  "security.field.keyFileHint": "Die Schlüsseldatei, die dieser Tresor jetzt verwendet (gespeichert als {file}).",
  "security.error.enterCurrentMaster": "Geben Sie Ihr aktuelles Master-Passwort ein.",
  "security.error.wrongMaster": "Das Master-Passwort ist falsch.",

  // Security dialog: results
  "security.changed.default": "Die Änderung ist gespeichert. Ihre Passwörter bleiben gleich.",
  "security.notify.noKeyFile": "Dieser Tresor hat keine Schlüsseldatei (mehr).",
  "security.notify.keyFileReplaced":
    "Schlüsseldatei ersetzt. Die alte Schlüsseldatei öffnet den Tresor nicht mehr. Bewahren Sie eine Sicherung auf!",
  "security.notify.keyFileAdded": "Der Tresor ist jetzt mit der Schlüsseldatei geschützt. Bewahren Sie eine Sicherung auf!",
  "security.notify.keyFileRemoved": "Schlüsseldatei entfernt. Der Tresor ist nur noch durch das Master-Passwort geschützt.",
  "security.notify.recoveryCodeSet":
    "Wiederherstellungscode {sequence} ist eingerichtet und öffnet jetzt diesen Tresor; Ihr bisheriger Code tut das nicht mehr. Hatchlock behält keine Kopie: Bewahren Sie das neue Blatt sicher auf und vernichten Sie das alte.",
  "security.changed.recoveryCodeSet":
    "Wiederherstellungscode {sequence} ist eingerichtet. Kopien des Tresors, die vorher erstellt wurden, lassen sich weiterhin mit dem Master-Passwort ihrer Zeit öffnen (und, falls sie erstellt wurden, nachdem der Tresor einen Wiederherstellungscode hatte, mit dem bisherigen Wiederherstellungscode).",

  // Security dialog: status view
  "security.status.keyFile": "Mit einer Schlüsseldatei geschützt",
  "security.status.masterOnly": "Nur Master-Passwort",
  "security.status.keyFileText": "Zum Öffnen des Tresors sind Ihr Master-Passwort und die Schlüsseldatei nötig.",
  "security.status.masterOnlyText": "Der Tresor ist durch Ihr Master-Passwort und Argon2id geschützt.",
  "security.status.preloaded":
    "Beim Start der App wurde eine Schlüsseldatei geladen. Starten Sie die App nach einer Änderung mit der neuen Schlüsseldatei (oder ohne).",
  "security.status.readOnly":
    "Der Tresor ist schreibgeschützt: Seine Schlüsseldatei und sein Master-Passwort können nicht geändert werden.",
  "security.master.heading": "Master-Passwort",
  "security.master.text": "Ändern Sie es, wenn es jemand anderem bekannt sein könnte. Ihre Passwörter bleiben gleich.",
  "security.recovery.heading": "Wiederherstellungscode",
  "security.recovery.exists":
    "Dieser Tresor hat den Wiederherstellungscode {sequence}. Er ist der Weg zurück, wenn Sie Ihr Master-Passwort vergessen; er wird nie wieder angezeigt.",
  "security.recovery.existsCreated":
    "Dieser Tresor hat den Wiederherstellungscode {sequence}, erstellt am {date}. Er ist der Weg zurück, wenn Sie Ihr Master-Passwort vergessen; er wird nie wieder angezeigt.",
  "security.recovery.none": "Dieser Tresor hat noch keinen Wiederherstellungscode.",
  "security.recovery.renew":
    "Erstellen Sie einen neuen, wenn das Blatt verloren ist oder jemand es gesehen haben könnte. Der aktuelle Code gilt, bis der neue gespeichert ist.",
  "security.about.heading": "Über",
  "security.about.noUpdateCheck": "Die App sucht nicht von sich aus nach Updates.",

  // Security dialog: forms
  "security.add.replaces":
    "Die neue Schlüsseldatei ersetzt die aktuelle; die alte Datei öffnet den Tresor danach nicht mehr.",
  "security.passwordsUnchanged": "Ihre Passwörter ändern sich nicht.",
  "security.recovery.lead":
    "Ein neuer Wiederherstellungscode ersetzt den aktuellen, sobald Sie ihn notiert und bestätigt haben. Bis dahin bleibt der aktuelle Code gültig. Bestätigen Sie mit Ihrem Master-Passwort.",
  "security.remove.warning":
    "Der Tresor ist dann nur noch durch Ihr Master-Passwort geschützt. Eine gestohlene Tresordatei kann durch Erraten des Master-Passworts angegriffen werden.",

  // Browsers dialog
  "security.browsers.title": "Browser",
  "security.browsers.description":
    "Die Hatchlock-Browser-Erweiterung füllt Anmeldungen aus dem Tresor aus, der hier entsperrt ist. Jedes Browserprofil wird einmal in dieser App gekoppelt, für alle Tresore auf diesem Computer.",
  "security.browsers.loading": "Wird geladen…",
  "security.browsers.unavailable": "Die Browser-Verbindung läuft nicht.",
  "security.browsers.hosts.heading": "Browser-Verbindung",
  "security.browsers.hosts.hint":
    "Jeder Browser startet einen kleinen Teil von Hatchlock, um diese App zu erreichen. «Browser einrichten» registriert ihn für die Browser Ihres Benutzerkontos; dafür sind keine Administratorrechte nötig, und es wird verweigert, solange andere die Hatchlock-Installation ändern könnten.",
  "security.browsers.hosts.state.NOT_FOUND": "nicht gefunden",
  "security.browsers.hosts.state.NOT_SET_UP": "nicht eingerichtet",
  "security.browsers.hosts.state.SET_UP": "eingerichtet",
  "security.browsers.hosts.state.DEVELOPMENT": "eingerichtet für die Entwicklungsversion der Erweiterung",
  "security.browsers.hosts.state.OTHER": "eingerichtet für eine andere Kopie von Hatchlock",
  "security.browsers.hosts.none":
    "Für Ihren Benutzer wurde kein unterstützter Browser gefunden (Chrome, Edge, Brave, Chromium, Firefox).",
  "security.browsers.hosts.noticeAdvice":
    "Richten Sie die Browser erneut ein; falls andere einen Pfad ändern könnten, verschieben Sie Hatchlock zuerst an einen privaten Ort.",
  "security.browsers.hosts.setUp": "Browser einrichten",
  "security.browsers.hosts.remove": "Aus Browsern entfernen",
  "security.browsers.vault.heading": "Dieser Tresor",
  "security.browsers.vault.noAccess": "Kein Browser-Zugriff",
  "security.browsers.vault.noAccessHint":
    "Browser erhalten nichts aus «{vault}», egal welche Kopplung anfragt. Verwenden Sie dies für einen Tresor, der nur Einmalcodes oder andere Dinge enthält, die ein Browser nie sehen soll.",
  "security.browsers.pairings.heading": "Gekoppelte Browser",
  // "Connect to Hatchlock" is the label of the extension's own button, which is not translated.
  "security.browsers.pairings.none":
    "Kein Browser ist gekoppelt. Installieren Sie die Hatchlock-Erweiterung und wählen Sie «Connect to Hatchlock»; der einzugebende Code erscheint dann hier.",
  "security.browsers.pairings.dates": "Gekoppelt am {created}, zuletzt verwendet am {lastUsed}",
  "security.browsers.pairings.removeLabel": "{label} ({browser}) entfernen",
  "security.browsers.pairings.removeAll": "Alle Browser-Kopplungen entfernen",
  "security.browsers.pairings.removed":
    "«{label}» ist nicht mehr verbunden. Seine offenen Sitzungen enden bei der nächsten Anfrage.",
  "security.browsers.pairings.removedAll": { one: "{count} Browser-Kopplung entfernt.", other: "{count} Browser-Kopplungen entfernt." },
  "security.browsers.activity.heading": "Browser-Aktivität",
  "security.browsers.activity.none":
    "Noch nichts. An Browser gesendete Passwörter und Codes erscheinen hier, bis die App beendet wird.",
  "security.browsers.activity.line": "{time} · {browser} («{label}») · {what} von «{entry}» auf {host}",
  "security.browsers.activity.what.password": "Passwort",
  "security.browsers.activity.what.totp": "Einmalcode",
  "security.browsers.activity.what.copiedCode": "Einmalcode, kopiert",
  "security.browsers.activity.what.copiedPassword": "Passwort, kopiert",
  "security.browsers.activity.what.copiedUsername": "Benutzername, kopiert",
  "security.browsers.activity.what.card": "Kartendaten",
  "security.browsers.activity.what.identity": "Identitätsdaten",
  "security.browsers.activity.writeLine": "{time} · {browser} («{label}») · {what}: «{entry}» auf {host}",
  "security.browsers.activity.what.saved": "neues Login gespeichert",
  "security.browsers.activity.what.updated": "Passwort aktualisiert",
  "security.browsers.activity.what.unchanged": "Passwort erneut gespeichert, unverändert",
  "security.browsers.activity.what.generated": "neues Login mit erzeugtem Passwort",
  "security.browsers.activity.what.regenerated": "neues Passwort erzeugt",
  "security.browsers.activity.what.picked": "Login in Hatchlock für die Seite gewählt",
  "security.browsers.activity.what.websiteAdded": "Website zum Login hinzugefügt",
  "security.browsers.activity.what.pickCancelled": "Auswahl in der App abgebrochen",
  "security.browsers.activity.what.pickExpired": "Auswahl ohne Wahl geschlossen",
  "security.browsers.activity.what.pickRefused": "Auswahl abgelehnt: Die Seite ahmt eine gespeicherte Website nach",
  "security.browsers.activity.pickLine": "{time} · {browser} («{label}») · {what} auf {host}",

  // Browser requests. The "what" words carry their article (accusative): "möchte {what}", "hat {what} … erhalten".
  "security.request.what.password": "das Passwort",
  "security.request.what.totp": "den Einmalcode",
  "security.request.what.copiedCode": "den Einmalcode (kopiert)",
  "security.request.what.copiedPassword": "das Passwort (kopiert)",
  "security.request.what.copiedUsername": "den Benutzernamen (kopiert)",
  "security.request.what.username": "den Benutzernamen",
  "security.request.what.card": "die Kartendaten",
  "security.request.what.identity": "die Identitätsdaten",
  "security.request.what.secret": "das Geheimnis",
  "security.request.what.saved": "neues Login gespeichert",
  "security.request.what.updated": "Passwort aktualisiert",
  "security.request.what.unchanged": "Passwort erneut gespeichert, unverändert",
  "security.request.what.generated": "neues Login mit erzeugtem Passwort",
  "security.request.what.regenerated": "neues Passwort erzeugt",
  "security.request.what.websiteAdded": "Website zum Login hinzugefügt",
  "security.notices.writeLine": "{time} {browser} («{label}»): {what}, «{entry}» auf {host}",
  "security.request.writeScope": "Der Browser {who} möchte Logins in Ihrem Tresor speichern. Bisher darf er sie nur lesen.",
  "security.request.writeScopeHint":
    "Wenn Sie es erlauben, kann diese Erweiterung Logins anlegen und die gespeicherten Passwörter der Websites ersetzen, die sie nennt, für alle Tresore auf diesem Computer, jeweils auf einen Klick in der Erweiterung und innerhalb der Grenzen unter «Browser». Dort können Sie es wieder ausschalten.",
  "security.request.writeSaveCreate": "Der Browser {who} möchte ein neues Login für {host} speichern.",
  "security.request.writeGenerateCreate": "Der Browser {who} möchte für {host} ein Login mit erzeugtem Passwort anlegen.",
  "security.request.writeSaveUpdate": "Der Browser {who} möchte das Passwort von «{entry}» auf {host} ersetzen.",
  "security.request.writeGenerateUpdate": "Der Browser {who} möchte das Passwort von «{entry}» auf {host} durch ein erzeugtes ersetzen.",
  "security.request.writeLimitEntry": "Er hat das Passwort dieses Logins heute schon ersetzt; jedes weitere Ersetzen braucht Ihren Klick hier.",
  "security.request.writeLimitHistory": "«{entry}» bewahrt schon 5 frühere Passwörter auf; das Ersetzen seines Passworts verwirft das älteste.",
  "security.request.allowWrite": "Speichern von Logins erlauben",
  "security.request.writeLimitUnlock": "Er hat seit dem Entsperren 10 Logins gespeichert; jedes weitere braucht Ihren Klick hier.",
  "security.request.writeLimitDaily": "Er hat sein Tageslimit erreicht (30 gespeicherte Logins oder 60 Passwörter); jedes weitere braucht Ihren Klick hier.",
  "security.browsers.pairings.write": "Darf Logins speichern",
  "security.browsers.pairings.identities": "Darf Identitäten ausfüllen",
  "security.browsers.pairings.identitiesLabel": "{label} ({browser}) darf Identitäten ausfüllen",
  "security.browsers.pairings.writeLabel": "{label} ({browser}) darf Logins speichern",
  "security.browsers.pairings.writeHint":
    "Ein Browser, der Logins speichern darf, kann auf Ihren Klick in der Erweiterung Logins anlegen und Passwörter der angezeigten Website ersetzen; jedes Speichern erscheint unter «Browser-Aktivität».",
  "security.pairing.heading": "Ein Browser möchte sich verbinden",
  "security.pairing.text":
    "{browser} («{label}») möchte sich {scope} verbinden, die während der Anfrage entsperrt sind. Erweiterung {caller}.",
  "security.pairing.scope": "mit allen Tresoren auf diesem Computer",
  "security.pairing.typeCode": "Geben Sie diesen Code in die Browser-Erweiterung ein:",
  "security.pairing.codeLabel": "Code {digits}",
  "security.pairing.noAccess":
    "Für diesen Tresor ist «Kein Browser-Zugriff» eingeschaltet: Der Browser erhält nichts aus ihm.",
  "security.pairing.expires": "Nur wenn Sie dies selbst in Ihrem Browser gestartet haben. Der Code läuft um {time} ab.",
  "security.request.label": "Browser-Anfrage",
  "security.request.who": "{browser} («{label}»)",
  "security.request.lookups": "Der Browser {who} hat seit dem Entsperren des Tresors 200 Websites abgefragt.",
  "security.request.reprompt":
    "Der Browser {who} fragt nach «{entry}» auf {host}. Dieser Eintrag verlangt zuerst Ihr Master-Passwort.",
  "security.request.secret": "Der Browser {who} möchte {what} von «{entry}» auf {host}.",
  "security.request.cardEach": "Jede Karte, die der Browser ausfüllt, braucht Ihren Klick hier; er nennt die Karte und die Seite.",
  "security.request.identityScope": "Der Browser {who} möchte Namen, Adressen und weitere Angaben Ihrer Identitäten in Webformulare ausfüllen.",
  "security.request.identityScopeHint":
    "Wenn Sie es erlauben, kann diese Erweiterung auf Ihren Klick in der Erweiterung Identitäten ausfüllen, für alle Tresore auf diesem Computer, innerhalb der Grenzen unter «Browser». Dort können Sie es wieder ausschalten.",
  "security.request.allowIdentities": "Ausfüllen von Identitäten erlauben",
  "security.request.limitDaily":
    "Er hat heute 60 Passwörter und Codes erhalten; für jedes weitere ist hier Ihr Klick nötig.",
  "security.request.limitUnlock":
    "Er hat seit dem Entsperren 20 Passwörter und Codes erhalten; für jedes weitere ist hier Ihr Klick nötig.",
  "security.request.tooEarly": "Sehen Sie sich die Anfrage eine Sekunde lang an, bevor Sie sie erlauben.",
  "security.request.enterMaster": "Master-Passwort eingeben…",
  "security.request.allowLater": "Nach einer Sekunde verfügbar",
  "security.request.allowLookups": "200 weitere Abfragen erlauben",
  "security.request.allowOnce": "Einmal erlauben",
  "security.request.refuse": "Ablehnen",
  "security.request.removePairing": "Kopplung entfernen",
  "security.request.pairingRemoved": "Die Kopplung wurde entfernt.",
  "security.request.allowedOnce":
    "Einmal erlaubt. Füllen Sie die Anmeldung innerhalb von zwei Minuten erneut im Browser aus.",
  "security.pick.title": "Login für den Browser wählen",
  "security.healthFocus.later": "Ein Browser möchte die Passwortprüfung für {title} zeigen. Öffnen Sie «Passwörter prüfen», wenn Sie hier fertig sind.",
  "security.pick.description": "{who} hat für diese Seite kein Login und bittet Sie, hier eines zu wählen: {origin}",
  "security.pick.http": "Diese Seite ist nicht verschlüsselt (http). Wählen Sie nur ein Login, wenn Sie diese Adresse erwarten.",
  "security.pick.lookalike":
    "Diese Seite ähnelt {site}, wofür Sie ein Login gespeichert haben. Prüfen Sie die Adresse, bevor Sie wählen.",
  "security.pick.search": "Logins durchsuchen",
  "security.pick.logins": "Logins",
  "security.pick.loading": "Die Logins werden geladen…",
  "security.pick.none": "Kein Login passt zur Suche.",
  "security.pick.noTitle": "(ohne Titel)",
  "security.pick.more": {
    one: "{count} weiteres Login: Grenzen Sie die Suche ein, um es zu sehen.",
    other: "{count} weitere Logins: Grenzen Sie die Suche ein, um sie zu sehen.",
  },
  "security.pick.addWebsite": "Diese Website zum Eintrag hinzufügen",
  "security.pick.addWebsiteHint":
    "{origin} wird zu den Websites des Logins hinzugefügt, damit der Browser das Login nächstes Mal selbst findet.",
  "security.pick.addWebsiteReadOnly": "Dieser Tresor ist schreibgeschützt: Die Website kann nicht hinzugefügt werden.",
  "security.pick.once":
    "Nur das gewählte Login geht an diesen Browser, für diese Seite, für ein Ausfüllen innerhalb von fünf Minuten. «Abbrechen» sendet nichts.",
  "security.pick.sites": "Gespeicherte Websites von «{entry}»: {sites}",
  "security.pick.noSites": "«{entry}» hat keine gespeicherte Website.",
  "security.pick.otherSite": "Diese Seite ist keine der gespeicherten Websites dieses Logins. Fügen Sie sie nur hinzu, wenn Sie sicher sind, dass diese Website zu «{entry}» gehört.",
  "security.pick.otherSiteConfirm": "Ja, {host} gehört zu «{entry}»",
  "security.pick.use": "Dieses Login verwenden",
  "security.pick.done":
    "«{entry}» kann jetzt auf {host} ausgefüllt werden: Öffnen Sie Hatchlock im Browser auf dieser Seite erneut.",
  "security.pick.gone": "Die Anfrage des Browsers ist nicht mehr offen.",
  "security.grant.title": "Diese Anmeldung im Browser erlauben?",
  "security.grant.description":
    "«{entry}» auf {host} für {browser} («{label}»): einmal ausfüllen, innerhalb von zwei Minuten. Andere Einträge und andere Websites bleiben für den Browser verschlossen.",
  "security.grant.master": "Master-Passwort",
  "security.grant.enterMaster": "Geben Sie Ihr Master-Passwort ein.",
  "security.grant.checking": "Wird geprüft…",
  "security.notices.heading": "An Browser gesendet",
  "security.notices.line": "{time} {browser} («{label}») hat {what} von «{entry}» auf {host} erhalten",
  "security.notices.seenLabel": "Gesehen: {entry} auf {host}",
  "security.notices.seen": "Gesehen",
  "security.notices.allSeen": "Alle gesehen",

  // ---- Geräte (Geräte-Zugänge der nativen Apps) ----
  "security.devices.heading": "Geräte",
  "security.devices.text": "Macs und iPhones, die diesen Tresor mit Touch ID oder Face ID öffnen. Sie werden in der nativen Hatchlock-App hinzugefügt; diese App zeigt und entfernt sie nur.",
  "security.devices.loading": "Geräte werden geladen…",
  "security.devices.loadFailed": "Die Geräte konnten nicht geladen werden.",
  "security.devices.unnamed": "{platform} ohne Namen",
  "security.devices.protection.biometry": "Touch ID oder Face ID",
  "security.devices.protection.passcode": "Gerätepasswort",
  "security.devices.protection.unknown": "Schutz unbekannt",
  "security.devices.modelUnknown": "Modell unbekannt",
  "security.devices.added": "hinzugefügt am {date}",
  "security.devices.id": "ID {id}",
  "security.devices.passcodeWarning": "Wer das Anmeldepasswort von {label} kennt und diesen Mac hat, kann diesen Tresor öffnen.",
  "security.devices.newer": { one: "{count} Zugang zu diesem Tresor wurde von einer neueren Hatchlock-Version hinzugefügt; er bleibt unverändert.", other: "{count} Zugänge zu diesem Tresor wurden von einer neueren Hatchlock-Version hinzugefügt; sie bleiben unverändert." },
  "security.devices.removeLabel": "{label} entfernen",
  "security.title.removeDevice": "Gerät entfernen?",
  "security.title.deviceRemoved": "Gerät entfernt",
  "security.device.lead": "{label} ({details}) entfernen?",
  "security.device.warning": "Dieses Gerät kann den aktuellen Tresor nicht mehr entsperren. Kopien des Tresors, die vor jetzt entstanden sind, lassen sich mit diesem Gerät weiterhin öffnen. Wenn das Gerät in fremden Händen sein könnte, verschlüsseln Sie den Tresor zusätzlich neu.",
  "security.action.removeDevice": "Gerät entfernen",
  "security.action.removingDevice": "Wird entfernt…",
  "security.device.removed": "{label} kann diesen Tresor nicht mehr entsperren, auch keine Kopie, die ab jetzt entsteht.",
  "security.device.rekeyAdvice": "Wenn das Gerät in fremden Händen sein könnte (bei jemandem, der seine Touch ID oder Face ID bestehen kann oder sein Passwort kennt), verschlüsseln Sie den Tresor jetzt neu: Frühere Kopien öffnen sich weiterhin damit, und ein verlorenes iPhone enthält meist eine. Wurde das Gerät gelöscht, genügt das Entfernen.",
  "security.action.rekeyNow": "Tresor neu verschlüsseln…",
  "security.notify.deviceRemoved": "{label} entfernt.",
};
