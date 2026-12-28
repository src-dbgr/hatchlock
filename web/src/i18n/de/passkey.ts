import type { passkey as source } from "../en/passkey";
import type { Translation } from "../types";

export const passkey: Translation<typeof source> = {
  // What a passkey is asked for and what can go wrong
  "passkey.error.cancelled":
    "Der Passkey wurde nicht bestätigt. Versuchen Sie es nochmals; hat dieses Gerät keinen Passkey für diesen Tresor, nehmen Sie einen anderen Weg.",
  "passkey.error.exists": "Dieses Gerät oder dieser Sicherheitsschlüssel hat schon einen Passkey für diesen Tresor.",
  "passkey.error.failed": "Der Browser konnte den Passkey nicht verwenden. Versuchen Sie es nochmals oder nehmen Sie einen anderen Weg.",
  "passkey.error.inconsistent":
    "Dieser Passkey liefert unterschiedliche Ergebnisse und kann den Tresor darum nicht schützen; nehmen Sie einen anderen. Nichts wurde hinzugefügt.",
  "passkey.error.noPrf":
    "Dieser Passkey-Anbieter unterstützt das Entsperren nicht (ihm fehlt die PRF-Erweiterung). Nehmen Sie einen anderen, etwa den Ihres Geräts oder einen Sicherheitsschlüssel.",
  "passkey.error.unsupported":
    "Dieser Browser oder dieses Gerät kann hier keine Passkeys verwenden. Nehmen Sie einen anderen Browser oder einen anderen Weg.",
  "passkey.unnamed": "Passkey ohne Namen",

  // Unlock screen
  "passkey.unlock.submit": "Mit Passkey entsperren",
  "passkey.unlock.waiting": "Warten auf Ihren Passkey …",
  "passkey.unlock.leadBoth": "Verwenden Sie Ihren Passkey oder Ihr Master-Passwort, um fortzufahren.",
  "passkey.unlock.lead": "Verwenden Sie Ihren Passkey, um fortzufahren. Dieser Tresor hat kein Master-Passwort.",
  "passkey.unlock.or": "oder",
  "passkey.unlock.notWorking": "Passkey funktioniert nicht? Wiederherstellungscode verwenden",

  // Re-entry
  "passkey.reEntry.legend": "Bestätigen mit",
  "passkey.reEntry.passkey": "Passkey",
  "passkey.reEntry.master": "Master-Passwort",
  "passkey.reEntry.hint":
    "Ihr Browser fragt als Nächstes nach dem Passkey. Viele Geräte nehmen statt Fingerabdruck oder Gesicht auch ihr Passwort oder ihre PIN an: Wer sie kennt, kann das hier ebenfalls bestätigen.",
  "passkey.reEntry.title": "Bestätigen Sie, dass Sie es sind",
  "passkey.reEntry.waiting": "Wird bestätigt …",
  "passkey.reEntry.reprompt":
    "Bei diesem Eintrag bestätigen Sie zuerst, dass Sie es sind, bevor Passwörter, verborgene Werte und Einmalcodes angezeigt oder kopiert werden. Danach bleiben solche Einträge zwei Minuten offen oder bis der Tresor gesperrt wird.",

  // Import of a token into a vault without a master passphrase
  "passkey.token.label": "Passwort des Tokens",
  "passkey.token.repeat": "Passwort des Tokens wiederholen",
  "passkey.token.mismatch": "Die beiden Passwörter sind verschieden.",
  "passkey.token.description":
    "Dieses Token wurde ausserhalb dieses Tresors erstellt. Geben Sie das Master-Passwort, mit dem es erstellt wurde, zweimal ein: Dieser Tresor hat kein Master-Passwort zum Vergleichen, und ein Tippfehler ergäbe falsche Passwörter.",

  // Security dialog: what opens the vault
  "passkey.status.title": "Mit Passkeys geöffnet",
  "passkey.status.text": "Dieser Tresor hat kein Master-Passwort. Ihre Passkeys öffnen ihn, und der Wiederherstellungscode bringt Sie zurück.",
  "passkey.status.eitherTitle": "Master-Passwort oder Passkey",
  "passkey.status.eitherText": "Ihr Master-Passwort oder einer Ihrer Passkeys öffnet diesen Tresor: Er ist so sicher wie der schwächere der beiden Wege.",
  "passkey.status.keyFileTitle": "Master-Passwort mit Schlüsseldatei oder Passkey",
  "passkey.status.keyFileText": "Ihr Master-Passwort zusammen mit der Schlüsseldatei oder einer Ihrer Passkeys allein öffnet diesen Tresor.",
  "passkey.recovery.exists":
    "Dieser Tresor hat den Wiederherstellungscode {sequence}. Er ist der Weg zurück, wenn Ihre Passkeys nicht mehr funktionieren; er wird nie wieder angezeigt.",
  "passkey.list.heading": "Passkeys",
  "passkey.list.text":
    "Entsperren Sie mit Fingerabdruck, Gesicht, PIN oder Sicherheitsschlüssel, statt das Master-Passwort zu tippen. Fügen Sie für jedes Gerät einen hinzu: Ein Passkey kann auf einem anderen Gerät ein anderes Ergebnis liefern, auch wenn er synchronisiert ist.",
  "passkey.list.none": "Dieser Tresor hat noch keinen Passkey.",
  "passkey.list.added": "hinzugefügt am {date}",
  "passkey.list.unsupported": "Dieser Browser kann hier keine Passkeys hinzufügen oder verwenden.",
  "passkey.action.add": "Passkey hinzufügen",
  "passkey.action.test": "Testen",
  "passkey.action.testLabel": "{label} testen",
  "passkey.action.removeLabel": "{label} entfernen",
  "passkey.notify.tested": "{label} öffnet diesen Tresor.",
  "passkey.notify.added": "{label} öffnet jetzt diesen Tresor.",
  "passkey.notify.removed": "{label} kann diesen Tresor nicht mehr öffnen.",

  // Security dialog: adding one
  "passkey.add.title": "Passkey hinzufügen",
  "passkey.add.lead":
    "Wer dieses Gerät oder diesen Sicherheitsschlüssel verwenden kann, mit Fingerabdruck, Gesicht, PIN oder Gerätepasswort, und Ihre Tresordatei hat, kann den Tresor dann öffnen.",
  "passkey.add.name": "Name des Passkeys",
  "passkey.add.namePlaceholder": "MacBook Touch ID",
  "passkey.add.nameHint": "Damit Sie das Gerät oder den Sicherheitsschlüssel später wiedererkennen.",
  "passkey.add.next": "Weiter",
  "passkey.add.checking": "Wird geprüft …",
  "passkey.create.lead":
    "Ihr Browser fragt nun zweimal: einmal, um den Passkey zu erstellen, und einmal, um zu bestätigen, dass er diesen Tresor öffnet. Als Website zeigt er vielleicht «localhost» an: Das ist Hatchlock auf diesem Computer.",
  "passkey.create.submit": "Passkey erstellen",
  "passkey.create.confirmLead": "Der Passkey wurde erstellt. Bestätigen Sie ihn noch einmal, damit Hatchlock weiss, dass er diesen Tresor öffnet.",
  "passkey.create.confirm": "Neuen Passkey bestätigen",
  "passkey.create.waiting": "Folgen Sie den Schritten in Ihrem Browser …",
  "passkey.create.leftover":
    "Hat der Browser einen Passkey erstellt, löschen Sie ihn in den Passwörtern Ihres Geräts oder auf dem Sicherheitsschlüssel: Er öffnet nichts.",

  // Security dialog: removing one
  "passkey.remove.title": "Passkey entfernen?",
  "passkey.remove.lead": "{label} öffnet diesen Tresor danach nicht mehr.",
  "passkey.remove.warning":
    "Kopien des Tresors von vorher lassen sich weiterhin damit öffnen. Könnte das Gerät oder der Sicherheitsschlüssel in fremden Händen sein, verschlüsseln Sie den Tresor auch neu.",
  "passkey.remove.submit": "Passkey entfernen",
  "passkey.remove.removing": "Wird entfernt …",
  "passkey.removed.title": "Passkey entfernt",
  "passkey.removed.text":
    "{label} öffnet diesen Tresor nicht mehr. Der Passkey selbst ist noch auf Ihrem Gerät oder Sicherheitsschlüssel; löschen Sie ihn dort. Er ist unter «localhost» aufgeführt.",
  "passkey.removed.rekeyAdvice":
    "Könnte jemand anderes das Gerät haben und entsperren und auch eine Kopie Ihrer Tresordatei besitzen? Dann verschlüsseln Sie den Tresor auch neu.",

  // Security dialog: the vault's master passphrase
  "passkey.master.none": "Dieser Tresor hat kein Master-Passwort. Die Befehlszeile (hatch) braucht eines.",
  "passkey.master.set": "Master-Passwort festlegen",
  "passkey.master.setLead": "Bestätigen Sie mit einem Passkey und wählen Sie das Master-Passwort. Ihre Passwörter bleiben gleich.",
  "passkey.master.changeLead":
    "Ihre Passwörter bleiben gleich: Nur die Verschlüsselung des Tresors ändert sich. Mit einem Passkey brauchen Sie das aktuelle Master-Passwort nicht.",
  "passkey.master.remove": "Master-Passwort entfernen",
  "passkey.master.removeTitle": "Master-Passwort entfernen?",
  "passkey.master.removeLead":
    "Danach führen nur noch Ihre Passkeys und der Wiederherstellungscode in diesen Tresor. Bestätigen Sie mit einem Passkey, damit sicher ist, dass einer funktioniert.",
  "passkey.master.removeWarning":
    "Die Befehlszeile (hatch) kann den Tresor nicht mehr öffnen. Funktionieren Ihre Passkeys nicht mehr, hilft nur der Wiederherstellungscode: Stellen Sie sicher, dass Sie ihn noch haben.",
  "passkey.master.removeKeyFile": "Auch die Schlüsseldatei wird nicht mehr gebraucht.",
  "passkey.master.removed": "Master-Passwort entfernt. Ihre Passkeys und der Wiederherstellungscode öffnen diesen Tresor.",
  "passkey.master.wasSet": "Master-Passwort festgelegt. Ihre Passwörter bleiben gleich.",

  // Recover flow
  "passkey.recover.legend": "Wie möchten Sie ab jetzt entsperren?",
  "passkey.recover.master": "Mit einem neuen Master-Passwort (und Ihren Passkeys)",
  "passkey.recover.none": "Nur mit meinen Passkeys, ohne Master-Passwort",
  "passkey.recover.noneHint": "Einer Ihrer Passkeys muss den Tresor jetzt öffnen, damit Sie sich nicht aussperren.",
  "passkey.recover.test": "Passkey testen und weiter",
  "passkey.recover.doneText":
    "Der neue Wiederherstellungscode ist eingerichtet, und Ihre Passkeys öffnen den Tresor. Ihr alter Wiederherstellungscode und Ihr altes Master-Passwort öffnen diese Tresordatei nicht mehr. Kopien der Datei von vorher lassen sich weiterhin mit dem öffnen, was sie damals öffnete.",
  "passkey.recover.done": "Ihr neuer Wiederherstellungscode ist eingerichtet. Ihre Passwörter bleiben gleich, und Ihre Passkeys öffnen den Tresor.",
};
