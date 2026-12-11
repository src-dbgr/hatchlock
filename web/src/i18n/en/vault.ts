import type { Message } from "../types";

/** The vault screen: the list of entries, the trash, and switching and managing vaults. */
export const vault = {
  // top bar
  "vault.top.security": "Security",
  "vault.top.browsers": "Browsers",
  "vault.top.lock": "Lock",
  "vault.top.quit": "Quit",

  // list head
  "vault.list.title": "Passwords",
  "vault.list.trash": "Trash",
  "vault.list.checkPasswords": "Check passwords",
  "vault.list.ioMenuName": "Import and export",
  "vault.list.ioMenuLabel": "Import / Export",
  "vault.list.importFileMenu": "Import from a file…",
  "vault.list.importTokenMenu": "Import token…",
  "vault.list.exportMenu": "Export…",
  "vault.list.newEntry": "New entry",
  "vault.list.search": "Search entries",
  "vault.list.renameTag": "Rename tag",
  "vault.list.loading": "Loading entries",
  "vault.list.shown": { one: "{shown} of {count} entry shown", other: "{shown} of {count} entries shown" },

  // no results, one message per filter
  "vault.noResults.all": "No entries.",
  "vault.noResults.allQuery": "No entries match “{query}”.",
  "vault.noResults.favorites": "No favourites.",
  "vault.noResults.favoritesQuery": "No favourites match “{query}”.",
  "vault.noResults.expiring": "No entries that expire soon.",
  "vault.noResults.expiringQuery": "No entries that expire soon match “{query}”.",
  "vault.noResults.tag": "No entries tagged {tag}.",
  "vault.noResults.tagQuery": "No entries tagged {tag} match “{query}”.",

  // filters
  "vault.filter.nav": "Filter entries",
  "vault.filter.chipName": "{name}, {count}",
  "vault.filter.all": "All",
  "vault.filter.favorites": "Favourites",
  "vault.filter.expiring": "Expiring",
  "vault.filter.expiringName": "Expired or expiring within 30 days",
  "vault.filter.tagName": "Tag {tag}",

  // empty vault
  "vault.empty.title": "No entries yet",
  "vault.empty.text":
    "Create an entry for each website. Generated passwords are generated from the vault's key and the entry's token whenever you need them – the vault stores only the token. Passwords you already use can be saved or imported from a CSV export.",
  "vault.empty.importFile": "Import from a file",
  "vault.empty.importToken": "Import token",

  "vault.footer.slashShortcut": "Key / jumps to the search",
  "vault.footer.locks": "Locks after {duration} without activity · Copied passwords are cleared from the clipboard after 20 s",

  // toasts
  "vault.toast.created": "Entry created.",
  "vault.toast.tokenImported": "Token imported.",
  "vault.toast.passwordChanged": "Saved password changed. The old one is now Previous password 1.",
  "vault.toast.saved": "Entry saved.",
  "vault.toast.rotatedStored": "The entry now has a generated password. The saved one is now Previous password 1.",
  "vault.toast.rotated": "New password created. The old one is now Previous password 1.",
  "vault.toast.deleted": "{site} deleted.",
  "vault.toast.restored": "{site} restored.",
  "vault.toast.notInTrash": "{site} is not in the trash.",
  "vault.toast.movedToTrash": "{site} moved to the trash.",
  "vault.toast.tagRenamed": { one: "Tag renamed to {tag} on {count} entry.", other: "Tag renamed to {tag} on {count} entries." },
  "vault.toast.tagSkipped": {
    one: "{names} keeps the old name: it cannot be changed here.",
    other: "{names} keep the old name: they cannot be changed here.",
  },

  // delete (an entry without details, before format 7)
  "vault.delete.title": "Delete {site}?",
  "vault.delete.stored": "The entry and its saved password are removed from the vault. This cannot be undone.",
  "vault.delete.storedHistory": "The entry and its saved password (and its previous passwords) are removed from the vault. This cannot be undone.",
  "vault.delete.generated":
    "The entry and its token are removed from the vault. Without the token the password cannot be created again, so copy the token first if you might still need it.",
  "vault.delete.generatedHistory":
    "The entry and its token (and its previous passwords) are removed from the vault. Without the token the password cannot be created again, so copy the token first if you might still need it.",

  // quit
  "vault.quit.title": "Quit the app?",
  "vault.quit.confirm": "Quit",
  "vault.quit.text": "The app stops and locks the vault. To use it again, start the app again.",

  // entry card
  "vault.entry.expired": "Expired",
  "vault.entry.expiresSoon": "Expires soon",
  "vault.entry.expiresOn": "Expires {date}",
  "vault.entry.copiedSecret": "{what} copied. The clipboard clears in 20 s.",
  "vault.entry.copied": "{what} copied.",
  "vault.entry.copyFailed": "Could not copy to the clipboard.",
  "vault.entry.password": "Password",
  "vault.entry.previousPassword": "Previous password {number}",
  "vault.entry.previousPasswords": "Previous passwords",
  "vault.entry.previousOrder": " (1 = most recent)",
  "vault.entry.mostRecent": " (most recent)",
  "vault.entry.repromptTitle": "Asks for the master passphrase before showing secrets",
  "vault.entry.reprompt": "Asks for the master passphrase",
  "vault.entry.cardEnding": "Card number ending in {hint}",
  "vault.entry.updated": "Updated {date}",
  "vault.entry.created": "Created {date}",
  "vault.entry.copyPasswordFor": "Copy password for {site}",
  "vault.entry.copyPassword": "Copy password",
  "vault.entry.favoriteFor": "Favourite: {site}",
  "vault.entry.removeFavorite": "Remove from favourites",
  "vault.entry.addFavorite": "Add to favourites",
  "vault.entry.username": "Username",
  "vault.entry.copyUsernameFor": "Copy username for {site}",
  "vault.entry.copyUsername": "Copy username",
  "vault.entry.openSiteNewTab": "Open {site} in a new tab",
  "vault.entry.openWebsite": "Open website",
  "vault.entry.hideDetails": "Hide details for {site}",
  "vault.entry.showDetails": "Show details for {site}",
  "vault.entry.url": "URL",
  "vault.entry.website": "Website",
  "vault.entry.websites": "Websites",
  "vault.entry.mainUrl": "main",
  "vault.entry.expires": "Expires",
  "vault.entry.tags": "Tags",
  "vault.entry.showTagged": "Show entries tagged {tag}",
  "vault.entry.notes": "Notes",
  "vault.entry.type": "Type",
  "vault.entry.token": "Token",
  "vault.entry.fields": "Fields",
  "vault.entry.changePassword": "Change password",
  "vault.entry.newPassword": "New password",
  "vault.entry.rotateStoredTitle": "Replace the saved password with a generated one",
  "vault.entry.newerField": "A field of a newer Hatchlock version; it cannot be shown here.",
  "vault.entry.hiddenEnding": "{label}, hidden, ending in {hint}",
  "vault.entry.hidden": "{label}, hidden",
  "vault.entry.hidesMinute": "Hides again in a minute.",
  "vault.entry.hidesSeconds": "Hides again in 10 seconds.",
  "vault.entry.showField": "Show {label} of {title}",
  "vault.entry.hideField": "Hide {label} of {title}",
  "vault.entry.copyField": "Copy {label} of {title}",
  "vault.entry.hiddenPassword": "Hidden password",

  // trash
  "vault.trash.title": "Trash",
  "vault.trash.back": "Back to entries",
  "vault.trash.note":
    "Deleted entries stay here for {days} days with their passwords, fields and attachments. After that, the next unlock deletes them for good.",
  "vault.trash.loading": "Loading the trash",
  "vault.trash.empty": "The trash is empty.",
  "vault.trash.deletedOn": "Deleted {date}",
  "vault.trash.restoreSite": "Restore {site}",
  "vault.trash.restore": "Restore",
  "vault.trash.deleteSite": "Delete {site} for good",
  "vault.trash.deleteForGood": "Delete for good",
  "vault.trash.deletedForGood": "{site} deleted for good.",
  "vault.trash.confirmTitle": "Delete {site} for good?",
  "vault.trash.confirmText": "The entry is removed from the vault with its passwords, hidden values and attachments. This cannot be undone.",
  "vault.trash.confirmTextToken":
    "The entry is removed from the vault with its passwords, hidden values and attachments. This cannot be undone. Without its token the generated password cannot be created again.",

  // switcher
  "vault.switcher.button": "Vault: {name}. Switch vault",
  "vault.switcher.prefix": "Vault:",
  "vault.switcher.menu": "Vaults",
  "vault.switcher.loading": "Loading…",
  "vault.switcher.newVault": "New vault…",
  "vault.switcher.manage": "Manage vaults…",
  "vault.switcher.confirmTitle": "Switch to {name}?",
  "vault.switcher.confirm": "Switch",
  "vault.locksName": "This locks {name}.",
  "vault.nameExists": "A vault named {name} already exists.",

  // new vault
  "vault.new.title": "New vault",
  "vault.new.description": "Each vault has its own master passphrase and optional key file. Use one for private and one for work, for example.",
  "vault.new.name": "Name",
  "vault.new.placeholder": "work",

  // manage vaults
  "vault.manage.title": "Manage vaults",
  "vault.manage.renameTitle": "Rename {name}",
  "vault.manage.deleteTitle": "Delete {name}?",
  "vault.manage.backedUpTitle": "Backup created",
  "vault.manage.deletedTitle": "{name} moved to the trash",
  "vault.manage.pathCopied": "Path copied.",
  "vault.manage.open": "open",
  "vault.manage.backUpName": "Back up {name}",
  "vault.manage.backUp": "Back up",
  "vault.manage.deleteName": "Delete {name}",
  "vault.manage.folder": "Folder: {folder}",
  "vault.manage.conflictTitle": "Possible sync conflict copies",
  "vault.manage.copyOf": " – a copy of {vault}?",
  "vault.manage.conflictText":
    "A sync service may have made these files when the vault changed on two computers at the same time. They are not vaults, and Hatchlock does not change them: changes made in them are not in your vault. To look at one, take it in as a new vault on the command line: {command}. Delete it yourself when you no longer need it.",
  "vault.manage.openCannotDelete": "The open vault cannot be deleted – switch to another vault first.",
  "vault.manage.renamedCurrent": "Vault renamed to {to}.",
  "vault.manage.renamed": "{from} renamed to {to}.",
  "vault.manage.backupWritten": "A consistent copy of {name} was written to:",
  "vault.manage.backupHelp":
    "Keep backups on another disk. To restore one, take it in as a new vault with {command}, or copy it back into the vault folder as {file} while the app is closed. A key file stays necessary if the vault uses one.",
  "vault.manage.movedTo": "The vault file was moved to:",
  "vault.manage.restoreHelp": "To restore it, move this file back to {folder} and rename it to {file}. Empty the trash folder to remove it for good.",
  "vault.manage.theVaultFolder": "the vault folder",
  "vault.manage.copyPath": "Copy path",
  "vault.manage.newName": "New name",
  "vault.manage.enterNewName": "Enter a new name.",
  "vault.manage.renameLocks": "This locks {name}; unlock it again under the new name.",
  "vault.manage.renameStaysOpen": "It stays the open vault under the new name.",
  "vault.manage.deleteWarning":
    "All entries of {name} are gone from the app. The file is moved to the trash folder {folder} – it is not erased. To restore it, move it back into the vault folder and rename it to {file}.",
  "vault.manage.typeToConfirm": "Type {name} to confirm",
  "vault.manage.deleteVault": "Delete vault",

  // rename tag
  "vault.renameTag.title": "Rename tag {tag}",
  "vault.renameTag.description": {
    one: "The new name replaces the tag on the entry that has it.",
    other: "The new name replaces the tag on all {count} entries that have it.",
  },
  "vault.renameTag.newName": "New name",
  "vault.renameTag.hint": "If an entry has a tag with this name already, it keeps it once.",
  "vault.renameTag.enterName": "Enter the new name.",
  "vault.renameTag.noComma": "A tag cannot contain a comma.",
  "vault.renameTag.renaming": "Renaming…",

  // old copies of the vault
  "vault.oldCopies.title": "Copies that open with an earlier master passphrase",
  "vault.oldCopies.text": "Each copy opens with the master passphrase (and key file) the vault had when it was made, and gives everything in the vault.",
  "vault.oldCopies.leaked":
    "If you changed it because it may have leaked, moving the copies away is not enough: other copies (sync history, other backups) may exist; only a new vault with new passwords closes that.",
  "vault.oldCopies.list": "Copies",
  "vault.oldCopies.moveToTrash": "Move to trash",
  "vault.oldCopies.moved": { one: "Moved {count} copy to the trash folder.", other: "Moved {count} copies to the trash folder." },
} as const satisfies Record<string, Message>;
