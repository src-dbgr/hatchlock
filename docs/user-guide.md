# User guide

How to use Hatchlock day to day: the master passphrase, the recovery code, moving in, the vault in the browser, the leaked-password check, the key file, setting up browsers and several vaults.

## Getting started

**1. Choose a strong master passphrase.** Everything depends on it. Take six
or more **randomly chosen** words, for example with dice and the
[EFF word list](https://www.eff.org/dice). Self-made sentences are much weaker
than they look. You can change it later. If you forget it, only the **recovery
code** brings you back in (step 2); there is no reset by e-mail.

- **Let the app suggest one:** *Suggest a passphrase* on the create screen
  (and in *Security → Change master passphrase*), or `hatch passphrase` in the
  terminal. You get six random words from the EFF Large Wordlist
  (© Electronic Frontier Foundation, CC BY 4.0, see NOTICE), such as
  `cradle-unpaved-sulfur-thimble-reborn-glider`, made on your computer with
  its secure random generator. Their strength is exact: 77.5 bits
  (`hatch passphrase --words 8` gives 8 words, 103.4 bits). Change a word or
  ask for another one if you like; then **write it down** and keep the paper
  somewhere safe until you know it by heart.
- **Or type your own:** the browser rates it while you type (*Too weak*,
  *Fair*, *Strong*, *Very strong*), with hints, for the attack that matters:
  someone with a copy of your vault file trying guesses, each one costing a
  full Argon2id run. The estimate is computed in the page; nothing is sent
  anywhere. The app does not accept
  *Too weak* passphrases (fewer than about 10^8 guesses) and warns at *Fair*
  (up to 10^12); *Strong* (from 10^12) and *Very strong* (from 10^16) pass
  without a warning. A suggested passphrase is *Very strong*. The estimate
  knows common passwords and English and German words and names. The command line
  only requires the minimum of 12 characters, and with `--breached <file>` also
  refuses a passphrase found in the Pwned Passwords file (the web app too requires
  only the length in the rare case that the strength checker cannot be loaded).
- **Leaked passphrases:** if you set up the Pwned Passwords file (see
  [below](#optional-check-for-leaked-passwords-offline)), a passphrase found
  in it is refused, however strong it looks. Below the fields the app says
  whether your passphrase will be checked against the file.
- **With a key file** (see [below](#optional-key-file-second-factor)) a stolen vault file alone is useless, so
  the passphrase matters less; it still protects the vault if someone gets
  both.

**2. Keep the recovery code safe.** Every vault has a recovery code: 55 characters in 11
groups, such as `spmr1:B5KBH-M7QDP-G6JRH-…-S6QB1`, shown once when you create the vault. It is
the only way back into the vault if you forget the master passphrase; without it, a forgotten
master means every password in the vault is lost. **Write it on paper by hand** (with the
vault name, the date and the code's number, which the sheet shows) and keep it somewhere safe
and offline, like a spare house key: with your important documents, for example, but not next
to your computer or in your laptop bag; not in a photo, a note app, a cloud document or an
e-mail. Anyone with the code and a copy of your vault file can open the vault. Printing is
possible but leaves copies outside Hatchlock (the print queue, the printer's memory; a network or
cloud printer passes it on): if you print it, use a printer connected directly to the computer,
and never "Save as PDF". To be sure you have it,
the app asks you to type two of its groups before it saves anything.

- **Forgot the master passphrase?** On the unlock screen choose *Forgot your master
  passphrase?* (or run `hatch recover`), type the recovery code (case, spaces and hyphens do
  not matter; `O` counts as `0`, `I` and `L` as `1`; a typo is pointed out by its group), choose
  a new master passphrase and write down the **new** recovery code you get. Both are saved
  together at the end; until then nothing changes and the old code keeps working. No password
  changes. Afterwards the old master and the old code no longer open the vault; copies of the
  file made before still do, and the app offers to move the ones it knows to the trash.
- **A new code** (the sheet is lost, or someone may have seen it): *Security → Create a new
  recovery code*, or `hatch recovery-code new`; it asks for the master passphrase. The old code
  works until the new one is confirmed. `hatch recovery-code` shows the number and date of the
  current code (never the code).

**3. Move your accounts in.**
- **From another password manager:** export there and choose
  *Import / Export → Import from a file…*. From **Bitwarden**, export *.json* (or
  *.json (Encrypted)* with *Password protected*; the app asks for that password): every item
  comes over, logins, secure notes, cards, identities, SSH keys, bank accounts, driver's licences and
  passports, with custom fields, one-time
  codes, folders (as tags), favourites, re-prompt and password history. Attachments and passkeys
  are not part of an export file (the preview names them); an "account restricted" encrypted
  export can only be opened by Bitwarden, so export again. From **Proton Pass**, choose *Settings →
  Export*, the format *PGP-encrypted* (recommended; set a passphrase, the app asks for it) or *ZIP*,
  and leave *Include file attachments* off (the import does not read attachments, and the file may
  hold at most 16 MiB); import the *.zip* as it is, without unpacking it. Every item comes over:
  logins (username, or the e-mail when there is no username, with the e-mail as a field when there
  are both; websites; one-time code), notes, credit cards (number, security code and PIN hidden),
  identities, SSH keys, Wi-Fi networks and custom items as entries of the kind *other*, with custom
  fields and sections; the vault and folder become tags, pinned items favourites. An alias becomes
  a note with the alias address (the alias itself stays a Proton service). Not taken over, and named
  in the preview: passkeys, attachments, items in the Proton Pass trash, the autofill modes of
  websites, and the creation and change times. A login without a password becomes an entry of the
  kind *other*. Older Proton Pass versions wrote the encrypted export as a single *.pgp* file; it
  is read too, up to 16 MiB like the *.zip*. A note's text becomes the secret text of the note.
  From **1Password** (the desktop app, version 8), choose *File → Export*, the account, enter your
  account password if asked, and the format *1PUX*; 1Password writes one *.1pux* file per account
  (at most 16 MiB can be imported; export one vault at a time, or move large files out, if it is
  larger). Import the *.1pux* as it is, without unpacking it. Every item comes over, with its
  attachments: logins and passwords (username, password, websites, one-time codes, the newest five
  previous passwords), secure notes (their text as the secret text of the note), credit cards
  (number, security code and PIN hidden), identities, passports, driver's licences and social
  security numbers as identities, and every other category (bank accounts, databases, servers,
  Wi-Fi routers, e-mail accounts, software licences, memberships, reward programs, outdoor
  licences, API credentials, crypto wallets, medical records, SSH keys, documents) as an entry of
  the kind *other* with its fields; secret values stay hidden, dates become dates. The vault name
  and the tags become tags, favourites stay favourites. An **archived** item is imported with the
  tag *archived*, so you can find it and delete it if you no longer need it. Attachments come over
  as far as the vault allows: 1 MiB per file, 10 per entry, 32 MiB in the whole vault. Not taken
  over, and named in the preview: items in the 1Password trash, passkeys, attachments beyond those
  limits, older previous passwords, and the creation and change times. CSV exports of Bitwarden, 1Password,
  Apple Passwords/Safari, Proton Pass, Chrome/Edge/Brave and Firefox are recognised too (logins
  only, with their one-time codes, and folders, tags and favourites where the export has them). You see
  a preview before anything is saved; under *Not taken over* it lists per kind of data what the file
  holds that Hatchlock does not import (for example custom fields of a Bitwarden CSV, secure notes in a
  CSV, or attachments), with the number of rows or items. Afterwards delete an unencrypted export,
  because it contains your passwords in plain text.
- **By hand:** *New entry*, either with a new generated password (then change
  it on the website) or with *Save an existing password*.

**4. Daily use.** Open the vault, search, click *Copy*, paste. While you use
the tab (scrolling, typing, moving the mouse) the vault stays unlocked; after
5 minutes without activity it locks itself, and it is locked when the computer
wakes from sleep. Closing the tab is safe: starting Hatchlock again while it
runs just opens the browser at the running app.

**5. Upgrade weak or old passwords** with *New password*. The entry then has a
generated password, also if it had a saved one before. The previous password
stays under *Previous passwords*, so you can still log in while you change it
on the website.

**6. Version and updates.** The footer of every screen (and *Security → About*)
shows the version, e.g. *Hatchlock 1.1.0* (`hatch --version` in the terminal),
with links to its *Release notes* and to *Check for updates* (the latest
release on GitHub). By design the app never checks for updates on its own;
it makes no network requests, so only your click opens that page.

**Websites with password rules.** If a site limits the length or forbids
symbols, adjust *Length* and *Characters* (for example 20 characters without
symbols). The app shows the resulting strength and warns below 128 bits.

## The vault in the browser

| Action | What happens |
|---|---|
| **New entry** | A login: site, username, URL and notes, with a generated password (length and character classes adjustable) or an existing one. Or a secure note, payment card, identity or other entry with the built-in fields of its kind. |
| **Copy / Show** | Shown passwords hide again after 10 s, and the clipboard is cleared after 20 s. |
| **New password** | A new generated password; a saved password becomes a generated one. The last five previous passwords stay available. |
| **Change password** | For saved entries: type in a new existing password. |
| **Edit / Delete** | Changes title, username, websites (the first is the main one), notes, tags, favourite, expiry date and re-prompt. *Delete* moves the entry to the trash (*Undo* in the message); *Trash* restores it or deletes it for good, and an unlock deletes it 30 days later. |
| **Fields** | Your own text, hidden, date and one-time code (TOTP) fields: add, change, reorder, remove. Hidden values show only on *Show* (hidden again after 10 s) or *Copy*; a card shows only the last four digits of its number. A one-time code shows while the entry is open, with the seconds left; add one by pasting its key or `otpauth://` address, or, in browsers that can read QR codes themselves (no library, nothing leaves the page), from a screenshot of the QR code. |
| **Attachments** | Small files on an entry (at most 1 MiB each, 10 per entry), kept encrypted in the vault; downloaded as a file, never opened in the page. A backup of the vault file and the encrypted complete export (also of selected entries) carry them; the unencrypted export does not. |
| **Tags, favourites, expiry** | Filter the list by a tag (instead of folders), by favourites (always listed first) or by what has expired or expires within 30 days. |
| **Sort by** | Next to the search: by name (A–Z, Z–A, in the language of the page: "Ärzte" with the A, "Bank 2" before "Bank 10"), by creation or by last change (newest or oldest first). Favourites stay first; the order applies within the favourites and within the rest, to the search results and to the selection for the export. *Expiring* keeps the earliest expiry first (the order only breaks ties). The choice is kept in this browser (it is no secret). There is no "last used" on purpose: it would write the vault on every copy. |
| **Check passwords** | The password report, computed on this computer: weak, shared and year-old passwords (and leaked ones, see below). *Possible duplicates* lists logins with the same username for the same site, by name or web address, as an import from several password managers leaves them; *Move to trash* removes one after a confirmation (restorable from the trash). |
| **Import / Export** | Import a CSV export of another password manager (logins), an encrypted Hatchlock export (`.age`) or an `spm1:` token. *Export…* downloads all entries (not those in the trash) with their passwords and fields, encrypted with a passphrase (recommended) or as plain CSV; it asks for the master passphrase again. *Export selected…* writes only the entries you tick (see *Share some logins with someone* below). A damaged value never stops an export: it is left out and named. So is the value of a field of a newer Hatchlock version, which only that version can interpret (back up the vault file to keep it). |
| **Security** | Change the master passphrase; add, replace or remove the key file; create a new recovery code (each asks for the master passphrase). Shows whether the vault has a recovery code and when it was created. No password changes. *Devices* lists the devices that unlock the vault with Touch ID or Face ID and removes one (see below). *Something leaked?* re-keys the vault (see below). |
| **Browsers** | The browser profiles paired with this computer for the Hatchlock browser extension (for all vaults, with their last use; *Remove*), *No browser access* for the open vault, and *Browser activity*. When a browser asks to pair, the code to type into the extension shows at the top of the vault; so do the passwords and codes sent to browsers until you mark them as *Seen*, and requests that need you: *Allow once* beyond 20 secrets per unlock or 60 per browser and day, and the master passphrase for an entry with re-prompt. *May save logins* per browser (off by default) lets the extension save a login or generate a password for the website it shows, on your click; the first time a browser asks, the app asks you (*Allow saving logins*). Every save appears under *Browser activity*; beyond 10 saves per unlock or 30 per browser and day, each needs *Allow once*. *Set up browsers* registers the browser connection for the browsers of your user account (see *Setting up browsers* below). The extension itself is not released yet. |
| **Vault ▾** | Switch vaults or create a new one. *Manage vaults…* renames, backs up or deletes (moves to the trash) a vault. |
| **Lock / Quit** | Lock wipes all keys from memory. Quit also stops the app. |

**Language.** The browser app is in English and German. It follows your browser's language
(German if German comes before English in the browser's language list, English otherwise). To
choose one yourself, use *Language* at the bottom of any screen, also on the lock screen; the choice
is kept in this browser, and *Browser language* follows the browser again. What the app reports
(errors, import warnings, the hints on a new passphrase) follows the language too; the status texts of
the browser connection's setup are still in English. The command line (`hatch`) stays in English.

## Devices with Touch ID or Face ID

A native Hatchlock app on a Mac or an iPhone can add its device to the vault, so that it opens there with
Touch ID or Face ID. The browser app lists these devices under *Security → Devices* (`hatch slots` on the
command line): the name the device was given, Mac or iPhone, the date it was added, the first digits of its id
(the native app shows the same digits), and how the device guards its key. *Device password* means that anyone
who knows that Mac's login password and has the Mac can open the vault; *protection unknown* means the app
cannot tell, so assume the weaker one. This app never adds a device and never opens the vault with one.

**A device is lost, stolen or no longer used:** *Remove* next to it (or `hatch slots remove <id>`), and type
your master passphrase. From then on that device no longer opens the vault file, nor any copy made later.
**Copies of the vault made before still open with that device**, and a lost iPhone usually holds one. If the
device may be in someone else's hands (someone who can pass its Touch ID or Face ID, or knows its password),
re-key the vault as well (next section); the app offers it right after the removal. If the device was erased,
removing it is enough.

## Something leaked? Re-key the vault

Changing the master passphrase or the recovery code protects the vault file from then on, but not
copies of the file made before: a copy opens with the secrets of its time and gives the vault's data
key, which opens the current file too. If a copy of the vault file may be in other hands together
with a secret that opens it (cloud sync, backups, a lost laptop, a master passphrase someone saw), or
malware ran while the vault was unlocked, **re-key** it: *Security → Something leaked?* in the browser
app, or `hatch rekey` in a terminal.

1. **What became known?** If only your master passphrase or recovery code was seen and no copy of
   the file can have left this computer, the app sends you to *Change master passphrase* or *New
   recovery code* instead: that is enough, and no password changes.
2. **Re-key.** If the vault folder is in a cloud drive (iCloud, Dropbox, OneDrive …), pause its syncing first and
   resume it afterwards; the cloud's version history keeps copies from before in any case. Type the current master passphrase and a **new** one (the old one may be known too);
   the key file stays unless you remove it. The app shows a new recovery code; write it down and type
   two of its groups. Then, in one step, the vault gets a new data key, the new master passphrase and
   the new recovery code, and every record is sealed anew. If anything goes wrong, even a crash or a
   power cut half-way, nothing changes: the old master passphrase still opens the vault as before.
   **Every password stays the same** for now, so nothing breaks. Passkeys and devices that opened the
   vault are removed (add them again later); this version cannot keep them.
3. **Make a new backup** (*Make a backup now*). Your backups from before still open with the old
   master passphrase and recovery code and give everything they held; the app lists the backups it
   knows and offers to move them to the trash folder. Delete old copies wherever else you keep them.
4. **Work through the rotation list.** Every entry that was in the vault is on it; a banner shows how
   many are open. For each login: *Rotate* (a new password in the vault; the old one stays under
   *Previous passwords*), change the password on the website, then *Changed at the site*. Notes,
   cards and other entries: change their secrets (security answers, other recovery codes, one-time
   code keys) at their source, then check them off. *No longer used* deletes an entry for good. Until
   every site has a new password, whoever has an old copy can still log in there.
5. **If the vault syncs between your computers**, take it over on each of the others; see
   [Sync a vault between your computers](#sync-a-vault-between-your-computers).
6. **Forget the old passwords.** When the list is empty, *Forget passwords from before the re-key*
   removes the previous passwords of those entries for good (it asks for the master passphrase again). The vault file then holds nothing
   derived from the former key, unless an entry still uses a password from before.

On the command line: `hatch rekey`, then `hatch rotation` (the open entries), `hatch rotate <entry>`,
`hatch rotation done <entry>` and, at the end, `hatch rotation forget`. A vault with passkeys is
re-keyed in the browser app.

## Optional: check for leaked passwords, offline

The password report can also look up every password in Have I Been Pwned's
[Pwned Passwords](https://haveibeenpwned.com/Passwords), the list of passwords seen in data leaks.
Hatchlock never asks an online service: you download the list once, and the report searches the file
on your computer, a few hundred bytes per password, without loading it.

1. Install the official downloader (needs the [.NET SDK](https://dotnet.microsoft.com/download)):

   ```bash
   dotnet tool install --global haveibeenpwned-downloader
   ```

2. Download the SHA-1 version into one file, `pwnedpasswords.txt` (tens of gigabytes; it takes a while):

   ```bash
   haveibeenpwned-downloader pwnedpasswords --single
   ```

3. Check: `hatch health --breached /path/to/pwnedpasswords.txt`, or in the browser under
   *Check passwords*, field *Pwned Passwords file* (Hatchlock remembers the path on this computer; *Forget this file* removes it).

Keep the file on this computer. Hatchlock refuses network paths such as `\\server\share\…`, but it cannot
tell a mounted network drive from a local one. The server of such a drive sees which parts of the file are
read, and that gives away part of the hash of every password or passphrase looked up.

Leaked passwords come first in the report, with how often they were seen. The NTLM version of the
list (`-n`) does not work here; Hatchlock names it if you pick it. It also refuses a
file whose beginning or end is missing, for example after an interrupted download. Download the file again now and
then to include newer leaks.

Once the file is remembered, every **new master passphrase** (create the vault, *Forgot
your master passphrase?*, *Change master passphrase*, *Something leaked?*) and every **export
passphrase** is looked up in it too, when you continue. A passphrase found there is
refused ("Too weak: this passphrase appears … times in your Pwned Passwords file"); choose another
one, or let the app suggest one. Each passphrase is checked once, when you set it, against the file as it
is then: a newer file does not check your current master passphrase again. If the file has moved or
cannot be read, the change still goes through and the app tells you that the check was skipped and why: choose the file again in *Check
passwords*. In the terminal, add `--breached /path/to/pwnedpasswords.txt` to `hatch init`,
`hatch recover`, `hatch master`, `hatch rekey` or `hatch export`.

## Optional: key file (second factor)

A key file is a second secret stored as a small file, for example on a USB
stick. **You decide** whether to use one:

| | Without key file | With key file |
|---|---|---|
| To open the vault | master passphrase | master passphrase **and** key file |
| Someone steals the vault file | can guess the master passphrase offline (each guess costs 1 GiB of memory) | **useless on its own:** without the key file not a single guess can be checked, regardless of the computing power (\*) |
| You lose the key file | – | the vault cannot be opened, so **keep a backup** |
| Your passwords | – | unchanged: turning the key file on or off never changes a password |

(\*) This holds for the vault file from the moment it is protected. Copies and
backups made *before* you added the key file still open with the master
passphrase alone, and the key inside them also opens the current vault. If
such a copy may be in the wrong hands, re-key the vault (see *Something leaked?*
below) and turn the key file on.

Turn it on when you create the vault, or later under **Security** in the
browser app (`hatch keyfile on <file>` on the command line). Adding, replacing or
removing the key file asks for the master passphrase (and the current key file), so nobody at
an unlocked, unattended screen can change how the vault is opened. When you change the master
passphrase of a vault with a key file, the key file stays unless you tick *Remove the key file
from this vault*. On a vault with a key file, an export asks for the key file too, unless the
app was started with `--keyfile`. Keep a backup: a
second USB stick, or print the key text (`spmk1:` and 48 characters). If the
app should find the key file by itself, start it with `--keyfile <file>`.

**One key file for several vaults** is fine; the vaults stay independent. The
browser app always creates a *new* key file. To reuse an existing one, use
`hatch init --vault work --keyfile <file>` or `hatch keyfile on <file> --vault work`.

## Setting up browsers

The Hatchlock browser extension (not released yet) fills logins from the vault that is unlocked in
the app. It talks to the app through a small part of Hatchlock that the browser starts, so each
browser must be told where that part is, once:

1. Install Hatchlock where only you and the administrators can change it: on macOS in
   *Applications* (Hatchlock refuses to set up browsers from anywhere else, for example from the
   disk image or *Downloads*); on Windows with the `.msi`, or unpack the `.zip` to
   `%LOCALAPPDATA%\Programs\Hatchlock` (not to a folder directly under `C:\`, which every account of
   the computer may change); on Linux with the `.deb`, or unpack the `.tar.gz` to
   `~/.local/opt/hatchlock`.
2. Start each browser you want to use once.
3. In the app: *Browsers* → *Set up browsers*, or `hatch browser setup` in a terminal (refused
   until the extension is published: this version knows only placeholder extension ids). The dialog
   lists the browsers it found (Chrome, Edge, Brave, Chromium, Firefox) and whether each is set up.
4. Pair the browser profile: the code to type into the extension shows at the top of the vault.

If Hatchlock is moved later, set up again: the registration still names the old place (*Browsers*
shows it as set up for another copy). If others can change the installation folder, the app removes
the registration at its next start and says why; *Remove from browsers* (or `hatch browser remove`)
removes it yourself. When the app is not running, the browser connection can start the installed
app on a click in the extension, as if you had opened it, at most once every 10 seconds.

**Saving logins and generating passwords.** Once you allow it for a browser (*Browsers* → *May save
logins*, or *Allow saving logins* when the browser first asks), the extension's popup offers:

- *Save this login*: reads the username and password from the visible form, and shows what it will
  do: a new login for the website, or a new password for your saved login with that username (the
  old one stays as previous password). Click *Confirm* to save.
- *Generate a password for this site* on a sign-up or change-password page: choose length and
  character classes or passphrase words (the defaults are the app's), check the username, and
  *Confirm*. Hatchlock saves the login first, then fills the new password into the form.

Nothing is saved without your click, only for the website the tab shows, new logins only on `https`
pages, and never into a login with re-prompt or a read-only vault. Every save shows in the app. A
browser replaces a login's password at most once a day, and never so that the oldest of its 5
previous passwords is dropped, unless you click *Allow once* in the app.

**Choosing a login in the app.** When a page has no login in the popup (the site moved to another
domain, the login was saved for an app, a new sign-in page), *Search in Hatchlock* brings the app to
the front with a picker that shows the page's address. Search your logins there, choose one and click
*Use this login*; only that login goes to that browser, for that page, for one fill within five
minutes (open the popup on the page again). *Cancel* sends nothing. The picker shows the websites the
login is saved for. *Add this website to the entry* is off; turn it on only if the page really belongs to
the login: the login is then found on this page by itself, like any saved website. If the page is not one
of the login's saved websites, Hatchlock warns you and asks for a second confirmation before adding it, and
every added website shows as a notice. A page that imitates a saved site gets no picker, only its warning.
After you cancel a picker or let it close, the browser waits a minute (longer each time) before it can open
another.

**Password check in the popup.** Beside a login, the popup shows what *Check passwords* finds about its
password: *Weak password*, *Used elsewhere*, *Over a year old* and, after you checked against a Pwned
Passwords file in this unlock, *Found in a leak*. *Open in Hatchlock* opens the app's *Check passwords* at
that login, so you can change the password there (if another dialog is open, a notice tells you instead). The
browser gets these labels only, never the password or anything derived from it beyond them; none for a login
with re-prompt, and none for a password the extension saved or generated until you run *Check passwords*.

## Several vaults

You can keep several vaults, for example one for private and one for work
accounts. Each has its own master passphrase and optional key file. Each is one
file `<name>.db` in `~/.hatchlock/`; the first one is called `vault`.

- **Browser:** the vault name at the top opens the switcher, where you switch
  vaults and create new ones. *Manage vaults…* in it renames, backs up and
  deletes vaults. Deleted vaults go to the `.trash` folder; to restore one,
  move it back.
- **Command line:** `hatch vaults` lists them, and `--vault <name>` selects one
  for any command (`hatch list --vault work`).
- **Restore a copy:** `hatch vaults restore <file> [<name>]` takes a vault file
  (a backup, a file from `.trash`, a sync conflict copy) in as a new vault of
  the folder. It copies the file, checks the copy and never overwrites a vault;
  the file itself stays as it is. The copy opens with the master passphrase
  (and key file) the vault had when the file was made. Without a name, a backup
  (`vault-20261206T101500Z.db`) is restored as
  `vault`, or you are asked for a name if that exists.
- **Sync conflict copies:** if the vault folder is synced (Dropbox, iCloud
  Drive, OneDrive, Syncthing) and the vault changed on two computers at the
  same time, the sync service may leave a copy such as
  `vault (conflicted copy 2026-12-24).db`. Changes made in it are not in the
  vault. *Manage vaults…* and `hatch vaults` list such files as "Possible sync
  conflict copies"; Hatchlock never changes them.
- **Merge a conflict copy:** unlock the vault, open *Manage vaults…* and choose
  *Merge into <vault>* next to the copy, or run
  `hatch vaults merge <file> <vault>` in a terminal. The merge brings the
  copy's changes into the vault and loses nothing: new entries are added,
  entries changed only in the copy are updated, entries deleted in the copy for
  good are deleted. Where an entry was changed in both, the later edit stays the
  entry and the other version is kept as a **second version** next to it. Only a
  copy of this vault under its current key can be merged; the master
  passphrase, recovery code and passkeys of the vault are never taken from the
  copy, and a damaged copy is refused with nothing changed. Merging the same copy
  again changes nothing. The file itself is not changed: afterwards the app
  offers to move it to the trash folder of the vaults (`.trash`) — unless your sync
  service has replaced it since: then merge it again first — and after the
  command you delete it yourself. The summary names any setting (card number hints, browser access)
  that was taken from the copy; check it in the app.
  If a file `<copy>-journal` lies next to the copy, a change in it was not
  finished, and Hatchlock does not merge it. Wait until the sync service is
  done. If the file stays: copy both files into the vault folder as `copy.db` and
  `copy.db-journal` (or under another name that no vault has), open the vault
  `copy` and unlock it once, switch back, rename `copy.db` to `copy 2.db` and
  merge that. The unfinished change itself is not included: keep the two
  original files until you have checked the vault.
- **Review second versions:** after a merge the list says how many entries were
  changed in two places, and the filter *Conflicts* shows their second versions
  (marked "Second version"). Open one: it names the other version and says when
  each was changed, or that the other one is in the trash or was deleted. *Keep this
  version* makes the entry this version (its attachments move with it; the
  entry's own attachments stay) and removes the second version; *Delete this
  version* deletes the second version for good. Until then both are ordinary
  entries: you can open, copy and edit either.

## Sync a vault between your computers

Hatchlock keeps a vault the same on several computers through a folder that something else takes to all of them: a sync
service such as Dropbox, iCloud Drive or Syncthing, or a mounted network drive. Hatchlock itself never connects to the
internet, and there is no account.

**On the first computer:** unlock the vault, choose **Sync** in the header, and enter the full path of the sync folder, a name for the
vault's folder in it and a name for this computer. **On every other computer:** open the vault menu, choose **Add a synced
vault…**, and enter the full path of the vault's own folder (e.g. `/home/me/Dropbox/family`) and the vault's master passphrase (and key file,
if it has one).

- **Only the sync folder belongs into the cloud, not the vault itself.** The vault stays in Hatchlock's own folder on each computer;
  the sync folder holds complete encrypted copies of it. Whoever can read that folder can try to guess the master passphrase, and your sync
  service may keep old copies, which open with the passphrase of their time. Use a long passphrase, or a key file kept out of that folder.
- **Changes on two computers:** different entries are simply merged. If one entry was changed on both, the later change is the entry and
  the other one is kept beside it as a second version, for you to keep or delete.
- **Unlock methods are asked about.** If a master passphrase, recovery code, passkey or device was changed, added or removed on another
  computer, that applies on this one only after you say that it was you. Typing the new master passphrase at the unlock says so too: from
  then on the former one no longer opens the vault here. If it was **not** you, take nothing
  over, and see "Something leaked?" above.
- **Other computers are announced.** Each computer asks you once about every other one that syncs the vault, until you choose *It is mine*
  there. One of your own is announced again if its vault was restored from a backup, or its sync was set up anew or moved to another folder. If it is **not** yours, see
  "Something leaked?" above.
- **Remove…** beside another computer in the same dialog takes it out of the sync for good, for example when it is sold, broken or lost. Its
  vault stays on it. Changes made there that have not arrived here yet are only there, and lost if that computer is gone. Whoever has that computer can still try to open the copies on it: if that may be someone else, also see "Something
  leaked?" above.
- **How the others are doing** is in the same dialog: when each computer made the latest state that this vault holds, whether something is wrong with its
  file in the folder, and what was taken in since you unlocked the vault. A computer in use makes a new state every day; after 14 days without
  one there is a warning. If that computer is in use, its changes may not get here: check its sync, its clock and your sync service.
- **Stop syncing here…** in the same dialog ends it on this computer. The vault stays, and the other computers go on.
- **On the command line:** `hatch sync enable`, `join`, `now`, `status`, `devices`, `conflicts`, `rekeyed`, `ignore` and `leave` do the same; see
  [the command line](cli.md). There a vault syncs only while such a command runs.
- **If something leaked**, re-key the vault on one computer (see above). Run a sync first: what another computer changed and this one has not got yet is lost if
  that computer is gone. Choose a master passphrase that you never used for this vault; the other computers refuse an earlier one. Then open *Sync* on **each** other computer and
  take the re-keyed vault over, as the next point says. Until then that computer takes in nothing new, and what you change there is protected by the former key only. *Sync* on
  the first computer shows which ones have not done it yet. Remove a lost computer there.
- **"Was this vault re-keyed on another computer?"** A file in the folder is made with a key that this vault does not know. Until you decide, changes
  of the other computers are not taken in; those made here still go into the folder.
  - If you re-keyed the vault elsewhere: choose *Look at the re-keyed vault…* in the **Sync** dialog of the app and enter the master passphrase that you chose
    at the re-key. Hatchlock shows what the file says and what would change here. *Take over* asks for the master passphrase of this computer. Afterwards only the
    master passphrase and the recovery code from the re-key are valid here. Entries that only this computer has, or that differ, are added for
    review: change their passwords, since they were protected by the former key until now.
  - If you re-keyed the vault on both computers, only one of the two can stay, and you choose which.
  - If nobody re-keyed it, someone else put the file there: choose *Ignore…* beside it.

  On the command line: `hatch sync rekeyed` and `hatch sync ignore <file>`.

## Share some logins with someone

To give a few logins (or cards, notes, other entries) to another person who uses Hatchlock, export just
those entries into an encrypted file and give them the file and, separately, its passphrase. No server and
no account are involved: the file is the only thing that travels.

**In the browser:**

1. *Import / Export → Export selected…* turns on selection: every entry gets a checkbox.
2. Tick the entries to share. Search and the filters (tags, favourites) work as usual; *Select all shown*
   ticks every entry the list shows now. The bar above the list counts what is selected. Ticked entries
   stay ticked while you search for more.
3. *Export selected…* opens the export: choose a passphrase (twice, with the strength meter and
   *Suggest a passphrase*), type your master passphrase, and download the file
   (`hatchlock-<vault>-<date>-selection.json.age`). *Done* leaves the selection.

**On the command line:** choose the entries the way `hatch list` does; the command lists them and asks
before it writes the file:

```sh
hatch export shared.json.age --select github     # entries that contain "github"
hatch export family.json.age --tag family        # every entry with the tag "family"
hatch export favs.json.age --favorites           # every favourite (combine with --tag or --select)
```

**What the file holds:** the same as the complete export, for these entries only: every kind, all fields
(hidden values and one-time code keys included), websites, notes, tags, favourite, re-prompt, expiry and
previous passwords, and the attachments of these entries (each checked by its SHA-512 when it is imported). Not
in it: entries in the trash, and anything about your other entries. Entries with re-prompt are included; the master passphrase you type for
the export confirms them.

**Always encrypted.** A selection has no unencrypted variant (no `--plain`): such a file is made to be
handed over, and on its way (mail, chat, USB stick, a download folder) a plain file would show its
passwords to everyone who gets hold of it. Choose a passphrase other than your master passphrase, and tell
it another way than the file: in person or by phone, not in the same message.

**What the other person needs:** Hatchlock with a vault of their own (they create one if needed), the
file and the passphrase. They import it with *Import / Export → Import from a file…* or
`hatch import shared.json.age`, which asks for the passphrase and shows the entries before importing.
They get exactly the shared entries, with saved passwords (a generated password cannot be derived in
another vault, so it arrives as a saved one), and the attachments, as far as their vault has room (32 MiB in
all, at most 10 per entry; what does not fit is named in the preview). Without Hatchlock, the official `age`
tool decrypts the file (`age -d`), and Bitwarden imports the JSON inside (without the attachments).

After sharing, the logins are known to someone else: change a password later only if you want to take
access away again, and delete the file when it has arrived. A selection is not a backup of your vault
(see [Backup, new computer, export](backup.md)).
