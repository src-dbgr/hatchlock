# The command line

The `hatch` command: the same vaults in the terminal, and `hatch token` without a vault.

## Commands

The same vaults in the terminal. The command line never touches the browser,
so the master passphrase and passwords stay inside the hardened JVM:

```sh
hatch init                                  # create the vault and its recovery code (alternative to the browser)
hatch add github.com --user octo-dev        # new entry with a generated password
hatch add bank.example --user jane --stored # new entry with a saved password (one you type in)
hatch list git jane                         # list entries matching "git" and "jane"
hatch tag add github --tag work,code         # tags (hatch tags lists them; hatch tag rename work job)
hatch favorite github on                    # favourites come first in hatch list
hatch expires Visa 2029-03                  # an expiry date; hatch list --expiring: expired or within 30 days
hatch list --tag work                       # only entries with a tag (also --favorites)
hatch list --sort -changed                  # order: name, -name, created, -created, changed, -changed
hatch health                                # weak, shared and year-old passwords, possible duplicate logins
hatch health --breached pwnedpasswords.txt  # ... and passwords known from leaks (see the user guide)
hatch get github                            # show the password (masked; --show for plain text)
hatch get github --copy                     # copy it; the clipboard is cleared after 20 s
hatch notes github                          # the notes of an entry
hatch new --kind card Visa                  # an entry without password: note, card, identity or other
hatch field add Visa --label Number --kind hidden --role card.number   # asks for the value, not echoed
hatch fields Visa                           # its fields; hidden values closed as ••••, codes not computed
hatch fields Visa --show                    # ... with the hidden values in plain text and the current codes
hatch reprompt Visa on                      # ask for the master again before its passwords, hidden values, codes
hatch field add github --label 2FA --kind totp   # a one-time code: paste the otpauth:// URI or its key
hatch totp github                           # the current code (--copy: clipboard, cleared after 20 s)
hatch browser setup                         # let the browser extension connect (see below; no vault needed)
hatch attach github recovery-codes.pdf      # attach a file (at most 1 MiB); hatch attachments github lists them
hatch save github recovery-codes.pdf ~/codes.pdf   # save it to exactly that path (never overwrites; mode 600)
hatch detach github recovery-codes.pdf      # remove it for good (asks first; --yes does not)
hatch rotate github                         # new password; the old one: hatch get github --previous 1
hatch import bitwarden_export.json --dry-run   # preview an import (JSON, CSV, encrypted exports)
hatch export backup.json.age                # all entries, complete, encrypted with a passphrase you choose
hatch export shared.json.age --select github   # only these entries, to give them to someone (also --tag, --favorites)
hatch master                                # change the master passphrase
hatch master --breached pwnedpasswords.txt  # ... and refuse one found in leaks (also init, recover, rekey, export)
hatch recover                               # forgot the master: new master and new code with the recovery code
hatch recovery-code new                     # a new recovery code (the old one works until you confirm it)
hatch slots                                 # the ways in: master, recovery code, devices with Touch ID or Face ID
hatch slots remove 0a1b2c3d                 # remove a lost device (the 8 hex digits hatch slots shows)
hatch sync enable ~/Dropbox family          # sync the vault through a folder (asks for a name for this computer)
hatch sync join ~/Dropbox/family --vault family  # on another computer: add that vault
hatch sync now                              # take in the others' changes, bring this computer's there
hatch sync status                           # also: devices, conflicts, leave
hatch sync rekeyed                          # the vault was re-keyed on another computer: look at it, take it over
hatch rekey                                 # something leaked: new data key, master and recovery code
hatch rotation                              # after a re-key: the entries whose passwords to change
hatch rotation done github                  # ... checked off once changed at the site; then: hatch rotation forget
hatch passphrase                            # suggest a master passphrase (6 random words; --words 5 to 10)
```

Every command asks for the master passphrase once and locks the vault when it
is done. An entry with re-prompt (`hatch reprompt <entry> on`) asks for it once
more before its passwords, hidden values or one-time codes are shown, copied or
exported, before an attachment of it is saved, and before re-prompt is turned off; in the browser one such confirmation
opens every re-prompt entry for two minutes, until the vault locks. Re-prompt guards
against someone at an unattended session; it is not encryption: the vault is open.
`hatch --help` lists all commands, including key files (`hatch keyfile`),
several vaults (`hatch vaults`, and `hatch vaults merge <file> <vault>` for a sync conflict copy, see [Several vaults](user-guide.md#several-vaults)) and the export (`hatch export`, `hatch export --plain`, a selection with `hatch export <file> --select`, see
[Share some logins with someone](user-guide.md#share-some-logins-with-someone));
`hatch <command> --help` shows the details of one, `hatch --version` the version.
An option a command does not use is an error, not ignored.

- **Same account twice:** if the vault already has an entry with the same site
  and username, `hatch add` warns and asks; `--yes` adds it without asking.
- **Fields** (`hatch field add|set|rm`) are text, hidden, one-time codes (`totp`) or dates.
  Hidden values and one-time code keys are always asked for without echo, never taken from the
  command line. A one-time code in the same vault as its password turns two factors into one for
  anyone who opens the vault; to keep them apart, keep the codes in a second vault with its own
  master passphrase (`hatch init --vault codes`, then `--vault codes` on every command).
- **Attachments** are small files kept encrypted in the vault: at most 1 MiB each, 10 per entry and
  32 MiB per vault, entries in the trash included. A file is checked completely (every piece and its
  SHA-512) before `hatch save` writes anything; a damaged one is refused on its own and the rest of
  the vault stays usable.
- **Folder sync** (`hatch sync`, see [Sync a vault between your computers](user-guide.md#sync-a-vault-between-your-computers)):
  on the command line a vault syncs only while `hatch sync enable`, `join`, `now`, `rekeyed`, `ignore` or `leave` runs; the app syncs by itself while
  the vault is open. These need a terminal, so a script never syncs. `enable` takes the sync folder, `join` the vault's own
  folder inside it. `enable` never starts a second folder for a vault that syncs already. `now` ends with 0 only if this computer's changes are in the folder and everything there was taken in; else
  with 1 and the reason. `status`, `devices` and `conflicts` do not look into the folder. If this computer's own file there
  cannot be read, or another one's is being written, a sync waits up to two minutes. New computers and changed unlock methods are confirmed in the app.
  `devices` says when each computer made the latest state that this vault holds, and warns after 14 days without one.
  `devices remove <computer>` takes another computer out of the sync for good, after it took in what that one put into the folder;
  it needs a terminal too. A computer in someone else's hands can still open the copies it has: then also re-key the vault.
  If a file in the folder is made with a key that this vault does not know, `now` and `status` name it, and nothing of the other computers is taken in
  until you decide. `rekeyed` asks for the master passphrase chosen at the re-key (`--new-keyfile` for its key file, if it is another one than that of
  `--keyfile`), shows what the file says and what would change, and only then asks whether to take it over; if both computers re-keyed, which one stays.
  `ignore <file>` goes on without a file that none of you made. Neither has a `--yes`.
- **Order of `hatch list`:** `--sort name` (A–Z) or `-name` (Z–A) sorts as people do in the
  language of the system: umlauts with their letter ("Ärzte" with the A), case ignored, numbers by
  their value ("Bank 2" before "Bank 10"). `created`/`-created` sorts by when an entry was created,
  `changed`/`-changed` by its last change, oldest or newest first (`-` means descending). Favourites
  still come first and each group is sorted on its own; with `--expiring`, `--sort` replaces the
  earliest-first order. Without `--sort` the order is unchanged: favourites first, then by name,
  character by character ignoring case. There is deliberately no "last used": recording it would
  write the vault every time a password is copied.
- **Previous passwords** are numbered as in the browser: `--previous 1` is the
  most recent one.
- **`--copy`** uses the system's clipboard tool (`pbcopy` on macOS, `clip.exe`
  on Windows, `wl-copy`, `xclip` or `xsel` on Linux), started by its absolute path
  in the system's folders (`/usr/bin`, `/bin`, `/usr/local/bin` on Linux; never
  from `PATH`), and passes the password through its input, never on its command
  line; a tool that does not finish within 10 s is killed. The command waits 20 s and
  then clears the clipboard, unless you copied something else meanwhile
  (Ctrl+C clears it right away). Clipboard managers and the clipboard history
  of your desktop (Windows: Win+V) may keep their own copy, which `hatch` cannot
  clear.
- **The recovery code** is shown by `hatch init`, `hatch recover` and `hatch recovery-code new`,
  which ask for two of its groups (not echoed) before anything is saved, so they need a
  terminal. Without one, `hatch init` refuses (exit code 2), because the code would end up wherever
  the output goes (a log); `hatch init --print-recovery-code` prints it anyway: the code alone on
  standard output, everything else on standard error. Write it down by hand; if you print the
  sheet, use a printer connected directly to the computer ("Save as PDF" would put the code on the disk).
- **`hatch rekey`** (concept unlock-and-recovery 9; DESIGN.md 9.20) first explains what a re-key
  protects and what not, and asks whether a copy of the file may be elsewhere; if not, `hatch master`
  or `hatch recovery-code new` is enough and nothing changes. Then it asks for the current and a
  **new** master passphrase, shows a new recovery code and asks for two of its groups, and re-keys in
  one transaction: every password stays the same, every entry goes on the rotation list. The key file
  stays; `--new-keyfile <file>` replaces it, `--no-keyfile` removes it. It needs a terminal. A vault
  with passkey or device slots is refused (re-key it in the browser app). Afterwards it reminds you to
  make a new backup (`hatch vaults backup`) and offers to move the old backups to the trash folder.
- **`hatch rotation`** lists the open entries; `hatch rotation done <entry>` checks one off ("changed at
  the site"); `hatch rotation forget` (once none is open; asks first, `--yes` does not, and then for the master
  passphrase again) removes the
  previous passwords from before the re-key and closes the list.
- **`hatch keyfile new <file>`** needs no vault, so you can create the key file
  before `hatch init --keyfile <file>`.
- **`hatch passphrase`** needs no vault either: it prints one suggested master
  passphrase with its strength (classical and against a quantum computer) for
  `hatch init` or `hatch master`. Run it again for another one.

## A vault of a newer version

A vault that a newer Hatchlock wrote is left exactly as it is. The browser app shows
which version opens it, `hatch` prints the same and stops with exit code 3.
Install that version.

## Exit codes

Exit codes of `hatch`: `0` done, `1` failed (the message says why), `2`
wrong usage (an unknown command or option, or the wrong number of arguments
for `hatch vaults`), `3` the vault was written by a newer Hatchlock
(nothing was changed), `4` a writing command on a vault that is open read-only: a copy in
`backups/` or `.trash/`, a read-only medium, or a way in that only a newer version knows
(nothing was changed). A file that is no vault of this format is not opened (exit code `1`).

## Java option variables

Hatchlock runs in a JVM with hardening options (no attach, no heap or core dumps,
a garbage collector that never copies secrets; see [security](security.md)). The
environment variables `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS` and `JDK_JAVA_OPTIONS`
can add JVM options or undo these, so:

- Started with `java -jar` (or `./hatch` from a source checkout), Hatchlock
  restarts itself without them and prints one note naming the variables (never
  their values).
- The installed app and its `hatch` start the hardened JVM directly. They do not
  read `JDK_JAVA_OPTIONS`; the JVM applies the other two. If they leave the
  hardening intact you get one note; if they undo it or load code (for example
  `-XX:-DisableAttachMechanism`, `-XX:+HeapDumpOnOutOfMemoryError`, a
  `-javaagent` or `-Xbootclasspath/a:`), Hatchlock does not start and exits with code `1`: unset the
  variable for Hatchlock, for example `env -u _JAVA_OPTIONS hatch list` (Windows:
  `set _JAVA_OPTIONS=` in that console first).
- Started from the desktop (Finder or Dock, the Start menu, a desktop entry),
  where no message on standard error can be seen, the app opens a short page in
  your browser instead that names the settings and variables (never their
  values) and says where desktop apps get such variables on your system (for
  example `launchctl setenv` on macOS).

The browser connection (`hatchlock-bridge`, started by the browser) makes the same
check: if a variable in the browser's environment undoes its hardening, the extension
says "The connection to Hatchlock stopped." with the likely causes, Java option
variables among them; the exact reason is in the browser's log.

Running the jar directly needs a HotSpot JDK 25 with the `jdk.management` module (as
in the usual JDK builds such as Temurin); OpenJ9 or a trimmed runtime without that
module is refused, since the options in effect cannot be checked there.

Proxy, trust store and other options set through these variables are therefore
not supported. Hatchlock needs none of them: it makes no connection to the
internet, only to `127.0.0.1` and `::1`, without a proxy.

## One instance per vault

While the browser app has a vault open, the `hatch`
commands cannot use *that* vault (other vaults work). A second instance
refuses to open the vault instead of risking damage.

The locks live in a private folder of your user account that is never synced
(`locks` next to the `instances` folder below), not in the vault folder, so a
synced vault folder holds only the vaults, their backups and the trash. If that private folder cannot be created, a
vault cannot be opened ("Could not lock the vault: …") rather than being opened
without a lock. Beside `locks`, the folder `sync` holds, per vault, the id under which this
computer counts its edits of that vault, and how far it counted (it holds no secret and no entry
names; losing it only gives a new id),
and `sync/tmp` the temporary copy of a file while it is merged.

## Finding the running app

The browser app notes its address in a private
folder of your user account that is never synced
(`~/Library/Application Support/Hatchlock/instances` on macOS,
`%LOCALAPPDATA%\Hatchlock\instances` on Windows,
`~/.local/state/hatchlock/instances` on Linux), not in the vault folder. If
Hatchlock reports that this folder "is not private", one of its folders is a
symbolic link (for example into a synced dotfiles folder), belongs to another
user, or others may write to it; the browser app does not start until that is
fixed, the `hatch` commands work. "A newer Hatchlock is running" means that a newer version has the vault
folder open: update this one, or quit the running one. The installed app and its
`hatch` do not start while `_JAVA_OPTIONS` sets the Java option `sun.net.useExclusiveBind` to anything but `true`: on
Windows that lets another program listen on the app's address as well. Remove the option and start again.

The browser app runs at `http://localhost:<port>` and holds that port on both `127.0.0.1` and `::1`. When it
cannot start safely (no port free on both, the Java option `java.net.preferIPv4Stack=true`, a Linux loopback
without `::1`, a `localhost` that does not mean only this computer), it prints the reason, opens a page that
explains it, and the `hatch` commands keep working; the README's
[Troubleshooting](../README.md#troubleshooting) has the fixes.

## The browser connection: `hatch browser`

The Hatchlock browser extension reaches the running app through a small part of Hatchlock that the
browser starts itself, the relay `hatchlock-bridge` (a native messaging host). The browser starts it
only if it is registered for your user account:

```sh
hatch browser            # the same as hatch browser status
hatch browser status     # the browsers of your user account and whether each may connect
hatch browser setup      # register the browser connection for every browser found
hatch browser remove     # remove the registration from every browser
hatch browser setup --dev   # developers of the extension only: register its unpacked development build
```

* **Which browsers:** Chrome, Edge, Brave, Chromium and Firefox, each when it has run as your user
  (its profile folder exists). Start a browser once before setting it up. Flatpak and Snap browsers
  cannot start a program outside their sandbox and are not supported.
* **What it writes:** one small file per browser that names the relay of this installation and the
  extension allowed to start it, owner-only, in the browser's folder of your user account
  (`~/Library/Application Support/<browser>/NativeMessagingHosts/` on macOS, for example
  `~/.config/google-chrome/NativeMessagingHosts/` on Linux), and on Windows a file in
  `%LOCALAPPDATA%\Hatchlock\NativeMessagingHosts\` named by a key under
  `HKEY_CURRENT_USER\Software\<browser>\NativeMessagingHosts`. No administrator rights, nothing
  outside your account.
* **Only from an installed package:** setup works from the `.dmg`, `.msi`, `.zip`, `.deb` or `.tar.gz`
  installation, not from the jar or a development build, and only if no other account can change the
  installation: the relay, its runtime, the jar and every folder above them (the user guide says
  where to put Hatchlock). On macOS Hatchlock must be in `/Applications` or `~/Applications`.
  Otherwise setup refuses, names the path and says what to do; the exit code is `1`.
* **Checked again:** every start of the app checks each registration again and removes one whose
  installation others could now change (or that names no installation any more), and one whose file
  is not exactly what `setup` or `setup --dev` writes (for example written by hand, or with other
  extension ids added), and says so. The relay checks its own installation at every start and does
  nothing if the check fails.
* **Not yet:** while the extension is not published, its store ids in this version are placeholders
  and `setup` registers no browser (it says so, exit code `1`): a placeholder Firefox add-on id could
  be claimed by someone else's add-on. `status` and `remove` work.
* **Development build (`--dev`):** for developers of the extension. `hatch browser setup --dev`
  registers the ids of the extension's unpacked development build instead of the store ids:
  `chrome-extension://mhcopiloajlhhfohjljlihddjfkhhnij/` for Chrome, Edge, Brave and Chromium (the id
  that the public development key in the extension's repository gives) and the add-on id
  `{886c2afe-c3e4-4e42-aef0-1959e5d81be4}` for Firefox. It prints a warning first: these ids are
  public, so anyone who loads an unpacked extension with that key, or claims the Firefox id on AMO
  before the extension is published there, is the same caller to Hatchlock and can ask to pair. Use
  it only on a development machine. Everything else is as for `setup`: only from an installed
  package, only if the installation check passes, the same files and checks; it also works while the
  store ids are placeholders, and it replaces a registration of the store ids (and `setup` replaces a
  development one). `status` shows such a registration as "set up for the development build of the
  extension", the check at start keeps it while it passes every check, and `remove` takes it back
  like any other. `--dev` applies to `setup` only (with `status` or `remove` the exit code is `2`);
  the app's *Browsers* dialog does not offer it. Do not write a manifest for `app.hatchlock.bridge`
  by hand: the next start of the app removes it.
* **Another copy:** `status` shows a registration of another copy of Hatchlock (an older folder, a
  moved one) as such; `setup` replaces it with this one.

Pairing a browser profile (the code) happens in the app, under *Browsers*.

## Without a vault: `hatch token`

`hatch token` generates passwords as tokens you keep yourself, for example on
paper. Such a token plus the master passphrase gives the password on any
machine, and a stolen token gives no way to test guesses of the master
passphrase. The price: a mistyped master passphrase gives a different password
instead of an error. It also reads tokens of the very first version of this
project (password + PIN) for migration.
