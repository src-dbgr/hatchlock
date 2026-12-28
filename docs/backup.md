# Backup, new computer, export

How to back up your vaults, move them to a new computer and export your entries.

- **Back up regularly:** *Vault ▾ → Manage vaults… → Back up* or `hatch vaults backup <name>`
  writes a consistent copy into `~/.hatchlock/backups/`. Copy the
  backups somewhere safe. They are encrypted, so a USB stick or a cloud folder
  is fine. Without a vault file its passwords cannot be restored.
- **With a key file, back it up too, but separately from the vault**
  (otherwise a thief gets both).
- **New computer:** install Hatchlock, copy the `.db` files into
  `~/.hatchlock/` and open them with their master passphrases.
- **Several computers:** copying the file works, but keep **one copy as the
  main one** and copy it only while the app is closed. Changes made on two
  computers cannot be merged; the copy you write last wins.
- **Export:** *Import / Export → Export…* in the browser, or `hatch export <file>`,
  writes all entries with their current passwords (generated ones included). It asks for
  the master passphrase again. Two contents:
  - **Complete (JSON, recommended, the default):** every entry of every kind with all its
    fields (hidden values and one-time code keys included), websites, notes, tags, favourite,
    re-prompt, expiry and previous passwords, in Bitwarden's JSON format. Importing it into a
    new vault gives the same entries; Bitwarden imports it too (the first tag becomes the
    folder; what Bitwarden has no place for is kept in custom fields named `hatchlock-…`;
    values longer than Bitwarden takes are split into several fields, which Hatchlock joins
    again). A password Bitwarden cannot take is named when you export. Hatchlock imports its
    own complete export up to 16 MiB of entries (about 25 000 logins) and 48 MiB of attachments
    (the 32 MiB a vault may hold, in base64: about 43 MiB), 64 MiB in all; every other file up
    to 5 MiB.
  - **CSV** (`--format csv`, or a file named `.csv`/`.csv.age`): logins and notes in
    Bitwarden's CSV format for managers that read only CSV; cards and identities become
    logins with their fields as text, previous passwords and tags are left out.

  Neither contains entries in the trash, nor the value of a field that a newer Hatchlock added and
  this version shows as "a field of a newer Hatchlock": only that version knows what it holds, so
  every export leaves it out and names it when you export. An export is therefore not a complete
  backup of such entries; the backup of the vault file is, since it keeps every field unchanged.
  An entry of a kind of a newer version keeps its password and username (as a Bitwarden login).
  **Attachments** are only in the *encrypted* complete
  export (and in an encrypted selection): after the entries, in a part of the file that only
  Hatchlock reads (`hatchlock-attachments`: name, size, SHA-512 and the content in base64 of each
  file; Bitwarden ignores it and imports the entries without them). The unencrypted export and the
  CSV leave them out: attachments do not belong on a disk in plain text. On import every attachment
  is checked against its size and SHA-512 and written in the same transaction as its entry; one that
  is damaged, beyond 10 per entry or 1 MiB, or beyond the room of the vault (32 MiB in all) is left
  out and named in the preview, and its entry comes over without it. An encrypted export with
  attachments is about four thirds of their size larger, so with a full vault up to about 45 MiB.
  Each can be
  - **Encrypted (default, recommended):** encrypted with an export
    passphrase you choose (at least 12 characters; the browser applies the same
    strength check as for the master passphrase), in the open
    [age](https://age-encryption.org) file format (`.json.age`, `.csv.age`). Better use a
    passphrase other than your master passphrase, since you may have to share it
    or keep it with the file. Import it again with *Import from a file…* or
    `hatch import <file>`, or decrypt it anywhere with the official `age`
    tool, without Hatchlock:

    ```sh
    age -d hatchlock-vault-2026-12-05.json.age > export.json   # asks for the export passphrase
    ```

    Files that you encrypt yourself with `age -p` import as well (up to age's
    work factor 2^20; age uses 2^18 by default).
  - **Unencrypted** (`hatch export <file> --plain`; `hatch export-csv <file>` is the CSV): for
    leaving Hatchlock. Bitwarden imports the JSON; 1Password, Proton Pass and others the CSV.
    Anyone who gets the file sees all passwords, so you type the vault name to confirm; import
    it where you need it, then delete it. It is meant for password managers, not for opening in
    a spreadsheet.

  Files are written readable only by you and never overwrite an existing file.

  **A selection is not a backup.** *Export selected…* in the browser and `hatch export <file>
  --select …`, `--tag …` or `--favorites` write only the chosen entries, always encrypted, to give them
  to someone (see [Share some logins with someone](user-guide.md#share-some-logins-with-someone)). Such a
  file is missing every other entry (it does have the attachments of its entries): for a backup, copy the
  vault file (above) or export everything.
  A generated entry carries its token in a Bitwarden custom field
  (`hatchlock-token`). On import, such an entry becomes a generated entry again
  only if the vault has the token's key (the vault that exported it derives it
  from its own data key; another vault has it only in its keyring, from an
  earlier import of a token with the same salt and parameters) and the token
  derives exactly the exported password; otherwise its
  password is kept as a saved password. In practice: generated again in the
  same vault (for example after deleting entries), saved in any other vault.

## Opening a backup

A backup opens with the master passphrase (and key file) of its time.
After you change the master or the key file, the app (*Security*) and `hatch master` /
`hatch keyfile on|off` list such copies and offer to move them to the trash folder
(`--trash-backups`: without asking). If you changed the master because it may have leaked,
that is not enough: other copies (sync history, other backups) may exist. Re-key the vault
(*Security → Something leaked?*, `hatch rekey`): copies made before it no longer open the vault,
and every password can be changed at its site (user guide, *Something leaked?*). Make a new backup
right after a re-key; the old ones still open with the old secrets.

Any backup opens with `--vault <file>` on the command line, also when its name is no vault name
(`hatch list --vault ~/.hatchlock/backups/vault-20261206T101500Z.db`). A file with the name of a
backup, wherever it lies, and every file in `.trash/`, opens read-only. To use one in the
browser app, take it in under a name with `hatch vaults restore <file> <name>`.
