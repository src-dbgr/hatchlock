package app.hatchlock.cli;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * The commands of {@code hatch}: which options each one takes, and its usage text for
 * {@code hatch <command> --help}. An option that a command does not use is an error, never
 * silently ignored (e.g. {@code hatch list --show}).
 */
public final class Commands {

    /** Required arguments of a command. */
    private record Needs(String what, int minimum) {
    }

    private static final Needs NOTHING = new Needs(null, 0);
    private static final Needs SEARCH = new Needs("a search term, e.g. github", 1);

    /** Selects and opens the vault; every command that works on a vault takes them. */
    private static final Set<String> VAULT = Set.of("--vault", "--keyfile");

    /**
     * One command.
     *
     * @param name    as typed, "" for the web app
     * @param options the options it takes besides {@code --help}
     * @param usage   its help text
     * @param needs   what its arguments must contain, e.g. "a search term"; null if they are optional
     * @param minimum the least number of arguments
     */
    public record Command(String name, Set<String> options, String usage, String needs, int minimum) {
    }

    private static final Map<String, Command> COMMANDS = Stream.of(
            command("", Set.of("--no-browser", "--vault", "--keyfile"), """
                    hatch [--no-browser] [--vault <name>] [--keyfile <file>]
                      Starts the vault in your browser. If it already runs for this vault folder,
                      the browser is opened at the running app instead.
                      --no-browser   only print the address, do not open the browser"""),
            vaultCommand("init", Set.of("--print-recovery-code", "--breached"), """
                    hatch init [--keyfile <file>] [--print-recovery-code] [--breached <file>]
                      Creates the vault, optionally protected with a key file (hatch keyfile new <file>),
                      and its recovery code: the only way back if you forget the master passphrase.
                      The code is shown once; you type two of its groups to confirm you have it.
                      --print-recovery-code   without a terminal: print the code to standard output
                                              (else hatch init refuses there, as it could end up in a log)
                      --breached <file>       refuse a passphrase found in a downloaded copy of Have I
                                              Been Pwned's Pwned Passwords (SHA-1, ordered by hash); the
                                              file is searched in place; keep it on this computer (a network
                                              drive's server sees which parts are read)"""),
            vaultCommand("recover", Set.of("--breached"), """
                    hatch recover [--keyfile <file>] [--breached <file>]
                      Forgot the master passphrase: type the recovery code, choose a new master
                      passphrase, and confirm the new recovery code you get. Both take effect together
                      at the end; until then nothing changes and the old code stays valid. No password
                      changes. With a key file vault, give the key file to keep it.
                      --breached <file>   refuse a passphrase found in a downloaded copy of Have I
                                          Been Pwned's Pwned Passwords (SHA-1, ordered by hash); the
                                          file is searched in place; keep it on this computer (a network
                                          drive's server sees which parts are read)"""),
            vaultCommand("recovery-code", Set.of("--trash-backups"), """
                    hatch recovery-code          show whether the vault has a recovery code (number, date)
                    hatch recovery-code new      a new code that replaces it (asks for the master passphrase;
                                                 the old one stays valid until you confirm the new one)
                      --trash-backups   new: move the copies made before to the trash folder without asking"""),
            vaultCommand("list", Set.of("--tag", "--favorites", "--expiring", "--sort"), """
                    hatch list [<word> ...] [--tag <tag>] [--favorites] [--expiring] [--sort <order>]
                      Lists the entries, or those that contain all the words (site, username, URL
                      or notes, ignoring case); favourites first. MARKED shows favourites, an
                      expiry date that has passed or comes within 30 days, and the tags.
                      --tag <tag>      only entries with this tag (ignoring case)
                      --favorites      only favourites
                      --expiring       only entries that have expired or expire within 30 days,
                                       the earliest first
                      --sort <order>   name or -name (A-Z or Z-A, in the language of the system,
                                       "Bank 2" before "Bank 10"), created or -created (oldest or
                                       newest first), changed or -changed (by the last change).
                                       Favourites still come first, each group in this order; it
                                       also replaces the order of --expiring. Without it: by
                                       name, character by character ignoring case. There is no
                                       "last used": it would write the vault on every copy."""),
            vaultCommand("health", Set.of("--breached"), """
                    hatch health [--breached <file>]
                      Lists weak passwords, passwords that several entries share, passwords not
                      changed for over a year and possible duplicates: logins with the same
                      username for the same site (by name or by the host of their URL), as
                      imports from several password managers leave them. Everything is computed
                      in memory: no online service is asked, nothing is written.
                      --breached <file>   also look up every password in a downloaded copy of Have I
                                          Been Pwned's Pwned Passwords (SHA-1, ordered by hash); the
                                          file is searched in place; keep it on this computer (a network
                                          drive's server sees which parts are read)"""),
            vaultCommand("tags", Set.of(), """
                    hatch tags
                      Lists every tag with the number of entries that have it."""),
            vaultCommand("tag", new Needs("add, rm or rename and a search term or tag", 2), Set.of("--tag"), """
                    hatch tag add <search> --tag <tag>[,<tag>...]
                    hatch tag rm <search> --tag <tag>[,<tag>...]
                    hatch tag rename <old tag> <new tag>
                      Adds tags to an entry or removes them (at most 20 per entry, 50 characters
                      each, no commas), or renames a tag on every entry that has it. Tags ignore
                      case: #Work and #work are one tag. List entries with hatch list --tag <tag>."""),
            vaultCommand("favorite", new Needs("a search term and on or off", 2), Set.of(), """
                    hatch favorite <search> on|off
                      Marks an entry as a favourite, or no longer; hatch list shows favourites first."""),
            vaultCommand("expires", new Needs("a search term and a date or off", 2), Set.of(), """
                    hatch expires <search> <YYYY-MM-DD | YYYY-MM | off>
                      Sets the date an entry expires (a month means its last day, as on a card), or
                      removes it. hatch list marks it from 30 days before; hatch list --expiring lists
                      what has expired or expires soon."""),
            vaultCommand("get", SEARCH, Set.of("--show", "--copy", "--previous"), """
                    hatch get <search> [--show | --copy] [--previous <n>]
                      Shows the password of an entry, masked: select it to see it.
                      --show          print it in plain text
                      --copy          copy it to the clipboard instead; cleared after 20 s if it
                                      still holds the password
                      --previous <n>  a previous password, 1 = the most recent one"""),
            vaultCommand("notes", SEARCH, Set.of(), """
                    hatch notes <search>
                      Shows the notes of an entry, also those that the update to format 7 moved
                      into a hidden field because the entry was too large."""),
            vaultCommand("fields", SEARCH, Set.of("--show"), """
                    hatch fields <search> [--show]
                      Shows the fields of an entry, numbered. Hidden values stay closed (••••, with the
                      last four digits of a card number); one-time codes are not computed.
                      --show   open them: hidden values in plain text, one-time codes as the current code"""),
            vaultCommand("field", new Needs("add, set or rm and a search term", 2),
                    Set.of("--field", "--label", "--kind", "--role", "--value", "--yes"), """
                    hatch field add <search> --label <label> [--kind text|hidden|totp|date] [--role <role>]
                                    [--value <text>]
                    hatch field set <search> --field <label or number> [--label <label>] [--kind <kind>]
                                    [--role <role>] [--value <text>]
                    hatch field rm <search> --field <label or number> [--yes]
                      Adds, changes or removes a field of an entry (see hatch fields for the numbers).
                      Hidden values and one-time code keys are asked for without echo, never taken
                      from the command line. A one-time code is an otpauth://totp/ URI or its key.
                      set asks for a new value unless only --label or --role is given.
                      --kind   text (default), hidden, totp (one-time code) or date (YYYY-MM-DD or YYYY-MM)
                      --role   a built-in field, e.g. card.number, card.cvv, card.expiry, id.email
                      --yes    rm: do not ask for confirmation"""),
            vaultCommand("totp", SEARCH, Set.of("--copy", "--field"), """
                    hatch totp <search> [--copy] [--field <label or number>]
                      Shows the current one-time code of an entry and how long it stays valid.
                      --copy    copy it to the clipboard instead; cleared after 20 s if it still holds it
                      --field   which one, if the entry has several"""),
            vaultCommand("reprompt", new Needs("a search term and on or off", 2), Set.of(), """
                    hatch reprompt <search> on|off
                      on: the entry asks for the master passphrase again before its passwords, hidden
                      values or one-time codes are shown, copied or exported; once opens every such
                      entry for two minutes. It guards against someone at an unattended session; it is not encryption.
                      off asks for the master passphrase first."""),
            vaultCommand("new", Set.of("--kind", "--url", "--notes"), """
                    hatch new --kind note|card|identity|other <title> [--url <url>] [--notes <text>]
                      New entry without a password: a note, a payment card, an identity or anything
                      else. Add its fields with hatch field add (logins: hatch add)."""),
            vaultCommand("attach", new Needs("a search term and a file", 2), Set.of(), """
                    hatch attach <search> <file>
                      Adds a file of at most 1 MiB to an entry, under its file name. An entry has at most
                      10 files, a vault at most 32 MiB of them (the trash included)."""),
            vaultCommand("attachments", SEARCH, Set.of(), """
                    hatch attachments <search>
                      Lists the files attached to an entry, numbered."""),
            vaultCommand("save", new Needs("a search term, the name of an attachment and a path", 3), Set.of(), """
                    hatch save <search> <name or number> <path>
                      Saves an attached file to exactly that path, readable only by you. It never
                      overwrites a file, and nothing is written if the attachment is damaged."""),
            vaultCommand("detach", new Needs("a search term and the name of an attachment", 2), Set.of("--yes"), """
                    hatch detach <search> <name or number> [--yes]
                      Removes an attached file for good.
                      --yes   do not ask for confirmation"""),
            vaultCommand("add", Set.of("--user", "--url", "--notes", "--length", "--classes", "--stored", "--show", "--yes"), """
                    hatch add <site> [--user <name>] [--url <url>] [--notes <text>]
                                 [--length <n>] [--classes <luds>] [--show] [--yes]
                    hatch add <site> --stored [--user <name>] [--url <url>] [--notes <text>] [--yes]
                      New entry with a generated password, or with --stored a saved password
                      that you type in (asked twice).
                      --length <n>      8 to 128 characters (default 32)
                      --classes <luds>  l = lower case, u = upper case, d = digits, s = symbols
                                        (default luds)
                      --show            print the new password in plain text
                      --yes             add it even if the vault has an entry for the same site
                                        and username, without asking"""),
            vaultCommand("set-password", SEARCH, Set.of(), """
                    hatch set-password <search>
                      Replaces a saved password (asked twice). The old one becomes previous password 1."""),
            vaultCommand("rotate", SEARCH, Set.of("--length", "--classes", "--show", "--yes"), """
                    hatch rotate <search> [--length <n>] [--classes <luds>] [--show] [--yes]
                      New generated password; the old one becomes previous password 1. Keeps the
                      length and characters unless given. A saved password becomes a generated one.
                      --yes   do not ask for confirmation"""),
            vaultCommand("rm", SEARCH, Set.of("--yes"), """
                    hatch rm <search> [--yes]
                      Deletes an entry with all its passwords.
                      --yes   do not ask for confirmation"""),
            vaultCommand("import", new Needs("a file to import, or a site and a token", 1),
                    Set.of("--user", "--url", "--notes", "--dry-run", "--duplicates", "--yes"), """
                    hatch import <file> [--dry-run] [--duplicates skip|add] [--yes]
                      Imports an export, recognised by its content: Hatchlock's complete export
                      (every kind of entry, fields, tags, previous passwords), a Bitwarden JSON
                      export (also a password-protected one: it asks for its password), a Proton
                      Pass export (.zip, also PGP-encrypted: it asks for its passphrase), a
                      1Password export (.1pux, with its attachments), or a CSV export of
                      Bitwarden, 1Password, Chrome/Edge/Brave, Firefox or a spreadsheet.
                      Encrypted exports (hatch export, or age -p) ask for their passphrase.
                      Only a .1pux file brings attachments; other export files have none.
                      --dry-run              only show what would be imported
                      --duplicates skip|add  entries for the same account as an existing entry:
                                             same title and username, or same username at
                                             the same web address (default: skip)
                      --yes                  do not ask for confirmation
                    hatch import <site> <token> [--user <name>] [--url <url>] [--notes <text>]
                      New entry for an existing spm1: token, e.g. one from hatch token."""),
            vaultCommand("import-csv", new Needs("the CSV file", 1), Set.of("--dry-run", "--duplicates", "--yes"), """
                    hatch import-csv <file> [--dry-run] [--duplicates skip|add] [--yes]
                      The same as hatch import <file>: imports a CSV export of another password
                      manager (Bitwarden, 1Password, Chrome/Edge/Brave, Firefox, or a spreadsheet
                      with name/url, username and password columns) as entries with saved
                      passwords, all in one step; also JSON exports (Bitwarden, Hatchlock), Proton
                      Pass and 1Password (.1pux) exports and encrypted exports, whose passphrase it
                      asks for.
                      --dry-run              only show what would be imported
                      --duplicates skip|add  logins for the same account as an existing entry:
                                             same site and username, or same username at
                                             the same web address (default: skip)
                      --yes                  do not ask for confirmation"""),
            vaultCommand("export", new Needs("the file to write", 1),
                    Set.of("--plain", "--yes", "--format", "--select", "--tag", "--favorites", "--breached"), """
                    hatch export <file> [--format json|csv] [--plain] [--yes] [--breached <file>]
                      Writes ALL entries with their current passwords, encrypted with a
                      passphrase you choose (age format: open it with hatch import or age -d).
                      Readable only by you, never overwrites a file.
                      --format json  complete (default): every kind of entry with its fields,
                                     tags, previous passwords and tokens, as Bitwarden JSON;
                                     Bitwarden and hatch import read it. With the
                                     attachments (hatch import only); --plain leaves
                                     them out.
                      --format csv   Bitwarden CSV: logins and notes, for other managers
                                     (the default for a file named .csv or .csv.age)
                      --plain        in plain text instead (asks you to type the vault name)
                      --yes          do not ask: for the vault name (--plain), or to confirm
                                     the entries of a selection
                      --breached <file>  refuse an export passphrase found in a downloaded copy
                                         of Have I Been Pwned's Pwned Passwords (SHA-1, ordered
                                         by hash); not with --plain
                    hatch export <file> [--select <word> ...] [--tag <tag>] [--favorites] [--yes]
                      Writes only the chosen entries, e.g. to give some logins to someone:
                      complete and encrypted as above, chosen like hatch list does. It shows
                      them and asks before writing. Always encrypted (no --plain, no CSV):
                      the file is meant to be handed over, so give the passphrase separately.
                      The other person imports it with hatch import or in the Hatchlock app.
                      --select <word> ...  entries that contain every word
                      --tag <tag>          entries with this tag
                      --favorites          only favourites"""),
            vaultCommand("export-csv", new Needs("the file to write", 1), Set.of("--yes"), """
                    hatch export-csv <file> [--yes]
                      The same as hatch export <file> --plain: ALL entries with their passwords
                      in plain text (Bitwarden CSV, readable only by you, never overwrites a file).
                      --yes   do not ask you to type the vault name"""),
            vaultCommand("master", Set.of("--trash-backups", "--breached"), """
                    hatch master [--trash-backups] [--breached <file>]
                      Changes the master passphrase. No password changes. Copies of the vault made
                      before still open with the old one: it lists them and offers to move them to
                      the trash folder (--trash-backups: without asking).
                      --breached <file>   refuse a passphrase found in a downloaded copy of Have I
                                          Been Pwned's Pwned Passwords (SHA-1, ordered by hash); the
                                          file is searched in place; keep it on this computer (a network
                                          drive's server sees which parts are read)"""),
            vaultCommand("rekey", Set.of("--new-keyfile", "--no-keyfile", "--trash-backups", "--breached"), """
                    hatch rekey [--new-keyfile <file> | --no-keyfile] [--trash-backups] [--breached <file>]
                      Something leaked and a copy of the vault file may be elsewhere (sync, backups, a
                      lost laptop), or malware ran while it was unlocked: a new data key, a new master
                      passphrase and a new recovery code, in one step. Every password stays the same;
                      every entry goes on a rotation list (hatch rotation) of passwords to change at
                      their sites. Copies from before still open with the old secrets. The key file
                      stays, unless --new-keyfile replaces it or --no-keyfile removes it. Vaults with
                      passkeys: re-key in the web app.
                      --trash-backups   move the copies made before to the trash folder without asking
                      --breached <file> refuse a passphrase found in a downloaded copy of Have I
                                        Been Pwned's Pwned Passwords (SHA-1, ordered by hash); the
                                        file is searched in place; keep it on this computer (a network
                                        drive's server sees which parts are read)"""),
            vaultCommand("slots", Set.of("--yes"), """
                    hatch slots                  the ways to unlock the vault: master passphrase, recovery code,
                                                 passkeys and devices (Touch ID or Face ID of the native apps)
                    hatch slots remove <id>      remove a device that is lost, stolen or no longer used (asks for
                                                 the master passphrase; <id>: the 8 hex digits hatch slots shows)
                      --yes   remove: do not ask for confirmation
                      The device can no longer unlock the vault; copies made before still open with it.
                      If it may be in someone else's hands, also re-key the vault."""),
            vaultCommand("rotation", Set.of("--yes"), """
                    hatch rotation                 the entries still to rotate after a re-key
                    hatch rotation done <entry>    check one off: its password was changed at the site
                    hatch rotation forget [--yes]  once none is open: remove the previous passwords from
                                                   before the re-key, for good, and close the list"""),
            vaultCommand("keyfile", Set.of("--trash-backups"), """
                    hatch keyfile               show whether the vault uses a key file
                    hatch keyfile new <file>    write a new key file (works without a vault)
                    hatch keyfile on <file>     protect the vault with it - no password changes
                    hatch keyfile off           remove the protection - no password changes
                      --trash-backups   on and off: move the copies made before to the trash folder without asking
                      A key file is a second secret in a file, e.g. on a USB stick. Keep a backup."""),
            vaultCommand("sync", Set.of("--label", "--file", "--new-keyfile", "--at-once", "--yes"), """
                    hatch sync [status]          how this computer syncs the vault; does not look into the folder
                    hatch sync enable <folder> [<name>] [--label <computer>] [--yes]
                                                 sync the vault through an existing folder that your sync service
                                                 (Dropbox, iCloud Drive, Syncthing ...) or a network drive takes to
                                                 your other computers. It holds complete encrypted copies of the
                                                 vault, in a folder <name> in it (default: the name of the vault)
                    hatch sync join <folder> [--label <computer>] [--file <file>]
                                                 on another computer: add the vault from its own folder (the <name>
                                                 folder inside the sync folder), as the vault of --vault
                    hatch sync now               take in the changes of the others, bring this computer's there
                    hatch sync devices           the computers that sync the vault
                    hatch sync devices remove <computer> [--at-once] [--yes]
                                                 remove another one for good, by its name or id: one that is sold,
                                                 broken or lost. In someone else's hands it can still open its
                                                 copies: then also re-key the vault
                    hatch sync conflicts         entries that were changed on two computers: both versions are kept
                    hatch sync rekeyed [--file <file>] [--new-keyfile <file>]
                                                 another computer re-keyed the vault: look at what it put into the
                                                 folder, then take it over, or keep the re-key of this computer
                    hatch sync ignore <file>     go on without a file with another key, if nobody re-keyed the vault
                    hatch sync leave [--at-once] [--yes]
                                                 stop on this computer; the vault stays
                      --label <computer>   the name of this computer for the others (asked for without it)
                      --file <file>        join, rekeyed: the file to open, if Hatchlock asks for one
                      --new-keyfile <file> rekeyed: the key file chosen at the re-key, if it is another one
                                           than that of this vault (--keyfile)
                      --at-once            leave: without a last sync, if the folder is gone; the others may miss
                                           the last changes made here. devices remove: also if the last changes
                                           of that computer could not be taken in
                      --yes                enable, leave, devices remove: do not ask for confirmation
                      On the command line a vault syncs only while hatch sync now runs; the app syncs by itself.
                      enable, join, now, rekeyed, ignore, leave and devices remove need a terminal. Unlock methods changed on another computer and
                      new computers are confirmed in the app."""),
            command("vaults", Set.of("--vault", "--yes"), """
                    hatch vaults                        list the vaults
                    hatch vaults rename <from> <to>
                    hatch vaults delete <name> [--yes]  move a vault to the trash folder
                    hatch vaults backup <name> [<folder>]
                                                        consistent copy, by default into
                                                        <vault folder>/backups
                    hatch vaults restore <file> [<name>]
                                                        take a vault file (a backup, a file from
                                                        the trash, a sync conflict copy) in as a
                                                        new vault; the file itself stays as it is
                      --vault <name or file.db>  the vault folder (default ~/.hatchlock;
                                                 hatch vaults shows the folder in use)
                      --yes                      delete without typing the vault name"""),
            command("passphrase", Set.of("--words"), """
                    hatch passphrase [--words <n>]
                      Suggests a master passphrase: random words from the EFF word list, with its
                      exact strength. Write it down and keep it safe. Works without a vault.
                      --words <n>   5 to 10 words (default 6, about 77.5 bits)"""),
            command("token", Set.of(), """
                    hatch token
                      Generates tokens, shows the password of a token
                      (interactive, without a vault)."""),
            command("browser", Set.of("--dev"), """
                    hatch browser [status]       the browsers of this user and whether the Hatchlock
                                                 extension may connect to this installation
                    hatch browser setup          register the browser connection (native messaging host)
                                                 for every browser found: Chrome, Edge, Brave, Chromium,
                                                 Firefox. Only for your user, no administrator rights;
                                                 refused if others could change the installation
                    hatch browser setup --dev    for developers of the extension: register its unpacked
                                                 development build instead (public ids; development
                                                 machines only)
                    hatch browser remove         remove the registration from every browser
                      Works without a vault. Pairing a browser happens in the app."""),
            command("help", Set.of(), """
                    hatch help [<command>]
                      Shows the help, for one command or for all.""")
    ).collect(Collectors.toUnmodifiableMap(Command::name, command -> command));

    private Commands() {
    }

    private static Command command(String name, Set<String> options, String usage) {
        return new Command(name, options, usage, null, 0);
    }

    private static Command vaultCommand(String name, Set<String> options, String usage) {
        return vaultCommand(name, NOTHING, options, usage);
    }

    private static Command vaultCommand(String name, Needs needs, Set<String> options, String usage) {
        return new Command(name, Stream.concat(options.stream(), VAULT.stream()).collect(Collectors.toUnmodifiableSet()),
                usage + "\n  --vault <name>   another vault (default: vault); --keyfile <file>  its key file",
                needs.what(), needs.minimum());
    }

    /** Every command. */
    static java.util.Collection<Command> all() {
        return COMMANDS.values();
    }

    public static Optional<Command> find(String name) {
        return Optional.ofNullable(COMMANDS.get(name));
    }

    /**
     * Checks that every given option belongs to the command.
     *
     * @throws IllegalArgumentException for an unknown command, an option the command does not
     *                                  take or missing arguments (before the vault is opened); the
     *                                  message names it and shows the command's usage
     */
    public static Command check(Arguments args) {
        Command command = find(args.command()).orElseThrow(() -> new IllegalArgumentException(
                "Unknown command \"" + args.command() + "\"."));
        List<String> foreign = args.options().stream()
                .filter(option -> !option.equals("--help") && !command.options().contains(option))
                .collect(Collectors.toCollection(TreeSet::new)).stream().toList();
        if (!foreign.isEmpty()) {
            String name = command.name().isEmpty() ? "hatch (the browser app)" : "hatch " + command.name();
            throw new IllegalArgumentException(String.join(", ", foreign)
                    + (foreign.size() == 1 ? " does" : " do") + " not apply to " + name + ".\n\n" + command.usage());
        }
        if (args.positional().size() < command.minimum() && !args.flag("--help")) {
            throw new IllegalArgumentException("hatch " + command.name() + " needs " + command.needs() + ".\n\n"
                    + command.usage());
        }
        return command;
    }
}
