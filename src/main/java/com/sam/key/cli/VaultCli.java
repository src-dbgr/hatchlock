package com.sam.key.cli;

import com.sam.key.crypto.KeyFile;
import com.sam.key.crypto.Secret;
import com.sam.key.password.CharacterClass;
import com.sam.key.password.Password;
import com.sam.key.password.PasswordPolicy;
import com.sam.key.token.InvalidTokenException;
import com.sam.key.token.TokenCodec;
import com.sam.key.vault.Entry;
import com.sam.key.vault.EntryDraft;
import com.sam.key.vault.KeyFileRequiredException;
import com.sam.key.vault.MasterRequiredException;
import com.sam.key.vault.VaultCorruptedException;
import com.sam.key.vault.VaultService;
import com.sam.key.vault.VaultStorageException;
import com.sam.key.vault.WrongKeyFileException;
import com.sam.key.vault.WrongMasterException;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Locale;
import java.util.NoSuchElementException;

/**
 * The vault from the command line: a second client of the same {@link VaultService} as
 * the web app, but entirely inside the hardened JVM (no browser, no JavaScript strings).
 * <pre>
 *   spm init                         create the vault
 *   spm list [search]                list entries
 *   spm get &lt;search&gt;                 show a password (masked unless --show)
 *   spm add &lt;site&gt; [options]         new entry with a generated password
 *   spm rotate &lt;search&gt; [options]    new password, the old one goes into the history
 *   spm rm &lt;search&gt;                  delete an entry
 *   spm import &lt;site&gt; &lt;token&gt;        entry for an existing spm1: token
 *   spm keyfile [new|on|off] ...     optional key file (second factor)
 * </pre>
 * Every command that reads entries asks for the master passphrase, since the entries are
 * encrypted. Contains no cryptography.
 */
public final class VaultCli {

    public static final int OK = 0;
    public static final int FAILED = 1;

    private static final DateTimeFormatter DATE = DateTimeFormatter.ofPattern("yyyy-MM-dd").withZone(ZoneId.systemDefault());

    private final Terminal terminal;
    private final VaultService vault;
    private final SecureRandom random;
    /** --keyfile of the current command, null if not given */
    private Path keyFilePath;

    public VaultCli(Terminal terminal, VaultService vault, SecureRandom random) {
        this.terminal = terminal;
        this.vault = vault;
        this.random = random;
    }

    /** Runs one command and returns the exit code. */
    public int run(Arguments args) {
        keyFilePath = args.value("--keyfile").map(Path::of).orElse(null);
        try {
            switch (args.command()) {
                case "init" -> init();
                case "list" -> list(args.rest());
                case "get" -> get(args);
                case "add" -> add(args);
                case "rotate" -> rotate(args);
                case "rm" -> remove(args);
                case "import" -> importToken(args);
                case "keyfile" -> keyFile(args);
                default -> throw new IllegalArgumentException("Unknown command \"" + args.command() + "\" - see --help");
            }
            return OK;
        } catch (WrongMasterException e) {
            terminal.error("Wrong master passphrase.");
        } catch (WrongKeyFileException e) {
            terminal.error("Wrong key file - it does not belong to this vault.");
        } catch (KeyFileRequiredException e) {
            terminal.error("This vault is protected with a key file. Add --keyfile <file>.");
        } catch (VaultCorruptedException e) {
            terminal.error("The vault data failed its integrity check - it may have been tampered with.");
        } catch (VaultStorageException e) {
            terminal.error("The vault could not be read or written: " + e.getMessage());
        } catch (InvalidTokenException | IllegalArgumentException | IllegalStateException | NoSuchElementException e) {
            terminal.error(e.getMessage());
        } catch (Terminal.EndOfInputException e) {
            terminal.error("Input ended unexpectedly.");
        } finally {
            vault.lock();
        }
        return FAILED;
    }

    // ---- commands ----

    private void init() {
        if (vault.state() != VaultService.State.UNINITIALIZED) {
            throw new IllegalStateException("The vault already exists.");
        }
        Prompts.requireHeapFor(vault.kdfParameters());
        terminal.info("Choose your master passphrase. It cannot be recovered - several random words are best.");
        try (KeyFile keyFile = keyFilePath == null ? null : KeyFile.read(keyFilePath);
             Secret master = Prompts.newMaster(terminal)) {
            terminal.info("Creating the vault (Argon2id, " + vault.kdfParameters().memoryKiB() / 1024 + " MiB) ...");
            vault.create(master, keyFile);
        }
        terminal.info("Vault created" + (keyFilePath == null ? "." : ", protected with the key file " + keyFilePath + "."));
        terminal.info("Add an entry with: spm add <site> --user <name>");
    }

    private void list(String search) throws WrongMasterException, WrongKeyFileException {
        unlock();
        List<Entry> entries = matching(search);
        if (entries.isEmpty()) {
            terminal.info(search.isEmpty() ? "The vault is empty." : "No entry matches \"" + search + "\".");
            return;
        }
        int siteWidth = Math.max(4, entries.stream().mapToInt(e -> e.draft().site().length()).max().orElse(0));
        int userWidth = Math.max(8, entries.stream().mapToInt(e -> e.draft().username().length()).max().orElse(0));
        terminal.info(String.format("%-" + siteWidth + "s  %-" + userWidth + "s  %-22s  %s", "SITE", "USERNAME", "PASSWORD", "UPDATED"));
        for (Entry entry : entries) {
            terminal.info(String.format("%-" + siteWidth + "s  %-" + userWidth + "s  %-22s  %s",
                    entry.draft().site(), entry.draft().username(), summary(entry.token().policy()),
                    DATE.format(entry.updated())));
        }
    }

    private void get(Arguments args) throws WrongMasterException, WrongKeyFileException {
        unlock();
        Entry entry = select(requireSearch(args));
        int previous = args.intValue("--previous", -1);
        terminal.info(entry.draft().site() + (entry.draft().username().isEmpty() ? "" : "  ·  " + entry.draft().username()));
        try (Password password = previous < 0 ? vault.password(entry.id()) : vault.previousPassword(entry.id(), previous)) {
            terminal.secret(previous < 0 ? "Password:" : "Previous password " + previous + ":",
                    password.characters(), !args.flag("--show"));
        } catch (IndexOutOfBoundsException e) {
            throw new IllegalArgumentException("This entry has " + entry.history().size() + " previous password(s).", e);
        }
    }

    private void add(Arguments args) throws WrongMasterException, WrongKeyFileException {
        String site = args.positional().isEmpty() ? terminal.readLine("Site:") : args.rest();
        EntryDraft draft = new EntryDraft(site, args.value("--url").orElse(""),
                args.value("--user").orElse(""), args.value("--notes").orElse(""));
        PasswordPolicy policy = policy(args, PasswordPolicy.DEFAULT);
        Prompts.showStrength(terminal, policy);
        unlock();
        Entry entry = vault.add(draft, policy);
        terminal.info("Added " + entry.draft().site() + ".");
        showPassword(entry, args);
    }

    private void rotate(Arguments args) throws WrongMasterException, WrongKeyFileException {
        unlock();
        Entry entry = select(requireSearch(args));
        PasswordPolicy policy = policy(args, entry.token().policy());
        if (!confirmed(args, "Replace the password of " + entry.draft().site() + "? The old one stays in the history. [y/N]:")) {
            terminal.info("Nothing changed.");
            return;
        }
        Entry rotated = vault.rotate(entry.id(), policy);
        terminal.info("New password for " + rotated.draft().site() + ". Show the old one with: spm get "
                + rotated.draft().site() + " --previous 0");
        showPassword(rotated, args);
    }

    private void remove(Arguments args) throws WrongMasterException, WrongKeyFileException {
        unlock();
        Entry entry = select(requireSearch(args));
        if (!confirmed(args, "Delete " + entry.draft().site() + " permanently? [y/N]:")) {
            terminal.info("Nothing changed.");
            return;
        }
        vault.delete(entry.id());
        terminal.info("Deleted " + entry.draft().site() + ".");
    }

    private void importToken(Arguments args) throws WrongMasterException, WrongKeyFileException, InvalidTokenException {
        if (args.positional().size() != 2) {
            throw new IllegalArgumentException("Usage: spm import <site> <token>");
        }
        EntryDraft draft = new EntryDraft(args.positional().get(0), args.value("--url").orElse(""),
                args.value("--user").orElse(""), args.value("--notes").orElse(""));
        var token = TokenCodec.decode(args.positional().get(1));
        unlock();
        Entry entry;
        try {
            entry = vault.importToken(draft, token);
        } catch (MasterRequiredException e) {
            // a token created outside the vault: its key is derived once and kept in the vault's keyring
            Prompts.requireHeapFor(token.kdf());
            try (Secret master = Prompts.master(terminal)) {
                entry = vault.importToken(draft, token, master);
            }
        }
        terminal.info("Imported " + entry.draft().site() + ".");
    }

    /**
     * The optional key file: a second secret in a file. With it, a stolen vault file is
     * useless on its own. Turning it on or off changes no password.
     */
    private void keyFile(Arguments args) throws WrongMasterException, WrongKeyFileException {
        String action = args.positional().isEmpty() ? "" : args.positional().getFirst();
        switch (action) {
            case "" -> {
                if (vault.state() == VaultService.State.UNINITIALIZED) {
                    throw new IllegalStateException("There is no vault yet. Create one with: spm init");
                }
                terminal.info(vault.requiresKeyFile()
                        ? "This vault is protected with a key file. Open it with --keyfile <file>."
                        : "This vault has no key file. Add one with: spm keyfile new <file>, then spm keyfile on <file>");
                terminal.info("A key file is a second secret kept in a file, e.g. on a USB stick. With it, a stolen vault");
                terminal.info("file is useless on its own - nobody can test guesses of your master passphrase without it.");
                terminal.info("Without the key file you cannot open the vault, so keep a backup. Passwords never change.");
            }
            case "new" -> {
                Path file = Path.of(requireFileArgument(args, "spm keyfile new <file>"));
                try (KeyFile created = KeyFile.generate(random)) {
                    created.write(file);
                }
                terminal.info("Key file written to " + file + " (readable only by you).");
                terminal.warning("Keep a backup of it (second USB stick or a printout). Without it a protected vault cannot be opened.");
                terminal.info("Protect the vault with it: spm keyfile on " + file);
            }
            case "on" -> {
                Path file = Path.of(requireFileArgument(args, "spm keyfile on <file>"));
                try (KeyFile keyFile = KeyFile.read(file)) {
                    unlock();
                    vault.enableKeyFile(keyFile);
                }
                terminal.info("The vault is now protected with " + file + ". No password changed.");
                terminal.info("From now on open it with --keyfile " + file);
            }
            case "off" -> {
                unlock();
                vault.disableKeyFile();
                terminal.info("Key file protection removed. No password changed; the master passphrase alone opens the vault.");
            }
            default -> throw new IllegalArgumentException("Usage: spm keyfile [new <file> | on <file> | off]");
        }
    }

    private static String requireFileArgument(Arguments args, String usage) {
        if (args.positional().size() != 2) {
            throw new IllegalArgumentException("Usage: " + usage);
        }
        return args.positional().get(1);
    }

    // ---- helpers ----

    private void unlock() throws WrongMasterException, WrongKeyFileException {
        switch (vault.state()) {
            case UNINITIALIZED -> throw new IllegalStateException("There is no vault yet. Create one with: spm init");
            case UNLOCKED -> {
                return;
            }
            case LOCKED -> {
                Prompts.requireHeapFor(vault.kdfParameters());
                if (vault.requiresKeyFile() && keyFilePath == null) {
                    throw new KeyFileRequiredException();
                }
                try (KeyFile keyFile = vault.requiresKeyFile() ? KeyFile.read(keyFilePath) : null;
                     Secret master = Prompts.master(terminal)) {
                    vault.unlock(master, keyFile);
                }
            }
        }
    }

    /** Entries whose site, username, URL or notes contain the search text (case-insensitive). */
    private List<Entry> matching(String search) {
        String needle = search.toLowerCase(Locale.ROOT);
        return vault.entries().stream()
                .filter(e -> needle.isEmpty()
                        || e.draft().site().toLowerCase(Locale.ROOT).contains(needle)
                        || e.draft().username().toLowerCase(Locale.ROOT).contains(needle)
                        || e.draft().url().toLowerCase(Locale.ROOT).contains(needle)
                        || e.draft().notes().toLowerCase(Locale.ROOT).contains(needle))
                .toList();
    }

    /**
     * Exactly one entry: an exact site match wins, a single match is taken, otherwise the
     * user chooses from a numbered list.
     */
    private Entry select(String search) {
        List<Entry> candidates = matching(search);
        List<Entry> exact = candidates.stream().filter(e -> e.draft().site().equalsIgnoreCase(search)).toList();
        if (exact.size() == 1) {
            return exact.getFirst();
        }
        if (candidates.isEmpty()) {
            throw new NoSuchElementException("No entry matches \"" + search + "\".");
        }
        if (candidates.size() == 1) {
            return candidates.getFirst();
        }
        for (int i = 0; i < candidates.size(); i++) {
            Entry e = candidates.get(i);
            terminal.info(String.format("%2d  %s%s", i + 1, e.draft().site(),
                    e.draft().username().isEmpty() ? "" : "  ·  " + e.draft().username()));
        }
        String answer = terminal.readLine("Choose [1-" + candidates.size() + "]:");
        try {
            return candidates.get(Integer.parseInt(answer) - 1);
        } catch (NumberFormatException | IndexOutOfBoundsException e) {
            throw new IllegalArgumentException("Please choose a number between 1 and " + candidates.size() + ".", e);
        }
    }

    private static String requireSearch(Arguments args) {
        if (args.positional().isEmpty()) {
            throw new IllegalArgumentException("Which entry? Example: spm " + args.command() + " github");
        }
        return args.rest();
    }

    private static PasswordPolicy policy(Arguments args, PasswordPolicy defaults) {
        int length = args.intValue("--length", defaults.length());
        return new PasswordPolicy(length, args.value("--classes").map(CharacterClass::parse).orElse(defaults.classes()));
    }

    private boolean confirmed(Arguments args, String question) {
        return args.flag("--yes") || terminal.readLine(question).equalsIgnoreCase("y");
    }

    private void showPassword(Entry entry, Arguments args) {
        terminal.info("Token:    " + TokenCodec.encode(entry.token()));
        try (Password password = vault.password(entry.id())) {
            terminal.secret("Password:", password.characters(), !args.flag("--show"));
        }
    }

    private static String summary(PasswordPolicy policy) {
        return String.format("%d · %s · %.0f bits", policy.length(), CharacterClass.shortcuts(policy.classes()), policy.entropyBits());
    }
}
