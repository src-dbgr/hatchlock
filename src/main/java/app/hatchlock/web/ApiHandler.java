package app.hatchlock.web;

import app.hatchlock.Version;
import app.hatchlock.age.AgeException;
import app.hatchlock.age.AgeFile;
import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.KeyFile;
import app.hatchlock.crypto.MasterPassphrase;
import app.hatchlock.crypto.PassphraseGenerator;
import app.hatchlock.crypto.Secret;
import app.hatchlock.importer.CsvExport;
import app.hatchlock.importer.CsvImport;
import app.hatchlock.importer.CsvReader;
import app.hatchlock.importer.ImportPlan;
import app.hatchlock.importer.ImportReport;
import app.hatchlock.importer.ImportedLogin;
import app.hatchlock.password.CharacterClass;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.token.InvalidTokenException;
import app.hatchlock.token.Token;
import app.hatchlock.token.TokenCodec;
import app.hatchlock.vault.CurrentVaultException;
import app.hatchlock.vault.DuplicateMode;
import app.hatchlock.vault.Entry;
import app.hatchlock.vault.EntryDraft;
import app.hatchlock.vault.KeyFileRequiredException;
import app.hatchlock.vault.MasterRequiredException;
import app.hatchlock.vault.NoKeyFileException;
import app.hatchlock.vault.SameMasterException;
import app.hatchlock.vault.SwitchableVault;
import app.hatchlock.vault.UnfinishedTransactionException;
import app.hatchlock.vault.VaultCorruptedException;
import app.hatchlock.vault.VaultDirectory;
import app.hatchlock.vault.VaultExistsException;
import app.hatchlock.vault.VaultFormat;
import app.hatchlock.vault.VaultInUseException;
import app.hatchlock.vault.VaultNotFoundException;
import app.hatchlock.vault.VaultService;
import app.hatchlock.vault.VaultStorageException;
import app.hatchlock.vault.VaultTooNewException;
import app.hatchlock.vault.WrongKeyFileException;
import app.hatchlock.vault.WrongMasterException;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;

import java.io.IOException;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The JSON API described in docs/API.md. Translates HTTP to {@link VaultService} calls
 * and exceptions to status codes; contains no cryptography.
 * <p>
 * Secrets never become Strings here: the master passphrase is read as raw bytes into a
 * {@link Secret}, and passwords are written as raw bytes from the {@link Password}'s
 * {@code char[]}.
 */
final class ApiHandler implements HttpHandler {

    private static final Pattern ENTRY_PATH = Pattern.compile("/api/entries/([0-9a-fA-F-]{36})(/rotate|/password)?");
    private static final Pattern HISTORY_QUERY = Pattern.compile("history=(\\d{1,2})");
    private static final Pattern WORDS_QUERY = Pattern.compile("words=([1-9]\\d?)");

    private final VaultService vault;
    private final int idleLockSeconds;
    private final Runnable onQuit;
    private final SecureRandom random;
    /** key file given with --keyfile at start, re-read for every unlock; null if none */
    private final Path preloadedKeyFile;
    /** vault selection, if the app manages several vaults; null otherwise */
    private final SwitchableVault vaults;
    /** scrypt work factor of encrypted exports; lower only in tests */
    private volatile int exportLogN = AgeFile.DEFAULT_LOG_N;

    ApiHandler(VaultService vault, int idleLockSeconds, Runnable onQuit, SecureRandom random, Path preloadedKeyFile) {
        this.vault = vault;
        this.idleLockSeconds = idleLockSeconds;
        this.onQuit = onQuit;
        this.random = random;
        this.preloadedKeyFile = preloadedKeyFile;
        this.vaults = vault instanceof SwitchableVault switchable ? switchable : null;
    }

    // ---- request and response bodies (see docs/API.md) ----

    record PolicyDto(int length, String classes) {
        PasswordPolicy toPolicy() {
            if (classes == null) {
                throw new IllegalArgumentException("Character classes are required");
            }
            return new PasswordPolicy(length, CharacterClass.parse(classes));
        }

        static PolicyDto of(PasswordPolicy policy) {
            return new PolicyDto(policy.length(), CharacterClass.shortcuts(policy.classes()));
        }
    }

    record CreateEntryRequest(String site, String url, String username, String notes, PolicyDto policy) {
    }

    record ImportEntryRequest(String site, String url, String username, String notes, String token) {
    }

    record UpdateEntryRequest(String site, String url, String username, String notes) {
    }

    record RotateRequest(PolicyDto policy) {
    }

    record KdfDto(int memoryMiB, int iterations, int parallelism) {
    }

    record KeyFileDto(boolean required, boolean preloaded) {
    }

    record VaultNameDto(String name) {
    }

    /**
     * A vault of a newer format (state {@code TOO_NEW}): its format, the first version that reads
     * it (null if this build does not know), the message to show, and backups that a newer
     * version wrote before it updated the vault (they open with this version).
     */
    record TooNewDto(int format, String requiredVersion, String message, List<String> backups) {
    }

    /**
     * {@code version} is null for a build without a version (see {@link Version}); {@code tooNew}
     * is set only in the state {@code TOO_NEW}.
     */
    record StateDto(String state, KdfDto kdf, int idleLockSeconds, int minMasterLength, KeyFileDto keyFile,
                    VaultNameDto vault, String version, TooNewDto tooNew) {
    }

    /** A possible sync conflict copy: its file name in the vault folder, and the vault it may be a copy of (or null). */
    record ConflictCopyDto(String file, String vault) {
    }

    record VaultsDto(String current, List<VaultNameDto> vaults, String directory, List<ConflictCopyDto> conflictCopies) {
    }

    record StrengthDto(double entropyBits, double groverBits, boolean recommended) {
    }

    /** An entry, never with a password; token, policy and entropyBits are null for a STORED entry. */
    record EntryDto(String id, String site, String url, String username, String notes, String kind, String token,
                    PolicyDto policy, Double entropyBits, int historyCount, String created, String updated) {

        static EntryDto of(Entry entry) {
            EntryDraft draft = entry.draft();
            Token token = entry.token();
            PasswordPolicy policy = token == null ? null : token.policy();
            return new EntryDto(entry.id().toString(), draft.site(), draft.url(), draft.username(), draft.notes(),
                    entry.kind().name(), token == null ? null : TokenCodec.encode(token),
                    policy == null ? null : PolicyDto.of(policy), policy == null ? null : round(policy.entropyBits()),
                    entry.history().size(), entry.created().toString(), entry.updated().toString());
        }
    }

    record RenameVaultRequest(String from, String to) {
    }

    record TrashedDto(String trashedTo) {
    }

    record BackupDto(String file) {
    }

    record CsvItemDto(String site, String username, String url, boolean duplicate) {
    }

    record CsvPreviewDto(String format, int count, int duplicates, int skipped, List<String> warnings,
                         List<CsvItemDto> items) {
    }

    record CsvImportDto(int imported, int duplicatesSkipped, int skipped, List<String> warnings, int generated) {
    }

    // ---- dispatch ----

    @Override
    public void handle(HttpExchange exchange) throws IOException {
        String method = exchange.getRequestMethod();
        String path = exchange.getRequestURI().getRawPath();
        try {
            route(exchange, method, path);
        } catch (Http.BodyTooLargeException e) {
            Http.sendError(exchange, 413, "Request body too large");
        } catch (Http.UnsupportedMediaTypeException e) {
            Http.sendError(exchange, 415, e.getMessage());
        } catch (NotUnlockedException e) {
            if (e.state == VaultService.State.TOO_NEW) {
                sendTooNew(exchange, vault.tooNewFormat());
            } else if (e.state == VaultService.State.UNINITIALIZED) {
                Http.sendError(exchange, 409, "The vault does not exist yet");
            } else {
                Http.sendError(exchange, 423, "Vault is locked");
            }
        } catch (NotFoundException e) {
            Http.sendError(exchange, 404, "Not found");
        } catch (WrongMasterException e) {
            Http.sendError(exchange, 401, "Wrong master passphrase", "WRONG_MASTER");
        } catch (WrongKeyFileException e) {
            Http.sendError(exchange, 401, "Wrong key file", "WRONG_KEY_FILE");
        } catch (KeyFileRequiredException e) {
            Http.sendError(exchange, 400, "This vault needs its key file", "KEY_FILE_REQUIRED");
        } catch (MasterRequiredException e) {
            Http.sendError(exchange, 400, e.getMessage(), "MASTER_REQUIRED");
        } catch (VaultNotFoundException e) {
            Http.sendError(exchange, 404, e.getMessage(), "NO_SUCH_VAULT");
        } catch (VaultExistsException e) {
            Http.sendError(exchange, 409, e.getMessage(), "VAULT_EXISTS");
        } catch (VaultInUseException e) {
            Http.sendError(exchange, 409, "The vault is open in another instance (browser app or command line)",
                    "VAULT_IN_USE");
        } catch (CurrentVaultException e) {
            Http.sendError(exchange, 409, e.getMessage(), "CURRENT_VAULT");
        } catch (SameMasterException e) {
            Http.sendError(exchange, 400, e.getMessage(), "SAME_MASTER");
        } catch (NoKeyFileException e) {
            Http.sendError(exchange, 409, e.getMessage(), "NO_KEY_FILE");
        } catch (AgeException e) {
            Http.sendError(exchange, e.reason() == AgeException.Reason.WRONG_EXPORT_PASSPHRASE ? 401 : 400,
                    e.getMessage(), e.reason().name());
        } catch (InvalidTokenException e) {
            Http.sendError(exchange, 400, e.getMessage());
        } catch (NoSuchElementException e) {
            Http.sendError(exchange, 404, "Entry not found");
        } catch (IndexOutOfBoundsException e) {
            Http.sendError(exchange, 404, "No such previous password");
        } catch (VaultCorruptedException e) {
            Http.sendError(exchange, 500, "The vault data failed its integrity check - it may have been tampered with");
        } catch (VaultTooNewException e) {
            sendTooNew(exchange, e.format());
        } catch (UnfinishedTransactionException e) {
            Http.sendError(exchange, 409, e.getMessage(), "UNFINISHED_TRANSACTION");
        } catch (VaultStorageException e) {
            Http.sendError(exchange, 500, "The vault database could not be accessed");
        } catch (IllegalArgumentException e) {
            Http.sendError(exchange, 400, e.getMessage()); // validation messages say what is wrong
        } catch (IllegalStateException e) {
            // the vault refused an operation in its current state: it was locked meanwhile (auto-lock),
            // or the entry does not allow it (a GENERATED entry has no saved password to replace)
            switch (vault.state()) {
                case UNINITIALIZED -> Http.sendError(exchange, 409, "The vault does not exist yet");
                case LOCKED -> Http.sendError(exchange, 423, "Vault is locked");
                case UNLOCKED -> Http.sendError(exchange, 409, e.getMessage());
                case TOO_NEW -> sendTooNew(exchange, vault.tooNewFormat());
            }
        } catch (RuntimeException e) {
            // Never leak internals (stack traces, paths) to the client
            Http.sendError(exchange, 500, "Internal error");
        }
    }

    /** {@code 409 VAULT_TOO_NEW}: the current vault has a newer format; nothing was written. */
    private static void sendTooNew(HttpExchange exchange, int format) throws IOException {
        Http.sendError(exchange, 409, VaultFormat.tooNewMessage(format), "VAULT_TOO_NEW");
    }

    /**
     * An entry or key operation while the vault is not unlocked: 409 before it exists (or if it
     * is too new), 423 when locked.
     */
    private static final class NotUnlockedException extends RuntimeException {
        private final VaultService.State state;

        NotUnlockedException(VaultService.State state) {
            super("The vault is not unlocked", null, false, false);
            this.state = state;
        }
    }

    /** An unknown path, or an endpoint this server does not offer (vault selection of a single vault). */
    private static final class NotFoundException extends RuntimeException {
        NotFoundException() {
            super("Not found", null, false, false);
        }
    }

    private void route(HttpExchange exchange, String method, String path)
            throws IOException, WrongMasterException, WrongKeyFileException, InvalidTokenException, AgeException {
        switch (method + " " + path) {
            case "GET /api/state" -> Http.sendJson(exchange, 200, state());
            case "POST /api/vault" -> createVault(exchange);
            case "POST /api/unlock" -> unlock(exchange);
            case "POST /api/ping" -> Http.sendNoContent(exchange); // activity, see WebServer
            case "POST /api/lock" -> {
                vault.lockVault();
                Http.sendNoContent(exchange);
            }
            case "POST /api/quit" -> {
                vault.lockVault();
                Http.sendNoContent(exchange);
                onQuit.run();
            }
            case "GET /api/entries" -> Http.sendJson(exchange, 200, entries());
            case "POST /api/entries" -> createEntry(exchange);
            case "POST /api/entries/import" -> importEntry(exchange);
            case "POST /api/entries/import-with-master" -> importEntryWithMaster(exchange);
            case "POST /api/entries/stored" -> createStoredEntry(exchange);
            case "POST /api/import/csv" -> importCsv(exchange);
            case "POST /api/import/age" -> importAge(exchange);
            case "POST /api/export/age" -> exportAge(exchange);
            case "POST /api/export/csv" -> exportCsv(exchange);
            case "POST /api/vault/master" -> changeMaster(exchange);
            case "POST /api/policy" -> strength(exchange);
            case "POST /api/keyfile/new" -> newKeyFile(exchange);
            case "POST /api/passphrase" -> suggestPassphrase(exchange);
            case "PUT /api/vault/keyfile" -> enableKeyFile(exchange);
            case "GET /api/vaults" -> Http.sendJson(exchange, 200, vaultList());
            case "POST /api/vaults/open" -> switchVault(exchange, false);
            case "POST /api/vaults" -> switchVault(exchange, true);
            case "POST /api/vaults/rename" -> renameVault(exchange);
            case "POST /api/vaults/delete" -> deleteVault(exchange);
            case "POST /api/vaults/backup" -> backupVault(exchange);
            case "DELETE /api/vault/keyfile" -> disableKeyFile(exchange);
            default -> routeEntry(exchange, method, path);
        }
    }

    private void routeEntry(HttpExchange exchange, String method, String path) throws IOException {
        Matcher matcher = ENTRY_PATH.matcher(path);
        if (!matcher.matches()) {
            throw new NotFoundException();
        }
        UUID id = parseId(matcher.group(1));
        String action = matcher.group(2) == null ? "" : matcher.group(2);
        switch (method + " " + action) {
            case "PUT " -> updateEntry(exchange, id);
            case "DELETE " -> {
                requireUnlocked();
                vault.delete(id);
                Http.sendNoContent(exchange);
            }
            case "POST /rotate" -> rotate(exchange, id);
            case "POST /password" -> password(exchange, id);
            case "PUT /password" -> setStoredPassword(exchange, id);
            default -> Http.sendError(exchange, 405, "Method not allowed");
        }
    }

    // ---- handlers ----

    private StateDto state() {
        KdfParameters kdf = vault.kdfParameters();
        return new StateDto(vault.state().name(),
                new KdfDto(kdf.memoryKiB() / 1024, kdf.iterations(), kdf.parallelism()),
                idleLockSeconds, MasterPassphrase.MIN_CHARACTERS,
                new KeyFileDto(vault.requiresKeyFile(), preloadedKeyFile != null),
                new VaultNameDto(currentVaultName()), Version.current().orElse(null), tooNew());
    }

    private TooNewDto tooNew() {
        int format = vault.tooNewFormat();
        if (format == 0) {
            return null;
        }
        List<String> backups = vaults == null ? List.of()
                : VaultFormat.preUpdateBackups(vaults.directory(), vaults.currentName()).stream().map(Path::toString).toList();
        return new TooNewDto(format, VaultFormat.firstVersionFor(format).orElse(null), VaultFormat.tooNewMessage(format),
                backups);
    }

    /** The vault that is currently open (also told to a second start, see {@link InstanceFile}). */
    String currentVaultName() {
        return vaults == null ? VaultDirectory.DEFAULT_NAME : vaults.currentName();
    }

    private void createVault(HttpExchange exchange) throws IOException {
        if (vault.state() == VaultService.State.TOO_NEW) {
            throw new VaultTooNewException(vault.tooNewFormat());
        }
        if (vault.state() != VaultService.State.UNINITIALIZED) {
            Http.sendError(exchange, 409, "The vault already exists");
            return;
        }
        try (UnlockRequest request = readUnlockRequest(exchange)) {
            MasterPassphrase.requireStrongEnough(request.master());
            vault.create(request.master(), request.keyFile());
        }
        Http.sendNoContent(exchange);
    }

    private void unlock(HttpExchange exchange) throws IOException, WrongMasterException, WrongKeyFileException {
        if (vault.state() == VaultService.State.TOO_NEW) {
            throw new VaultTooNewException(vault.tooNewFormat()); // before the body is read
        }
        if (vault.state() == VaultService.State.UNINITIALIZED) {
            Http.sendError(exchange, 409, "The vault does not exist yet");
            return;
        }
        try (UnlockRequest request = readUnlockRequest(exchange)) {
            vault.unlockVault(request.master(), request.keyFile());
        }
        Http.sendNoContent(exchange);
    }

    private VaultsDto vaultList() {
        requireVaults();
        return new VaultsDto(vaults.currentName(), vaults.names().stream().map(VaultNameDto::new).toList(),
                vaults.directory().path().toString(), vaults.directory().conflictCopies().stream()
                .map(copy -> new ConflictCopyDto(copy.file().getFileName().toString(), copy.vault())).toList());
    }

    /** Switches to an existing vault, or ({@code createNew}) to a new one that does not exist yet. */
    private void switchVault(HttpExchange exchange, boolean createNew) throws IOException {
        requireVaults();
        VaultNameDto request = Http.readJson(exchange, VaultNameDto.class);
        if (createNew) {
            vaults.openNew(request.name());
        } else {
            vaults.open(request.name());
        }
        Http.sendNoContent(exchange);
    }

    private void renameVault(HttpExchange exchange) throws IOException {
        requireVaults();
        RenameVaultRequest request = Http.readJson(exchange, RenameVaultRequest.class);
        vaults.rename(request.from(), request.to());
        Http.sendNoContent(exchange);
    }

    private void deleteVault(HttpExchange exchange) throws IOException {
        requireVaults();
        VaultNameDto request = Http.readJson(exchange, VaultNameDto.class);
        Path trashed = vaults.delete(request.name()); // CurrentVaultException for the open vault
        Http.sendJson(exchange, 200, new TrashedDto(trashed.toString()));
    }

    private void backupVault(HttpExchange exchange) throws IOException {
        requireVaults();
        VaultNameDto request = Http.readJson(exchange, VaultNameDto.class);
        Path file = vaults.backup(request.name(), vaults.directory().backupFolder());
        Http.sendJson(exchange, 200, new BackupDto(file.toString()));
    }

    private void requireVaults() {
        if (vaults == null) {
            throw new NotFoundException();
        }
    }

    private void newKeyFile(HttpExchange exchange) throws IOException {
        try (KeyFile keyFile = KeyFile.generate(random)) {
            Http.send(exchange, 200, "text/plain; charset=utf-8", keyFile.encode()); // the byte[] is wiped
        }
    }

    /**
     * A suggested master passphrase (random words, see {@link PassphraseGenerator}). Like a
     * revealed password: raw UTF-8 in the body, never a String; the strength goes into headers.
     * Needs no vault: the create screen uses it before the vault exists.
     */
    private void suggestPassphrase(HttpExchange exchange) throws IOException {
        int words = wordCount(exchange.getRequestURI().getRawQuery());
        char[] passphrase;
        try {
            passphrase = new PassphraseGenerator(random).generate(words);
        } catch (IllegalStateException e) {
            // a missing or damaged word list; not a vault state (the generic handler would say so)
            Http.sendError(exchange, 500, e.getMessage());
            return;
        }
        try {
            exchange.getResponseHeaders().set("X-Passphrase-Words", Integer.toString(words));
            exchange.getResponseHeaders().set("X-Passphrase-Bits", Double.toString(round(PassphraseGenerator.entropyBits(words))));
            // raw bytes straight from the char[]; Http.send wipes the byte[] afterwards
            Http.send(exchange, 200, "text/plain; charset=utf-8", Secret.encodeUtf8(passphrase));
        } finally {
            Arrays.fill(passphrase, '\0');
        }
    }

    /** Frame: (1) the new key file text, (2) the current master passphrase. */
    private void enableKeyFile(HttpExchange exchange) throws IOException, WrongMasterException {
        requireUnlocked();
        try (SecretFrame frame = readFrame(exchange, 2);
             KeyFile keyFile = KeyFile.parse(frame.field(0));
             Secret master = frame.passphrase(1, "master passphrase")) {
            vault.enableKeyFile(keyFile, master);
        }
        Http.sendNoContent(exchange);
    }

    /** Frame: (1) the current master passphrase. */
    private void disableKeyFile(HttpExchange exchange) throws IOException, WrongMasterException {
        requireUnlocked();
        try (SecretFrame frame = readFrame(exchange, 1);
             Secret master = frame.passphrase(0, "master passphrase")) {
            vault.disableKeyFile(master);
        }
        Http.sendNoContent(exchange);
    }

    /** Changes the master passphrase: one vault call that checks the current one first (atomic). */
    private void changeMaster(HttpExchange exchange) throws IOException, WrongMasterException, WrongKeyFileException {
        requireUnlocked();
        try (SecretFrame frame = readFrame(exchange, 3);
             KeyFile keyFile = keyFileOf(frame, 0);
             Secret current = frame.passphrase(1, "current master passphrase");
             Secret next = frame.passphrase(2, "new master passphrase")) {
            MasterPassphrase.requireStrongEnough(next);
            vault.changeMaster(current, next, keyFile);
        }
        Http.sendNoContent(exchange);
    }

    private List<EntryDto> entries() {
        requireUnlocked();
        return vault.entries().stream().map(EntryDto::of).toList();
    }

    private void createEntry(HttpExchange exchange) throws IOException {
        requireUnlocked();
        CreateEntryRequest request = Http.readJson(exchange, CreateEntryRequest.class);
        PasswordPolicy policy = requirePolicy(request.policy());
        Entry entry = vault.add(new EntryDraft(request.site(), request.url(), request.username(), request.notes()), policy);
        Http.sendJson(exchange, 201, EntryDto.of(entry));
    }

    private void importEntry(HttpExchange exchange) throws IOException, InvalidTokenException {
        requireUnlocked();
        ImportEntryRequest request = Http.readJson(exchange, ImportEntryRequest.class);
        Token token = TokenCodec.decode(request.token());
        Entry entry = vault.importToken(new EntryDraft(request.site(), request.url(), request.username(), request.notes()), token);
        Http.sendJson(exchange, 201, EntryDto.of(entry));
    }

    /** Frame: (1) JSON as for POST /api/entries/import, (2) the master passphrase. */
    private void importEntryWithMaster(HttpExchange exchange) throws IOException, InvalidTokenException, WrongMasterException {
        requireUnlocked();
        try (SecretFrame frame = readFrame(exchange, 2)) {
            ImportEntryRequest request = Http.parseJson(frame.field(0), ImportEntryRequest.class);
            Token token = TokenCodec.decode(request.token());
            EntryDraft draft = new EntryDraft(request.site(), request.url(), request.username(), request.notes());
            try (Secret master = frame.passphrase(1, "master passphrase")) {
                Http.sendJson(exchange, 201, EntryDto.of(vault.importToken(draft, token, master)));
            }
        }
    }

    /** Frame: (1) JSON with the descriptive fields, (2) the password. */
    private void createStoredEntry(HttpExchange exchange) throws IOException {
        requireUnlocked();
        Entry entry;
        try (SecretFrame frame = readFrame(exchange, 2)) {
            UpdateEntryRequest request = Http.parseJson(frame.field(0), UpdateEntryRequest.class);
            EntryDraft draft = new EntryDraft(request.site(), request.url(), request.username(), request.notes());
            char[] password = frame.chars(1);
            try {
                entry = vault.addStored(draft, password);
            } finally {
                Arrays.fill(password, '\0');
            }
        }
        Http.sendJson(exchange, 201, EntryDto.of(entry));
    }

    /** Body: the new password as raw UTF-8. */
    private void setStoredPassword(HttpExchange exchange, UUID id) throws IOException {
        requireUnlocked();
        Http.requireContentType(exchange, "application/octet-stream");
        byte[] body = Http.readBody(exchange);
        char[] password = null;
        Entry entry;
        try {
            password = SecretFrame.decodeUtf8(body);
            entry = vault.setStoredPassword(id, password);
        } finally {
            Arrays.fill(body, (byte) 0);
            if (password != null) {
                Arrays.fill(password, '\0');
            }
        }
        Http.sendJson(exchange, 200, EntryDto.of(entry));
    }

    /**
     * CSV import (preview or import). The file bytes and every password are wiped; responses
     * never contain a password.
     */
    private void importCsv(HttpExchange exchange) throws IOException {
        requireUnlocked();
        Http.requireContentType(exchange, "application/octet-stream");
        CsvQuery query = CsvQuery.parse(exchange.getRequestURI().getRawQuery());
        byte[] csv = Http.readBody(exchange, CsvReader.MAX_INPUT_BYTES);
        try {
            previewOrImport(exchange, query, csv);
        } finally {
            Arrays.fill(csv, (byte) 0);
        }
    }

    /**
     * Import of an encrypted export (an age file with a passphrase). Frame: (1) the export
     * passphrase, (2) the file. It is decrypted here, then previewed or imported exactly like a
     * CSV file; the decrypted CSV and the passphrase are wiped.
     */
    private void importAge(HttpExchange exchange) throws IOException, AgeException {
        requireUnlocked();
        Http.requireContentType(exchange, "application/octet-stream");
        CsvQuery query = CsvQuery.parse(exchange.getRequestURI().getRawQuery());
        byte[] body = Http.readBody(exchange, AgeFile.maxFileLength(CsvReader.MAX_INPUT_BYTES) + 4096);
        byte[] csv = null;
        try (SecretFrame frame = SecretFrame.parse(body, 2)) {
            Arrays.fill(body, (byte) 0);
            if (frame.isEmpty(0)) {
                throw new IllegalArgumentException("The export passphrase is required");
            }
            try (Secret passphrase = AgeFile.passphraseFromUtf8(frame.field(0).clone())) {
                csv = AgeFile.decrypt(frame.field(1), passphrase, CsvReader.MAX_INPUT_BYTES);
            }
            previewOrImport(exchange, query, csv);
        } finally {
            Arrays.fill(body, (byte) 0);
            if (csv != null) {
                Arrays.fill(csv, (byte) 0);
            }
        }
    }

    /** Preview or import of a CSV file (not modified; the caller wipes it). */
    private void previewOrImport(HttpExchange exchange, CsvQuery query, byte[] csv) throws IOException {
        try (ImportPlan plan = CsvImport.plan(csv, vault.entries(), query.duplicates())) {
            if (query.preview()) {
                List<CsvItemDto> items = new ArrayList<>(plan.count());
                for (int i = 0; i < plan.count(); i++) {
                    ImportedLogin login = plan.logins().get(i);
                    items.add(new CsvItemDto(login.site(), login.username(), login.url(), plan.isDuplicate(i)));
                }
                Http.sendJson(exchange, 200, new CsvPreviewDto(plan.format(), plan.count(), plan.duplicates(),
                        plan.skipped(), plan.warnings(), items));
                return;
            }
            ImportReport report = plan.importInto(vault); // one transaction
            Http.sendJson(exchange, 200, new CsvImportDto(report.imported(), report.duplicatesSkipped(), report.skipped(),
                    report.warnings(), report.generated()));
        }
    }

    /**
     * Encrypted export: every entry with its current password as Bitwarden CSV, encrypted to an
     * age file with the export passphrase. Frame: (1) the master passphrase, checked first (an
     * unattended unlocked vault must not hand out its passwords), (2) the export passphrase, at
     * least {@link AgeFile#MIN_PASSPHRASE_CHARACTERS} characters. The CSV is wiped; the file is
     * not secret without the passphrase.
     */
    private void exportAge(HttpExchange exchange) throws IOException, WrongMasterException {
        requireUnlocked();
        byte[] file;
        int count;
        try (SecretFrame frame = readFrame(exchange, 2);
             Secret master = frame.passphrase(0, "master passphrase")) {
            if (frame.isEmpty(1)) {
                throw new IllegalArgumentException("The export passphrase is required");
            }
            try (Secret passphrase = AgeFile.passphraseFromUtf8(frame.field(1).clone())) {
                AgeFile.requireStrongEnough(passphrase);
                vault.verifyMaster(master);
                List<Entry> entries = vault.entries();
                count = entries.size();
                byte[] csv = CsvExport.build(vault, entries);
                try {
                    file = AgeFile.encrypt(csv, passphrase, exportLogN, random);
                } finally {
                    Arrays.fill(csv, (byte) 0);
                }
            }
        }
        sendExport(exchange, "application/octet-stream", ".csv.age", count, file);
    }

    /**
     * Unencrypted export: the Bitwarden CSV in plain text. Frame: (1) the master passphrase,
     * checked first. The frontend makes the user type the vault name before it asks.
     */
    private void exportCsv(HttpExchange exchange) throws IOException, WrongMasterException {
        requireUnlocked();
        byte[] csv;
        int count;
        try (SecretFrame frame = readFrame(exchange, 1);
             Secret master = frame.passphrase(0, "master passphrase")) {
            vault.verifyMaster(master);
            List<Entry> entries = vault.entries();
            count = entries.size();
            csv = CsvExport.build(vault, entries);
        }
        sendExport(exchange, "text/csv; charset=utf-8", ".csv", count, csv); // wiped after sending
    }

    private void sendExport(HttpExchange exchange, String contentType, String extension, int count, byte[] body)
            throws IOException {
        exchange.getResponseHeaders().set("Content-Disposition", "attachment; filename=\"hatchlock-"
                + currentVaultName() + "-" + LocalDate.now() + extension + "\"");
        exchange.getResponseHeaders().set("X-Export-Entries", Integer.toString(count));
        Http.send(exchange, 200, contentType, body);
    }

    /** For tests: a lower scrypt work factor than {@link AgeFile#DEFAULT_LOG_N}. */
    void exportWorkFactor(int logN) {
        this.exportLogN = logN;
    }

    /** Query of POST /api/import/csv: {@code mode=preview|import}, optional {@code duplicates=skip|add}. */
    record CsvQuery(boolean preview, DuplicateMode duplicates) {

        static CsvQuery parse(String rawQuery) {
            String mode = null;
            DuplicateMode duplicates = null;
            for (String part : rawQuery == null || rawQuery.isEmpty() ? new String[0] : rawQuery.split("&", -1)) {
                int equals = part.indexOf('=');
                String key = equals < 0 ? part : part.substring(0, equals);
                String value = equals < 0 ? "" : part.substring(equals + 1);
                if (key.equals("mode") && mode == null && (value.equals("preview") || value.equals("import"))) {
                    mode = value;
                } else if (key.equals("duplicates") && duplicates == null) {
                    duplicates = DuplicateMode.parse(value);
                } else {
                    throw new IllegalArgumentException("Invalid query: use mode=preview or mode=import, "
                            + "optionally duplicates=skip or duplicates=add");
                }
            }
            if (mode == null) {
                throw new IllegalArgumentException("Invalid query: mode=preview or mode=import is required");
            }
            return new CsvQuery(mode.equals("preview"), duplicates == null ? DuplicateMode.SKIP : duplicates);
        }
    }

    private void updateEntry(HttpExchange exchange, UUID id) throws IOException {
        requireUnlocked();
        UpdateEntryRequest request = Http.readJson(exchange, UpdateEntryRequest.class);
        Entry entry = vault.update(id, new EntryDraft(request.site(), request.url(), request.username(), request.notes()));
        Http.sendJson(exchange, 200, EntryDto.of(entry));
    }

    private void rotate(HttpExchange exchange, UUID id) throws IOException {
        requireUnlocked();
        RotateRequest request = Http.readJson(exchange, RotateRequest.class);
        Http.sendJson(exchange, 200, EntryDto.of(vault.rotate(id, requirePolicy(request.policy()))));
    }

    private void password(HttpExchange exchange, UUID id) throws IOException {
        requireUnlocked();
        Integer historyIndex = historyIndex(exchange.getRequestURI().getRawQuery());
        try (Password password = historyIndex == null ? vault.password(id) : vault.previousPassword(id, historyIndex)) {
            // raw bytes straight from the char[]; Http.send wipes the byte[] afterwards
            Http.send(exchange, 200, "text/plain; charset=utf-8", Secret.encodeUtf8(password.characters()));
        }
    }

    private void strength(HttpExchange exchange) throws IOException {
        PasswordPolicy policy = requirePolicy(Http.readJson(exchange, PolicyDto.class));
        double bits = policy.entropyBits();
        Http.sendJson(exchange, 200, new StrengthDto(round(bits), round(bits / 2),
                bits >= PasswordPolicy.RECOMMENDED_ENTROPY_BITS));
    }

    // ---- helpers ----

    /** Master passphrase and optional key file of a create or unlock request. */
    private record UnlockRequest(Secret master, KeyFile keyFile) implements AutoCloseable {
        @Override
        public void close() {
            master.close();
            if (keyFile != null) {
                keyFile.close();
            }
        }
    }

    /**
     * Parses the unlock frame of docs/API.md: 2-byte length n, n bytes key file text, then the
     * passphrase. Raw bytes, never Strings; every buffer is wiped. Without a key file in the
     * request, the key file given at start (--keyfile) is used, if any.
     */
    private UnlockRequest readUnlockRequest(HttpExchange exchange) throws IOException {
        Http.requireContentType(exchange, "application/octet-stream");
        byte[] body = Http.readBody(exchange);
        byte[] keyText = null;
        byte[] passphrase = null;
        try {
            if (body.length < 2) {
                throw new IllegalArgumentException("The master passphrase is required");
            }
            int keyLength = ((body[0] & 0xFF) << 8) | (body[1] & 0xFF);
            if (keyLength > body.length - 2) {
                throw new IllegalArgumentException("Malformed request");
            }
            keyText = Arrays.copyOfRange(body, 2, 2 + keyLength);
            passphrase = Arrays.copyOfRange(body, 2 + keyLength, body.length);
            if (passphrase.length == 0) {
                throw new IllegalArgumentException("The master passphrase is required");
            }
            KeyFile keyFile = keyLength > 0 ? KeyFile.parse(keyText)
                    : preloadedKeyFile != null ? KeyFile.read(preloadedKeyFile) : null;
            try {
                return new UnlockRequest(Secret.fromUtf8Passphrase(passphrase), keyFile); // wipes passphrase
            } catch (RuntimeException e) {
                if (keyFile != null) {
                    keyFile.close();
                }
                throw e;
            }
        } finally {
            Arrays.fill(body, (byte) 0);
            if (keyText != null) {
                Arrays.fill(keyText, (byte) 0);
            }
            if (passphrase != null) {
                Arrays.fill(passphrase, (byte) 0);
            }
        }
    }

    /** Reads a secret frame of docs/API.md with exactly {@code fields} fields; the body is wiped. */
    private static SecretFrame readFrame(HttpExchange exchange, int fields) throws IOException {
        Http.requireContentType(exchange, "application/octet-stream");
        byte[] body = Http.readBody(exchange);
        try {
            return SecretFrame.parse(body, fields);
        } finally {
            Arrays.fill(body, (byte) 0);
        }
    }

    /** The key file of a frame field, else the one given at start (--keyfile), else null. */
    private KeyFile keyFileOf(SecretFrame frame, int index) {
        if (!frame.isEmpty(index)) {
            return KeyFile.parse(frame.field(index));
        }
        return preloadedKeyFile != null ? KeyFile.read(preloadedKeyFile) : null;
    }

    private void requireUnlocked() {
        VaultService.State state = vault.state();
        if (state != VaultService.State.UNLOCKED) {
            throw new NotUnlockedException(state);
        }
    }

    private static PasswordPolicy requirePolicy(PolicyDto policy) {
        if (policy == null) {
            throw new IllegalArgumentException("Policy is required");
        }
        return policy.toPolicy();
    }

    private static UUID parseId(String text) {
        try {
            return UUID.fromString(text);
        } catch (IllegalArgumentException e) {
            throw new NoSuchElementException("Entry not found");
        }
    }

    static Integer historyIndex(String query) {
        if (query == null || query.isEmpty()) {
            return null;
        }
        Matcher matcher = HISTORY_QUERY.matcher(query);
        if (!matcher.matches()) {
            throw new IllegalArgumentException("Invalid query");
        }
        return Integer.parseInt(matcher.group(1));
    }

    /** Query of POST /api/passphrase: none (the default) or {@code words=<n>}, 5 to 10. */
    static int wordCount(String query) {
        if (query == null || query.isEmpty()) {
            return PassphraseGenerator.DEFAULT_WORDS;
        }
        Matcher matcher = WORDS_QUERY.matcher(query);
        if (!matcher.matches()) {
            throw new IllegalArgumentException("Invalid query: use words=<n>");
        }
        int words = Integer.parseInt(matcher.group(1));
        PassphraseGenerator.requireWordCount(words);
        return words;
    }

    private static double round(double bits) {
        return Math.round(bits * 10) / 10.0;
    }
}
