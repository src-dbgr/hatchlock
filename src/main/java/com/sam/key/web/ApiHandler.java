package com.sam.key.web;

import com.sam.key.crypto.KdfParameters;
import com.sam.key.crypto.KeyFile;
import com.sam.key.crypto.MasterPassphrase;
import com.sam.key.crypto.Secret;
import com.sam.key.password.CharacterClass;
import com.sam.key.password.Password;
import com.sam.key.password.PasswordPolicy;
import com.sam.key.token.InvalidTokenException;
import com.sam.key.token.Token;
import com.sam.key.token.TokenCodec;
import com.sam.key.vault.Entry;
import com.sam.key.vault.EntryDraft;
import com.sam.key.vault.KeyFileRequiredException;
import com.sam.key.vault.SwitchableVault;
import com.sam.key.vault.VaultDirectory;
import com.sam.key.vault.VaultLock;
import com.sam.key.vault.VaultCorruptedException;
import com.sam.key.vault.VaultService;
import com.sam.key.vault.VaultStorageException;
import com.sam.key.vault.WrongKeyFileException;
import com.sam.key.vault.WrongMasterException;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;

import java.io.IOException;
import java.nio.file.Path;
import java.security.SecureRandom;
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

    private final VaultService vault;
    private final int idleLockSeconds;
    private final Runnable onQuit;
    private final SecureRandom random;
    /** key file given with --keyfile at start, re-read for every unlock; null if none */
    private final Path preloadedKeyFile;
    /** vault selection, if the app manages several vaults; null otherwise */
    private final SwitchableVault vaults;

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

    record StateDto(String state, KdfDto kdf, int idleLockSeconds, int minMasterLength, KeyFileDto keyFile,
                    VaultNameDto vault) {
    }

    record VaultsDto(String current, List<VaultNameDto> vaults, String directory) {
    }

    record StrengthDto(double entropyBits, double groverBits, boolean recommended) {
    }

    record EntryDto(String id, String site, String url, String username, String notes, String token,
                    PolicyDto policy, double entropyBits, int historyCount, String created, String updated) {

        static EntryDto of(Entry entry) {
            EntryDraft draft = entry.draft();
            PasswordPolicy policy = entry.token().policy();
            return new EntryDto(entry.id().toString(), draft.site(), draft.url(), draft.username(), draft.notes(),
                    TokenCodec.encode(entry.token()), PolicyDto.of(policy), round(policy.entropyBits()),
                    entry.history().size(), entry.created().toString(), entry.updated().toString());
        }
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
        } catch (WrongMasterException e) {
            Http.sendError(exchange, 401, "Wrong master passphrase", "WRONG_MASTER");
        } catch (WrongKeyFileException e) {
            Http.sendError(exchange, 401, "Wrong key file", "WRONG_KEY_FILE");
        } catch (KeyFileRequiredException e) {
            Http.sendError(exchange, 400, "This vault needs its key file", "KEY_FILE_REQUIRED");
        } catch (InvalidTokenException e) {
            Http.sendError(exchange, 400, e.getMessage());
        } catch (NoSuchElementException e) {
            Http.sendError(exchange, 404, "Entry not found");
        } catch (IndexOutOfBoundsException e) {
            Http.sendError(exchange, 404, "No such previous password");
        } catch (VaultCorruptedException e) {
            Http.sendError(exchange, 500, "The vault data failed its integrity check - it may have been tampered with");
        } catch (VaultStorageException e) {
            Http.sendError(exchange, 500, "The vault database could not be accessed");
        } catch (IllegalArgumentException e) {
            Http.sendError(exchange, 400, e.getMessage());
        } catch (IllegalStateException e) {
            switch (vault.state()) {
                case UNINITIALIZED -> Http.sendError(exchange, 409, "The vault does not exist yet");
                case LOCKED -> Http.sendError(exchange, 423, "Vault is locked");
                case UNLOCKED -> Http.sendError(exchange, 409, e.getMessage());
            }
        } catch (RuntimeException e) {
            // Never leak internals (stack traces, paths) to the client
            Http.sendError(exchange, 500, "Internal error");
        }
    }

    private void route(HttpExchange exchange, String method, String path)
            throws IOException, WrongMasterException, WrongKeyFileException, InvalidTokenException {
        switch (method + " " + path) {
            case "GET /api/state" -> Http.sendJson(exchange, 200, state());
            case "POST /api/vault" -> createVault(exchange);
            case "POST /api/unlock" -> unlock(exchange);
            case "POST /api/lock" -> {
                vault.lock();
                Http.sendNoContent(exchange);
            }
            case "POST /api/quit" -> {
                vault.lock();
                Http.sendNoContent(exchange);
                onQuit.run();
            }
            case "GET /api/entries" -> Http.sendJson(exchange, 200, entries());
            case "POST /api/entries" -> createEntry(exchange);
            case "POST /api/entries/import" -> importEntry(exchange);
            case "POST /api/policy" -> strength(exchange);
            case "POST /api/keyfile/new" -> newKeyFile(exchange);
            case "PUT /api/vault/keyfile" -> enableKeyFile(exchange);
            case "GET /api/vaults" -> Http.sendJson(exchange, 200, vaultList());
            case "POST /api/vaults/open" -> switchVault(exchange, false);
            case "POST /api/vaults" -> switchVault(exchange, true);
            case "DELETE /api/vault/keyfile" -> {
                requireUnlocked();
                vault.disableKeyFile();
                Http.sendNoContent(exchange);
            }
            default -> routeEntry(exchange, method, path);
        }
    }

    private void routeEntry(HttpExchange exchange, String method, String path) throws IOException {
        Matcher matcher = ENTRY_PATH.matcher(path);
        if (!matcher.matches()) {
            Http.sendError(exchange, 404, "Not found");
            return;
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
                new VaultNameDto(vaults == null ? VaultDirectory.DEFAULT_NAME : vaults.currentName()));
    }

    private void createVault(HttpExchange exchange) throws IOException {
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
        if (vault.state() == VaultService.State.UNINITIALIZED) {
            Http.sendError(exchange, 409, "The vault does not exist yet");
            return;
        }
        try (UnlockRequest request = readUnlockRequest(exchange)) {
            vault.unlock(request.master(), request.keyFile());
        }
        Http.sendNoContent(exchange);
    }

    private VaultsDto vaultList() {
        requireVaults();
        return new VaultsDto(vaults.currentName(), vaults.names().stream().map(VaultNameDto::new).toList(),
                vaults.directory().path().toString());
    }

    /** Switches to an existing vault, or ({@code createNew}) to a new one that does not exist yet. */
    private void switchVault(HttpExchange exchange, boolean createNew) throws IOException {
        requireVaults();
        VaultNameDto request = Http.readJson(exchange, VaultNameDto.class);
        try {
            if (createNew) {
                vaults.openNew(request.name());
            } else {
                vaults.open(request.name());
            }
        } catch (NoSuchElementException e) {
            Http.sendError(exchange, 404, e.getMessage(), "NO_SUCH_VAULT");
            return;
        } catch (VaultLock.VaultInUseException e) {
            Http.sendError(exchange, 409, request.name() + " is open in another instance (browser app or command line)",
                    "VAULT_IN_USE");
            return;
        } catch (SwitchableVault.VaultExistsException e) {
            Http.sendError(exchange, 409, e.getMessage(), "VAULT_EXISTS");
            return;
        }
        Http.sendNoContent(exchange);
    }

    private void requireVaults() {
        if (vaults == null) {
            throw new NoSuchElementException("Vault selection is not available");
        }
    }

    private void newKeyFile(HttpExchange exchange) throws IOException {
        try (KeyFile keyFile = KeyFile.generate(random)) {
            Http.send(exchange, 200, "text/plain; charset=utf-8", keyFile.encode()); // the byte[] is wiped
        }
    }

    private void enableKeyFile(HttpExchange exchange) throws IOException {
        requireUnlocked();
        Http.requireContentType(exchange, "application/octet-stream");
        byte[] text = Http.readBody(exchange);
        try (KeyFile keyFile = KeyFile.parse(text)) {
            vault.enableKeyFile(keyFile);
        } finally {
            Arrays.fill(text, (byte) 0);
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

    private void requireUnlocked() {
        if (vault.state() != VaultService.State.UNLOCKED) {
            throw new IllegalStateException("Vault is locked");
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

    private static double round(double bits) {
        return Math.round(bits * 10) / 10.0;
    }
}
