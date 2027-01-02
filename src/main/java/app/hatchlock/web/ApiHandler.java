package app.hatchlock.web;

import app.hatchlock.Version;
import app.hatchlock.age.AgeException;
import app.hatchlock.age.AgeFile;
import app.hatchlock.bridge.BridgeService;
import app.hatchlock.bridge.host.BrowserHosts;
import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.KeyFile;
import app.hatchlock.crypto.MasterPassphrase;
import app.hatchlock.crypto.PassphraseGenerator;
import app.hatchlock.crypto.Secret;
import app.hatchlock.importer.BitwardenJsonExport;
import app.hatchlock.importer.CsvExport;
import app.hatchlock.importer.ExportWarnings;
import app.hatchlock.importer.ImportFile;
import app.hatchlock.importer.ImportPreview;
import app.hatchlock.importer.CsvReader;
import app.hatchlock.importer.ImportReport;
import app.hatchlock.message.Code;
import app.hatchlock.message.Coded;
import app.hatchlock.message.InvalidInputException;
import app.hatchlock.message.Notice;
import app.hatchlock.message.RefusedException;
import app.hatchlock.otp.Totp;
import app.hatchlock.password.CharacterClass;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.token.InvalidTokenException;
import app.hatchlock.token.Token;
import app.hatchlock.token.TokenCodec;
import app.hatchlock.sync.SyncSetupException;
import app.hatchlock.vault.AttachmentDamagedException;
import app.hatchlock.vault.AttachmentInfo;
import app.hatchlock.vault.CopyChangedException;
import app.hatchlock.vault.CopyUnfinishedException;
import app.hatchlock.vault.CurrentVaultException;
import app.hatchlock.vault.HeapCheck;
import app.hatchlock.vault.JoinChoiceException;
import app.hatchlock.vault.DuplicateMode;
import app.hatchlock.vault.Entry;
import app.hatchlock.vault.CardNumberHintChange;
import app.hatchlock.vault.EntryContent;
import app.hatchlock.vault.EntryDetails;
import app.hatchlock.vault.EntryDraft;
import app.hatchlock.vault.EntryField;
import app.hatchlock.vault.FieldDraft;
import app.hatchlock.vault.KeyFileRequiredException;
import app.hatchlock.vault.MasterRequiredException;
import app.hatchlock.vault.NoMasterException;
import app.hatchlock.vault.InvalidRecoveryCodeException;
import app.hatchlock.vault.NoRecoveryCodeException;
import app.hatchlock.vault.ReEntry;
import app.hatchlock.vault.ReadOnly;
import app.hatchlock.vault.RecoveryCodeExpiredException;
import app.hatchlock.vault.RecoveryCodeNotSavedException;
import app.hatchlock.vault.RecoveryCodeOffer;
import app.hatchlock.vault.RecoveryConfirmation;
import app.hatchlock.vault.RecoveryConfirmationException;
import app.hatchlock.vault.WrongRecoveryCodeException;
import app.hatchlock.vault.SlotSummary;
import app.hatchlock.vault.NoKeyFileException;
import app.hatchlock.vault.SameMasterException;
import app.hatchlock.vault.ForgetOutcome;
import app.hatchlock.vault.MergeOutcome;
import app.hatchlock.vault.RekeyOutcome;
import app.hatchlock.vault.RotationList;
import app.hatchlock.vault.SwitchableVault;
import app.hatchlock.vault.SyncOverview;
import app.hatchlock.vault.PasswordHealth;
import app.hatchlock.vault.TagRename;
import app.hatchlock.vault.UnfinishedTransactionException;
import app.hatchlock.vault.VaultCorruptedException;
import app.hatchlock.vault.VaultDirectory;
import app.hatchlock.vault.VaultExistsException;
import app.hatchlock.vault.VaultFormat;
import app.hatchlock.vault.VaultInUseException;
import app.hatchlock.vault.VaultNotFoundException;
import app.hatchlock.vault.VaultReadOnlyException;
import app.hatchlock.vault.VaultService;
import app.hatchlock.vault.VaultStorageException;
import app.hatchlock.vault.VaultTooNewException;
import app.hatchlock.vault.WrongKeyFileException;
import app.hatchlock.vault.WrongMasterException;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Optional;
import java.util.Set;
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

    private static final Pattern ENTRY_PATH = Pattern.compile(
            "/api/entries/([0-9a-fA-F-]{36})(/rotate|/password|/notes|/content|/trash|/restore|/keep-version"
                    + "|/delete-version)?");
    private static final Pattern FIELD_PATH = Pattern.compile(
            "/api/entries/([0-9a-fA-F-]{36})/fields(?:/([0-9a-fA-F-]{36})(/value|/code)?)?");
    private static final Pattern BROWSER_PATH = Pattern.compile(
            "/api/browsers/(pairings|confirmations|picks|health)/([0-9a-f]{16}|[0-9a-f]{32})(/allow|/refuse|/reprompt|/remove-pairing|/write|/identities|/choose|/cancel|/sites|/shown)?");
    private static final Pattern ROTATION_PATH = Pattern.compile("/api/rotation/([0-9a-fA-F-]{36})/done");
    private static final Pattern ATTACHMENT_PATH = Pattern.compile(
            "/api/entries/([0-9a-fA-F-]{36})/attachments(?:/([0-9a-fA-F-]{36})(/content)?)?");

    /**
     * Body limit of an upload (docs/concepts/entry-model-2.md, 7.4): a file of 1 MiB plus the frame (two
     * lengths and a name of at most 255 code units, at most 765 bytes of UTF-8), rounded up to 4 KiB. Every
     * other endpoint keeps {@link Http#MAX_BODY_BYTES}.
     */
    static final int MAX_UPLOAD_BYTES = 1_048_576 + 4096;
    /** What an upload's frame may add to the file: its name and lengths (see {@link #MAX_UPLOAD_BYTES}). */
    private static final int UPLOAD_FRAMING = MAX_UPLOAD_BYTES - 1_048_576;

    /**
     * Requests that do not count as activity (DESIGN.md 10, concept 4.1), since a page makes them without its user: asking
     * for the state, for what became of a join, whose folder may never answer, and for the one-time code of an open code view
     * once per period; and the lists that a page loads again after the folder sync took something in. Otherwise another
     * computer that is in use would keep this vault unlocked.
     */
    static boolean passive(String method, String path) {
        if (!method.equals("GET")) {
            return false;
        }
        if (PASSIVE_PATHS.contains(path) || REKEY_JOB_PATH.matcher(path).matches() || VAULT_REKEY_PATH.matcher(path).matches()) {
            return true;
        }
        Matcher fields = FIELD_PATH.matcher(path);
        return fields.matches() && "/code".equals(fields.group(3));
    }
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
    /** the browser bridge: its pairings, notices and confirmations shown in the UI */
    private final BridgeService bridge;
    /** the registration of the browser connection (Browsers dialog); created on first use if not given */
    private volatile BrowserHosts hosts;
    /** The last join of a synced vault, or null; replaced under this object's monitor. */
    private volatile SlowJob<SwitchableVault.Joined> join;
    /** The last look at another computer's re-key, or what was done about one; replaced under this object's monitor. */
    private volatile RekeyJob rekeyJob;
    /** What the user was shown last, which alone can be said yes to; null for none. */
    private volatile ShownRekey shownRekey;
    private static final String REKEY_PATH = "/api/sync/rekey/";
    private static final Pattern VAULT_REKEY_PATH = Pattern.compile("/api/vault/rekey/([0-9a-f]{32})");
    private static final Pattern REKEY_JOB_PATH = Pattern.compile(REKEY_PATH + "([0-9a-f]{32})");
    private static final String JOIN_PATH = "/api/sync/join";
    private static final java.util.Set<String> PASSIVE_PATHS = java.util.Set.of(WebServer.STATE_PATH, JOIN_PATH,
            "/api/entries", "/api/trash", "/api/sync/slots", "/api/sync/new-devices");
    private volatile java.time.Duration joinAnswers = JdkServerLimits.SLOW_ANSWERS;

    /** Test hook: how long a request waits for its join, or for another computer's re-key. */
    void joinAnswers(java.time.Duration longest) {
        joinAnswers = longest;
    }

    /** the Pwned Passwords file of the last check, remembered on this computer */
    private volatile BreachFileStore breachFiles = BreachFileStore.forCurrentUser();
    /** scrypt work factor of encrypted exports; lower only in tests */
    private volatile int exportLogN = AgeFile.DEFAULT_LOG_N;

    ApiHandler(VaultService vault, int idleLockSeconds, Runnable onQuit, SecureRandom random, Path preloadedKeyFile,
               BridgeService bridge) {
        this.vault = vault;
        this.bridge = bridge;
        this.idleLockSeconds = idleLockSeconds;
        this.onQuit = onQuit;
        this.random = random;
        this.preloadedKeyFile = preloadedKeyFile;
        this.vaults = vault instanceof SwitchableVault switchable ? switchable : null;
    }

    /** Another store (tests). */
    void breachFiles(BreachFileStore store) {
        this.breachFiles = store;
    }

    void browserHosts(BrowserHosts hosts) {
        this.hosts = hosts;
    }

    private BrowserHosts hosts() {
        BrowserHosts current = hosts;
        if (current == null) {
            current = BrowserHosts.forCurrentUser();
            hosts = current;
        }
        return current;
    }

    // ---- request and response bodies (see docs/API.md) ----

    record PolicyDto(int length, String classes) {
        PasswordPolicy toPolicy() {
            if (classes == null) {
                throw new InvalidInputException(Code.VALUE_REQUIRED, "Character classes are required", Map.of("what", "characterClasses"));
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
        EntryDraft toDraft() {
            return new EntryDraft(site, url, username, notes);
        }
    }

    /** An edit, and (optional) the fields it began with: if the entry has others by now, it is refused. */
    record EditEntryRequest(String site, String url, String username, String notes, UpdateEntryRequest was) {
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
     * it (null if this build does not know) and the message to show.
     */
    record TooNewDto(int format, String requiredVersion, String message) {
    }

    /**
     * {@code version} is null for a build without a version (see {@link Version}); {@code tooNew}
     * is set only in the state {@code TOO_NEW}.
     */
    record StateDto(String state, KdfDto kdf, int idleLockSeconds, int minMasterLength, KeyFileDto keyFile,
                    VaultNameDto vault, String version, TooNewDto tooNew, int format, ReadOnlyDto readOnly,
                    SlotsDto slots, RecoveryCodeDto recoveryCode, RotationStateDto rotation,
                    BridgeService.UiState bridge, String breachFile, SyncDto sync, long merges,
                    long slotNews, WaitingMasterDto waitingMaster, String masterAtUnlock) {
    }

    /** The folder sync while the vault is unlocked and syncs on this computer (docs/API.md, GET /api/state). */
    record SyncDto(String state, String problem, String complete, boolean waiting) {
        static SyncDto of(SyncOverview sync) {
            return sync == null ? null : new SyncDto(sync.state().name(), sync.problem(),
                    sync.complete() == null ? null : sync.complete().toString(), sync.waiting());
        }
    }

    /** While locked: another computer set a master passphrase, which may open the vault here too. */
    record WaitingMasterDto(boolean keyFile) {
    }

    /** GET /api/sync/slots: an unlock method that another computer added or removed; all of it is what its file says. */
    record HeldSlotDto(String token, SlotDto slot, boolean added, List<HeldFromDto> from, boolean needsKeyFile,
                       boolean dropsKeyFile, boolean conflict, boolean possible) {
        static HeldSlotDto of(app.hatchlock.vault.HeldSlotChange c) {
            return new HeldSlotDto(c.token(), SlotDto.of(c.slot()), c.added(), c.from().stream()
                    .map(f -> new HeldFromDto(f.device(), f.label(), f.at())).toList(), c.needsKeyFile(), c.dropsKeyFile(),
                    c.conflict(), c.possible());
        }
    }

    record HeldFromDto(String device, String label, String at) {
    }

    /** The open rotation list of the last re-key while unlocked: since when (ISO-8601) and how many entries are open. */
    record RotationStateDto(String since, int open) {
    }

    /**
     * One key slot (docs/API.md, GET /api/slots): never a secret. Device fields are null (and their flags false) for
     * other kinds; a meta value of the wrong type, or one this version does not know, is null with its flag set.
     */
    record SlotDto(String id, String shortId, String kind, int kindCode, boolean newer, String label, String created,
                   String platform, String protection, boolean protectionUnknown, String model, boolean modelUnknown,
                   String construction, boolean constructionUnknown, boolean removable) {
        static SlotDto of(app.hatchlock.vault.SlotInfo slot) {
            return new SlotDto(slot.id(), slot.shortId(), slot.kind(), slot.kindCode(), slot.newer(), slot.label(),
                    slot.created() == null ? null : slot.created().toString(), slot.platform(), slot.protection(),
                    slot.protectionUnknown(), slot.model(), slot.modelUnknown(), slot.construction(),
                    slot.constructionUnknown(), slot.removable());
        }
    }

    /** What a re-key did (docs/API.md, POST /api/vault/rekey). */
    record RekeyDto(String since, int open, int removedPasskeys, int removedDevices, long recoverySequence) {
    }

    /** The rotation list (docs/API.md, GET /api/rotation): the open entries, never a secret. */
    record RotationDto(String since, List<RotationItemDto> items) {
    }

    record RotationItemDto(String id, String kind, String title, String username, String url, boolean password,
                           boolean generated, boolean rotated, boolean trashed, boolean readOnly) {
    }

    /** What the forget step did (docs/API.md, POST /api/rotation/forget). */
    record ForgetDto(int previousRemoved, int stillOld, int keysKept) {
    }

    /**
     * The vault's recovery code while unlocked (never the code): whether it has one, its number and when
     * it was created (ISO-8601, null if unknown).
     */
    record RecoveryCodeDto(boolean exists, Long sequence, String created) {
        static RecoveryCodeDto of(app.hatchlock.vault.RecoveryCodeInfo code) {
            return code == null ? null : new RecoveryCodeDto(true, code.sequence(),
                    code.created() == null ? null : code.created().toString());
        }
    }

    /** Why the vault is read-only (docs/API.md): the reason, the English message and the values it names. */
    record ReadOnlyDto(String reason, String message, Map<String, Object> data) {
        static ReadOnlyDto of(ReadOnly readOnly) {
            return new ReadOnlyDto(readOnly.reason().name(), readOnly.message(), readOnly.data());
        }
    }

    /** Which ways in the vault has; before the unlock as read from the file. */
    record SlotsDto(boolean master, boolean keyFile, int passkeys, boolean recovery, int devices, int unknown) {
        static SlotsDto of(SlotSummary slots) {
            return new SlotsDto(slots.master(), slots.keyFile(), slots.passkeys(), slots.recovery(), slots.devices(),
                    slots.unknown());
        }
    }

    /** Copies of the open vault that open with the master (and key file) of their time. */
    record BackupsDto(List<String> files) {
    }

    record TrashRequest(List<String> files) {
    }

    record TrashedFilesDto(List<String> trashed) {
    }

    /** A possible sync conflict copy: its file name in the vault folder, and the vault it may be a copy of (or null). */
    record ConflictCopyDto(String file, String vault) {
    }

    record VaultsDto(String current, List<VaultNameDto> vaults, String directory, List<ConflictCopyDto> conflictCopies) {
    }

    record StrengthDto(double entropyBits, double groverBits, boolean recommended) {
    }

    /**
     * An entry of the list, never with a password; token, policy and entropyBits are null for a STORED entry. {@code details}: the same entry with its kind, websites, fields (text and date values
     * and the card number hint only, never a hidden value), tags and flags, so that a client lists, searches and
     * filters without a request per entry; null for a vault without kinds.
     */
    record EntryDto(String id, String site, String url, String username, String notes, String kind, String token,
                    PolicyDto policy, Double entropyBits, int historyCount, String created, String updated,
                    String entryKind, ListDetailsDto details) {

        static EntryDto of(Entry entry, EntryDetails details) {
            EntryDraft draft = entry.draft();
            Token token = entry.token();
            PasswordPolicy policy = token == null ? null : token.policy();
            return new EntryDto(entry.id().toString(), draft.site(), draft.url(), draft.username(), draft.notes(),
                    entry.kind().name(), token == null ? null : TokenCodec.encode(token),
                    policy == null ? null : PolicyDto.of(policy), policy == null ? null : round(policy.entropyBits()),
                    entry.history().size(), entry.created().toString(), entry.updated().toString(),
                    token != null || details == null ? EntryContent.LOGIN : details.kind(),
                    details == null ? null : ListDetailsDto.of(details));
        }
    }

    /**
     * The details of an entry as the list needs them, without what the entry of the list has already (title,
     * username, main website, notes, dates): websites, fields (text and date values and the card hint, never a
     * hidden or TOTP value or a secret id), tags and flags.
     */
    record ListDetailsDto(String kind, List<String> urls, List<ListFieldDto> fields, List<String> tags, boolean favorite,
                          String expires, boolean reprompt, boolean hasPassword, boolean readOnly, String trashed,
                          long rev, ConflictDto conflict) {
        static ListDetailsDto of(EntryDetails d) {
            return new ListDetailsDto(d.kind(), d.urls(), d.fields().stream().map(ListFieldDto::of).toList(), d.tags(),
                    d.favorite(), d.expires(), d.reprompt(), d.hasPassword(), d.readOnly(),
                    d.trashed() == null ? null : d.trashed().toString(), d.rev(), ConflictDto.of(d.conflict()));
        }
    }

    /** A field in the list: {@link FieldDto} without the id of its secret record. */
    record ListFieldDto(String id, String kind, String label, String role, String value, String hint, boolean known) {
        static ListFieldDto of(EntryField field) {
            return new ListFieldDto(field.id().toString(), field.kind(), field.label(), field.role(), field.value(),
                    field.hint(), field.known());
        }
    }

    /**
     * A conflict copy's mark (concept folder-sync 5.4): the id of the entry it was split from, why, where that entry is
     * now ({@code entry}, {@code trash} or {@code gone}) and whether it has attachments.
     */
    record ConflictDto(String of, String why, String main, boolean mainAttachments) {
        static ConflictDto of(EntryDetails.Conflict conflict) {
            return conflict == null ? null : new ConflictDto(conflict.of().toString(), conflict.why(),
                    conflict.main().name().toLowerCase(java.util.Locale.ROOT), conflict.mainAttachments());
        }
    }

    /** What a merge of a conflict copy did (POST /api/vault/merge). */
    record MergeDto(boolean changed, int added, int updated, int removed, List<String> copies, int heldSlots,
                    List<String> settings, String sha256) {
        static MergeDto of(MergeOutcome o) {
            return new MergeDto(o.changed(), o.added(), o.updated(), o.removed(),
                    o.copies().stream().map(java.util.UUID::toString).toList(), o.heldSlots(), o.settings(),
                    o.sha256());
        }
    }

    /** GET /api/sync: how this computer syncs the open vault; {@code folder} null if it does not. */
    record SyncDetailsDto(String folder, String exchange, String label, List<SyncDeviceDto> devices, String vaultCopiedBy,
                          boolean otherKey, List<PausingDto> pausing, List<BroughtDto> brought) {
        static SyncDetailsDto of(app.hatchlock.vault.SyncDetails d) {
            return new SyncDetailsDto(d.folder(), d.exchange(), d.label(), d.devices().stream()
                    .map(e -> new SyncDeviceDto(e.id(), e.label(), e.added().toString(), e.self(),
                            e.heard() == null ? null : e.heard().toString(), e.file() == null ? null : e.file().name())).toList(),
                    d.vaultCopiedBy(), d.otherKey(),
                    d.pausing().stream().map(p -> new PausingDto(p.id(), p.file(), p.device())).toList(), d.brought().stream().map(b -> new BroughtDto(b.at().toString(),
                            b.from().stream().map(s -> new SyncSourceDto(s.id(), s.label())).toList(), b.added(), b.updated(),
                            b.removed(), b.copies(), b.settings())).toList());
        }
    }

    record SyncDeviceDto(String id, String label, String added, boolean self, String heard, String file) {
    }

    /** A file whose unknown key pauses the sync; {@code device} null if it has no computer's name. */
    record PausingDto(String id, String file, String device) {
    }

    /** POST /api/sync/ignore. */
    record SyncIgnoreRequest(String id) {
    }

    /** What one sync took in from other computers. */
    record BroughtDto(String at, List<SyncSourceDto> from, int added, int updated, int removed, int copies, List<String> settings) {
    }

    record SyncSourceDto(String id, String label) {
    }

    /** GET /api/sync/new-devices: a computer that the user has not seen yet; the label comes from that computer. */
    record NewDeviceDto(String id, String label, String added, String removed) {
    }

    /** POST /api/sync/new-devices/seen. */
    record SeenDevicesRequest(List<String> ids) {
    }

    /** POST /api/sync. */
    record SyncSetUpRequest(String folder, String exchange, String label) {
    }

    /** POST /api/sync/leave; {@code tellOthers} has no default, since false may leave edits behind. */
    record SyncLeaveRequest(Boolean tellOthers) {
    }

    record SyncLeftDto(String result) {
    }

    /** POST and GET /api/sync/join, unless the join failed; the last three only for {@code JOINED}. */
    record JoinDto(String result, String device, String publishedAt, Boolean removed) {
        static final JoinDto NONE = new JoinDto("NONE", null, null, null);

        static JoinDto of(SwitchableVault.Joined joined) {
            return joined == null ? new JoinDto("RUNNING", null, null, null)
                    : new JoinDto("JOINED", joined.device(), joined.publishedAt(), joined.removed());
        }
    }

    /** What {@code SYNC_JOIN_CHOICE} offers; all of it is what the files say. */
    record JoinChoiceDto(String epoch, String file, String device, String publishedAt, boolean needsKeyFile,
                         RecoveryCodeDto recoveryCode, List<SlotDto> slots, boolean removed, Map<String, String> others) {
        static JoinChoiceDto of(JoinChoiceException.Choice c) {
            Map<String, String> others = new java.util.TreeMap<>();
            c.others().forEach((epoch, verdict) -> others.put(epoch, verdict.name()));
            return new JoinChoiceDto(c.epoch(), c.file(), c.device(), c.publishedAt(), c.needsKeyFile(),
                    RecoveryCodeDto.of(c.recoveryCode()), c.slots().stream().map(SlotDto::of).toList(), c.removed(), others);
        }
    }

    /**
     * @param id   what the page names it by, 32 hex digits
     * @param when when the user asked for it: after a lock, or in another vault, it counts no more
     */
    private record ShownRekey(String id, app.hatchlock.vault.CatchUpPreview.Shown shown, SwitchableVault.Moment when) {
    }

    /**
     * @param id      what the page asks for it by: another tab may have started the last one
     * @param decision what it decides, by the id of the preview; null for a preview. Only a decision changes something, which a lock that is only
     *                 announced does not prevent any more
     */
    private record RekeyJob(String id, String decision, SwitchableVault.Moment asked, SlowJob<OtherRekeyDto> work) {
        boolean decides() {
            return decision != null;
        }
    }

    /** {@code /api/sync/rekey…}, unless it failed; {@code found} only for {@code FOUND}, {@code taken} only for {@code TAKEN}. */
    record OtherRekeyDto(String result, String job, RekeyFoundDto found, RekeyTakenDto taken) {
    }

    /** What another computer's re-key is; what it says of its making is what the file says. */
    record RekeyFoundDto(String id, String file, String device, String publishedAt, String rekeyedAt, boolean concurrent, boolean givenUp,
                         boolean formerUnknown, boolean fromRemoved, boolean thisComputerRemoved, boolean needsKeyFile,
                         RecoveryCodeDto recoveryCode, List<SlotDto> slots, int added, int copies, int deletedHere,
                         List<JoinChoiceException.Unopened> unopened, List<String> unread, boolean tooMany, List<String> earlier) {
        static RekeyFoundDto of(String id, app.hatchlock.vault.CatchUpPreview p) {
            return new RekeyFoundDto(id, p.file(), p.device(), p.publishedAt(), p.rekeyedAt(), p.concurrent(), p.givenUp(),
                    p.formerUnknown(), p.fromRemoved(), p.thisComputerRemoved(), p.needsKeyFile(), RecoveryCodeDto.of(p.recoveryCode()),
                    p.slots().stream().map(SlotDto::of).toList(), p.added(), p.copies(), p.deletedHere(), p.others(), p.unread(),
                    p.tooMany(), p.earlier());
        }
    }

    record RekeyTakenDto(List<String> added, List<String> copies, List<String> deletedHere, List<String> notAdded,
                         List<SlotDto> droppedSlots, boolean rotationList, List<String> earlier) {
        static RekeyTakenDto of(app.hatchlock.vault.CatchUpOutcome o) {
            return new RekeyTakenDto(texts(o.added()), texts(o.copies()), texts(o.deletedHere()), texts(o.notAdded()),
                    o.droppedSlots().stream().map(SlotDto::of).toList(), o.rotationList(), o.earlier());
        }

        private static List<String> texts(List<UUID> ids) {
            return ids.stream().map(UUID::toString).toList();
        }
    }

    /** POST /api/vault/merge: a file of {@code conflictCopies} (GET /api/vaults), by its name. */
    record MergeRequest(String file) {
    }

    /** POST /api/vault/merge/trash: the same, with the {@code sha256} that its merge answered. */
    record TrashCopyRequest(String file, String sha256) {
    }

    private EntryDto dto(Entry entry) {
        return EntryDto.of(entry, detailsOf(entry));
    }

    /** The entry with its kind and fields; null for a vault without kinds (its entries are logins). */
    private EntryDetails detailsOf(Entry entry) {
        try {
            return vault.details(entry.id());
        } catch (UnsupportedOperationException e) {
            return null;
        }
    }

    // ---- kinds and fields of format 7 (docs/API.md, "Entry kinds and fields") ----

    /**
     * A field without a hidden or TOTP value; {@code hint} only for hidden fields. {@code secretId} is another one after
     * every change of the hidden value: an edit sends it back as part of the field it began with ({@link FieldState}).
     */
    record FieldDto(String id, String kind, String label, String role, String value, String hint, String secretId,
                    boolean known) {
        static FieldDto of(EntryField field) {
            return new FieldDto(field.id().toString(), field.kind(), field.label(), field.role(), field.value(),
                    field.hint(), field.secretId() == null ? null : field.secretId().toString(), field.known());
        }
    }

    /** An entry with its kind and fields, never with a password, hidden value or TOTP key. */
    record EntryDetailsDto(String id, String kind, String title, String username, List<String> urls, String notes,
                           List<FieldDto> fields, List<String> tags, boolean favorite, String expires, boolean reprompt,
                           boolean hasPassword, boolean readOnly, String trashed, long rev, String created,
                           String updated, ConflictDto conflict) {
        static EntryDetailsDto of(EntryDetails d) {
            return new EntryDetailsDto(d.id().toString(), d.kind(), d.title(), d.username(), d.urls(), d.notes(),
                    d.fields().stream().map(FieldDto::of).toList(), d.tags(), d.favorite(), d.expires(), d.reprompt(),
                    d.hasPassword(), d.readOnly(), d.trashed() == null ? null : d.trashed().toString(), d.rev(),
                    d.created().toString(), d.updated().toString(), ConflictDto.of(d.conflict()));
        }
    }

    /**
     * The values of an entry besides fields and password (PUT /api/entries/{id}/content); {@code reprompt} absent or
     * null keeps the flag, {@code false} clears it (needs the re-prompt window, POST /api/reprompt).
     */
    record ContentRequest(String kind, String title, String username, List<String> urls, String notes, List<String> tags,
                          Boolean favorite, String expires, Boolean reprompt) {
        EntryContent toContent() {
            if (kind == null) {
                throw new InvalidInputException(Code.VALUE_REQUIRED, "The kind is required", Map.of("what", "kind"));
            }
            return new EntryContent(kind, title, username, urls, notes, tags, Boolean.TRUE.equals(favorite), expires,
                    reprompt);
        }

        /**
         * Whether an entry has exactly these values, as {@link EntryDetailsDto} answered them. The username as the
         * list has it: without white space around it, which only another program writes.
         */
        boolean matches(EntryDetails d) {
            return d.kind().equals(kind) && d.title().equals(title) && d.username().strip().equals(username == null ? null
                    : username.strip()) && d.urls().equals(urls)
                    && d.notes().equals(notes) && d.tags().equals(tags) && Boolean.valueOf(d.favorite()).equals(favorite)
                    && java.util.Objects.equals(d.expires(), expires) && Boolean.valueOf(d.reprompt()).equals(reprompt);
        }
    }

    /** An edit, and (optional) the values it began with: if the entry has others by now, it is refused. */
    record EditContentRequest(String kind, String title, String username, List<String> urls, String notes,
                              List<String> tags, Boolean favorite, String expires, Boolean reprompt, ContentRequest was) {
        EntryContent toContent() {
            return new ContentRequest(kind, title, username, urls, notes, tags, favorite, expires, reprompt).toContent();
        }

        /** Whether the edit undoes nothing: the entry is as it was, or already as it is to be (a repeated request). */
        boolean undoesNothing(EntryDetails now) {
            return was.matches(now) || new ContentRequest(kind, title, username, urls, notes, tags,
                    Boolean.TRUE.equals(favorite), expires, reprompt == null ? now.reprompt() : reprompt).matches(now);
        }
    }

    /** A field in a request: {@code value} for text and date only; hidden and TOTP values travel in the frame. */
    record FieldRequest(String kind, String label, String role, String value) {
    }

    /** A field as {@link FieldDto} answered it when a change of it began; {@code secretId} stands for a hidden value. */
    record FieldState(String kind, String label, String role, String value, String secretId) {
        boolean matches(EntryField now) {
            return matchesVisible(now) && java.util.Objects.equals(secretId, now.secretId() == null ? null
                    : now.secretId().toString());
        }

        /** All but the hidden or TOTP value. */
        boolean matchesVisible(EntryField now) {
            return now.kind().equals(kind) && now.label().equals(label) && now.role().equals(role)
                    && java.util.Objects.equals(now.value(), value);
        }
    }

    /** A change of a field, and (optional) the field it began with: if it is another one by now, it is refused. */
    record EditFieldRequest(String kind, String label, String role, String value, FieldState was) {
        FieldRequest field() {
            return new FieldRequest(kind, label, role, value);
        }

        /**
         * Whether the change undoes nothing: the field is as it was, or already as it is to be (a repeated request). A
         * hidden value that the change keeps may be another one by now. A typed one is never compared with the stored
         * one: the answer would tell whether a guess is right.
         */
        boolean undoesNothing(EntryField now, FieldDraft draft) {
            boolean keepsSecret = draft.secret() == null && now.kind().equals(draft.kind());
            return keepsSecret ? was.matchesVisible(now) || new FieldState(draft.kind(), draft.label(), draft.role(),
                    draft.value(), null).matchesVisible(now) : was.matches(now);
        }
    }

    /** A new entry of another kind than login, with its fields (POST /api/entries/kinds, frame field 1). */
    record CreateKindRequest(String kind, String title, List<String> urls, String notes, List<String> tags,
                             Boolean favorite, String expires, Boolean reprompt, List<FieldRequest> fields) {
    }

    /**
     * A new login with everything a login of format 7 holds (POST /api/entries/login, frame field 1): a
     * generated password with {@code policy}, or (policy null) the saved password of frame field 2.
     */
    record CreateLoginRequest(String title, String username, List<String> urls, String notes, List<String> tags,
                              Boolean favorite, String expires, Boolean reprompt, PolicyDto policy,
                              List<FieldRequest> fields) {
    }

    /** A new order, and (optional) the ids in the order it began with: if it is another one by now, it is refused. */
    record FieldOrderRequest(List<String> order, List<String> was) {
    }

    /** The optional body of a removal: the field the user was asked about. */
    record RemoveFieldRequest(FieldState was) {
    }

    /** A one-time code: the digits and the seconds it stays valid, nothing else (docs/vault-format-7.md 11.3). */
    record CodeDto(String code, int remaining) {
    }

    /** An attachment: the data of its header, never its content or digest. */
    record AttachmentDto(String id, String name, long size, String created) {
        static AttachmentDto of(AttachmentInfo info) {
            return new AttachmentDto(info.id().toString(), info.name(), info.size(), info.created().toString());
        }
    }

    record SettingsDto(boolean cardNumberHint, boolean browserAccess) {
    }

    record BrowserAccessRequest(Boolean enabled) {
    }

    record IdentityScopeDto(boolean identities) {
    }

    record WriteScopeDto(boolean write) {
    }

    record BrowserAccessDto(boolean browserAccess) {
    }

    /**
     * The "Browsers" area: pairings of this computer, the vault's setting, the last released secrets.
     * {@code unavailable}: why the bridge does not run, in English; {@code unavailableDetail} the same with its code.
     */
    record BrowsersDto(boolean available, String unavailable, NoticeDto unavailableDetail,
                       List<BridgeService.PairingView> pairings, boolean browserAccess,
                       List<BridgeService.ActivityView> activity) {
    }

    /**
     * "Set up browsers" ({@link BrowserHosts.Report}): {@code refusal}, {@code changes} and {@code notice} in English,
     * {@code refusalDetail}, {@code changeDetails} and {@code noticeDetails} the same with their codes.
     */
    record BrowserHostsDto(String installation, String refusal, NoticeDto refusalDetail, boolean placeholderIds,
                           List<BrowserHosts.BrowserStatus> browsers, List<String> changes,
                           List<NoticeDto> changeDetails, String notice, List<NoticeDto> noticeDetails) {
        static BrowserHostsDto of(BrowserHosts.Report report) {
            return new BrowserHostsDto(report.installation(), report.refusal(), NoticeDto.of(report.refusalDetail()),
                    report.placeholderIds(), report.browsers(), report.changes(), NoticeDto.of(report.changeDetails()),
                    report.notice(), NoticeDto.of(report.noticeDetails()));
        }
    }

    /**
     * "Search in Hatchlock": the login the user chose (its id), whether to add the page to its websites, and the
     * explicit yes for a page that is none of the login's sites.
     */
    record PickRequest(String entry, Boolean addWebsite, Boolean otherSite) {
    }

    record SeenRequest(List<String> ids) {
    }

    record RemovedDto(int removed) {
    }

    record CardNumberHintRequest(Boolean enabled) {
    }

    record CardNumberHintDto(boolean cardNumberHint, int changed, List<String> skipped) {
    }

    record RenameVaultRequest(String from, String to) {
    }

    record RenameTagRequest(String from, String to) {
    }

    record TagRenameDto(String tag, int changed, List<String> skipped) {
    }

    record HealthIssueDto(String id, String title, String username, boolean generated, int bits, boolean weak,
                          int reuseGroup, int reuseCount, long breached, String setAt, boolean old,
                          boolean breachedEarlier) {
    }

    /** An entry of a group of possible duplicates; kind is GENERATED or STORED. */
    record DuplicateEntryDto(String id, String title, String username, String url, String kind, String updated) {
    }

    record DuplicateDto(List<DuplicateEntryDto> entries, boolean samePassword) {
    }

    record HealthDto(int checked, List<HealthIssueDto> issues, List<String> skipped, boolean breachChecked,
                     List<DuplicateDto> duplicates, String breachFile, String breachFileRemembered) {

        static HealthDto of(PasswordHealth health) {
            return of(health, null, null);
        }

        /**
         * @param breachFile the path remembered after a check with a file, or null
         * @param remembered what became of the file just used, or null without one
         */
        static HealthDto of(PasswordHealth health, String breachFile, BreachFileStore.Remembered remembered) {
            return new HealthDto(health.checked(), health.issues().stream()
                    .map(i -> new HealthIssueDto(i.id().toString(), i.title(), i.username(), i.generated(), i.bits(),
                            i.weak(), i.reuseGroup(), i.reuseCount(), i.breached(),
                            i.setAt() == null ? null : i.setAt().toString(), i.old(), i.breachedEarlier()))
                    .toList(), health.skipped(), health.breachChecked(), health.duplicates().stream()
                    .map(d -> new DuplicateDto(d.entries().stream()
                            .map(m -> new DuplicateEntryDto(m.id().toString(), m.title(), m.username(), m.url(),
                                    m.kind().name(), m.updated().toString()))
                            .toList(), d.samePassword()))
                    .toList(), breachFile, remembered == null ? null : remembered.json());
        }
    }

    /** {@code POST /api/health}: the path of a downloaded Pwned Passwords file on this computer. */
    record HealthRequest(String breachFile) {
    }

    record TrashedDto(String trashedTo) {
    }

    record BackupDto(String file) {
    }

    record CsvItemDto(String site, String username, String url, boolean duplicate, String kind) {
    }

    /**
     * One kind of data of an import file that is not taken over, with the rows ({@code row}) or items ({@code item})
     * holding it: the English {@code what}, its {@code reason} (a {@code LOST_...} code) and the values it names.
     */
    record NotImportedDto(String what, int count, String unit, String reason, Map<String, Object> data) {
        static NotImportedDto of(app.hatchlock.importer.NotImported n) {
            return new NotImportedDto(n.what().text(), n.count(), n.unit(), n.what().code().name(), n.what().data());
        }
    }

    /** A warning of an import or export: its code, the values it names and the English text (docs/API.md). */
    record NoticeDto(String reason, Map<String, Object> data, String message) {
        static List<NoticeDto> of(List<Notice> notices) {
            return notices.stream().map(NoticeDto::of).toList();
        }

        /** Null for null. */
        static NoticeDto of(Notice notice) {
            return notice == null ? null : new NoticeDto(notice.code().name(), notice.data(), notice.message());
        }
    }

    /** {@code warnings}: the English texts; {@code warningDetails}: the same warnings with their codes. */
    record CsvPreviewDto(String format, int count, int duplicates, int skipped, List<String> warnings,
                         List<NoticeDto> warningDetails, List<NotImportedDto> notImported, List<CsvItemDto> items) {
    }

    record CsvImportDto(int imported, int duplicatesSkipped, int skipped, List<String> warnings,
                        List<NoticeDto> warningDetails, int generated) {
    }

    private static List<String> messages(List<Notice> notices) {
        return notices.stream().map(Notice::message).toList();
    }

    // ---- dispatch ----

    @Override
    public void handle(HttpExchange exchange) throws IOException {
        String method = exchange.getRequestMethod();
        String path = exchange.getRequestURI().getRawPath();
        try {
            route(exchange, method, path);
        } catch (Http.BodyTooLargeException e) {
            sendError(exchange, 413, "Request body too large", Code.BODY_TOO_LARGE);
        } catch (Http.UnsupportedMediaTypeException e) {
            sendError(exchange, 415, e.getMessage(), Code.UNSUPPORTED_MEDIA_TYPE);
        } catch (NotUnlockedException e) {
            sendNotUnlocked(exchange, e.state);
        } catch (NotFoundException e) {
            sendError(exchange, 404, "Not found", Code.NOT_FOUND);
        } catch (AttachmentDamagedException e) {
            sendCoded(exchange, 422, e.getMessage(), e);
        } catch (HeapCheck.Refused e) {
            sendError(exchange, 409, e.getMessage(), Code.MEMORY_LOW);
        } catch (InvalidRecoveryCodeException e) {
            sendCoded(exchange, 400, e.getMessage(), e);
        } catch (WrongRecoveryCodeException e) {
            sendError(exchange, 401, e.getMessage(), Code.WRONG_RECOVERY_CODE);
        } catch (NoRecoveryCodeException e) {
            sendError(exchange, 409, e.getMessage(), Code.NO_RECOVERY_CODE);
        } catch (app.hatchlock.vault.ReEntryRequiredException | RecoveryConfirmationException e) {
            sendCoded(exchange, 400, e.getMessage(), (Coded) e);
        } catch (RecoveryCodeExpiredException e) {
            sendError(exchange, 409, e.getMessage(), Code.RECOVERY_CODE_EXPIRED);
        } catch (RecoveryCodeNotSavedException e) {
            sendError(exchange, 500, e.getMessage(), Code.RECOVERY_CODE_NOT_SAVED);
        } catch (WrongMasterException e) {
            sendError(exchange, 401, "Wrong master passphrase", Code.WRONG_MASTER);
        } catch (WrongKeyFileException e) {
            sendError(exchange, 401, "Wrong key file", Code.WRONG_KEY_FILE);
        } catch (KeyFileRequiredException e) {
            sendError(exchange, 400, "This vault needs its key file", Code.KEY_FILE_REQUIRED);
        } catch (MasterRequiredException e) {
            sendError(exchange, 400, e.getMessage(), Code.MASTER_REQUIRED);
        } catch (VaultNotFoundException e) {
            sendError(exchange, 404, e.getMessage(), Code.NO_SUCH_VAULT);
        } catch (VaultExistsException e) {
            sendError(exchange, 409, e.getMessage(), Code.VAULT_EXISTS);
        } catch (VaultInUseException e) {
            sendError(exchange, 409, "The vault is open in another instance (browser app or command line)",
                    Code.VAULT_IN_USE);
        } catch (VaultReadOnlyException e) {
            sendCoded(exchange, 409, e.getMessage(), e);
        } catch (NoMasterException e) {
            sendError(exchange, 409, e.getMessage(), Code.NO_MASTER);
        } catch (CurrentVaultException e) {
            sendError(exchange, 409, e.getMessage(), Code.CURRENT_VAULT);
        } catch (SameMasterException e) {
            sendError(exchange, 400, e.getMessage(), Code.SAME_MASTER);
        } catch (NoKeyFileException e) {
            sendError(exchange, 409, e.getMessage(), Code.NO_KEY_FILE);
        } catch (app.hatchlock.importer.BitwardenEncrypted.WrongPasswordException e) {
            sendError(exchange, 401, e.getMessage(), Code.WRONG_EXPORT_PASSPHRASE);
        } catch (AgeException e) {
            Http.sendError(exchange, e.reason() == AgeException.Reason.WRONG_EXPORT_PASSPHRASE ? 401 : 400,
                    e.getMessage(), e.reason().name());
        } catch (InvalidTokenException e) {
            sendCoded(exchange, 400, e.getMessage(), e);
        } catch (NoSuchElementException e) {
            sendError(exchange, 404, "Entry not found", Code.ENTRY_NOT_FOUND);
        } catch (IndexOutOfBoundsException e) {
            sendError(exchange, 404, "No such previous password", Code.NO_SUCH_PREVIOUS_PASSWORD);
        } catch (VaultCorruptedException e) {
            sendError(exchange, 500, "The vault data failed its integrity check - it may have been tampered with",
                    Code.VAULT_CORRUPTED);
        } catch (VaultTooNewException e) {
            sendTooNew(exchange, e.format());
        } catch (UnfinishedTransactionException e) {
            sendCoded(exchange, 409, e.getMessage(), e);
        } catch (CopyUnfinishedException e) {
            sendCoded(exchange, 409, e.getMessage(), e);
        } catch (CopyChangedException e) {
            sendCoded(exchange, 409, e.getMessage(), e);
        } catch (app.hatchlock.vault.CatchUpRefusedException e) {
            Map<String, Object> data = new java.util.LinkedHashMap<>();
            data.put("problem", e.reason().name());
            data.put("file", e.file());
            data.put("partly", e.isPartly());
            Http.sendError(exchange, 409, e.getMessage(), Code.SYNC_REKEY_REFUSED.name(), data);
        } catch (SyncSetupException e) {
            Http.sendError(exchange, 409, "The folder sync cannot be set up", Code.SYNC_SETUP_REFUSED.name(),
                    Map.of("problem", e.problem().name()));
        } catch (VaultStorageException e) {
            sendError(exchange, 500, "The vault database could not be accessed", Code.VAULT_STORAGE);
        } catch (IllegalArgumentException e) {
            // validation messages say what is wrong; those the web app can cause carry a code (docs/API.md)
            if (e instanceof Coded coded) {
                sendCoded(exchange, 400, e.getMessage(), coded);
            } else {
                Http.sendError(exchange, 400, e.getMessage());
            }
        } catch (IllegalStateException e) {
            // the vault refused an operation in its current state: it was locked meanwhile (auto-lock),
            // or the entry does not allow it (a GENERATED entry has no saved password to replace)
            VaultService.State state = vault.state();
            Coded coded = e instanceof Coded c ? c : null;
            boolean stateRefusal = coded == null || coded.code() == Code.VAULT_STATE || coded.code() == Code.NO_VAULT;
            if (state != VaultService.State.UNLOCKED && stateRefusal) {
                sendNotUnlocked(exchange, state);
            } else if (coded != null) {
                sendCoded(exchange, 409, e.getMessage(), coded);
            } else {
                Http.sendError(exchange, 409, e.getMessage());
            }
        } catch (RuntimeException e) {
            // Never leak internals (stack traces, paths) to the client
            sendError(exchange, 500, "Internal error", Code.INTERNAL_ERROR);
        }
    }

    /** An error with a code of docs/API.md and no further values. */
    private static void sendError(HttpExchange exchange, int status, String message, Code code) throws IOException {
        Http.sendError(exchange, status, message, code.name());
    }

    /** An error with the code and the values of a coded exception (docs/API.md, "Message codes"). */
    private static void sendCoded(HttpExchange exchange, int status, String message, Coded coded) throws IOException {
        Http.sendError(exchange, status, message, coded.code().name(), coded.data());
    }

    /** The answer to a request that needs an unlocked vault, by the state the vault is in. */
    private void sendNotUnlocked(HttpExchange exchange, VaultService.State state) throws IOException {
        switch (state) {
            case TOO_NEW -> sendTooNew(exchange, vault.tooNewFormat());
            case UNINITIALIZED -> sendError(exchange, 409, "The vault does not exist yet", Code.NO_VAULT);
            case RECOVERING -> sendRecovering(exchange);
            default -> sendError(exchange, 423, "Vault is locked", Code.VAULT_LOCKED);
        }
    }

    /** {@code 423 RECOVERING}: the restricted recover flow refuses everything but its own end and the lock. */
    private static void sendRecovering(HttpExchange exchange) throws IOException {
        sendError(exchange, 423, "The vault is being recovered: set a new master passphrase and confirm the new"
                + " recovery code, or cancel.", Code.RECOVERING);
    }

    /**
     * What the restricted state allows (docs/API.md): in {@code RECOVERING} only the end of the recover
     * flow, besides reading the state, a passphrase suggestion, the keep-alive, lock (which cancels) and quit.
     */
    private static final java.util.Set<String> ALWAYS = java.util.Set.of("GET /api/state", "POST /api/lock", "POST /api/quit",
            "POST /api/ping", "POST /api/passphrase");
    private static final java.util.Set<String> RECOVERING_ROUTES = java.util.Set.of("POST /api/recover/finish");

    /** {@code 409 VAULT_TOO_NEW}: the current vault has a newer format; nothing was written. */
    private static void sendTooNew(HttpExchange exchange, int format) throws IOException {
        Map<String, Object> data = new java.util.LinkedHashMap<>();
        data.put("format", format);
        VaultFormat.firstVersionFor(format).ifPresent(version -> data.put("version", version));
        Http.sendError(exchange, 409, VaultFormat.tooNewMessage(format), Code.VAULT_TOO_NEW.name(), data);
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
            throws IOException, WrongMasterException, WrongKeyFileException, InvalidTokenException, AgeException,
            WrongRecoveryCodeException {
        String route = method + " " + path;
        // before anything waits for the vault: a lock from now on ends the join
        SwitchableVault.Moment asked = vaults != null && (route.equals("POST " + JOIN_PATH)
                || route.startsWith("POST " + REKEY_PATH)) ? vaults.moment() : null;
        // before anything asks for the state of the vault, which has to wait while a take-over writes
        VaultRekey running = vaultRekey;
        if (route.equals("POST /api/vault/rekey") && running != null && running.work().isRunning()) {
            // the same request once more, from a browser whose connection was cut: a second re-key would find the code of the first one used
            try (SecretFrame ignored = readFrame(exchange, REKEY_FIELDS + 2)) {
                sendVaultRekey(exchange, running, joinAnswers);
            }
            return;
        }
        Matcher own = VAULT_REKEY_PATH.matcher(path);
        if (own.matches() && method.equals("GET")) {
            VaultRekey last = vaultRekey;
            if (last == null || !last.id().equals(own.group(1))) {
                throw new NotFoundException();
            }
            sendVaultRekey(exchange, last, java.time.Duration.ZERO);
            return;
        }
        Matcher rekey = REKEY_JOB_PATH.matcher(path);
        if (rekey.matches() && method.equals("GET")) {
            requireVaults();
            RekeyJob last = rekeyJob;
            if (last == null || !last.id().equals(rekey.group(1))) {
                throw new NotFoundException();
            }
            sendRekey(exchange, last, java.time.Duration.ZERO);
            return;
        }
        if (!ALWAYS.contains(route)) {
            VaultService.State current = vault.state();
            if (current == VaultService.State.RECOVERING && !RECOVERING_ROUTES.contains(route)) {
                sendRecovering(exchange);
                return;
            }
        }
        switch (route) {
            case "GET /api/state" -> {
                StateDto state = state();
                try {
                    Http.sendJson(exchange, 200, state);
                } finally {
                    state.bridge().wipe(); // the copy of a pending pairing's code, written straight into the body
                }
            }
            case "POST /api/vault" -> createVault(exchange);
            case "POST /api/slots/recovery/new" -> offerRecoveryCode(exchange);
            case "POST /api/slots/recovery" -> commitRecoveryCode(exchange);
            case "GET /api/slots" -> {
                requireUnlocked();
                Http.sendJson(exchange, 200, vault.slotList().stream().map(SlotDto::of).toList());
            }
            case "POST /api/slots/remove" -> removeDeviceSlot(exchange);
            case "POST /api/recover/start" -> startRecovery(exchange);
            case "POST /api/recover/finish" -> finishRecovery(exchange);
            case "POST /api/unlock" -> unlock(exchange);
            case "POST /api/ping" -> Http.sendNoContent(exchange); // activity, see WebServer
            case "POST /api/lock" -> {
                lockForUser();
                Http.sendNoContent(exchange);
            }
            case "POST /api/quit" -> {
                lockForUser();
                Http.sendNoContent(exchange);
                onQuit.run();
            }
            case "GET /api/entries" -> Http.sendJson(exchange, 200, entries());
            case "GET /api/trash" -> {
                requireUnlocked();
                Http.sendJson(exchange, 200, vault.trash().stream().map(this::dto).toList());
            }
            case "POST /api/entries/kinds" -> createKind(exchange);
            case "POST /api/entries/login" -> createLogin(exchange);
            case "GET /api/settings" -> {
                requireUnlocked();
                Http.sendJson(exchange, 200, new SettingsDto(vault.cardNumberHint(), vault.browserAccess()));
            }
            case "PUT /api/settings/card-number-hint" -> setCardNumberHint(exchange);
            case "PUT /api/settings/browser-access" -> setBrowserAccess(exchange);
            case "GET /api/browsers" -> {
                requireUnlocked();
                BridgeService.UiState state = bridge.uiState();
                state.wipe(); // only availability is used here
                Notice unavailable = state.available() ? null : bridge.unavailableReason();
                Http.sendJson(exchange, 200, new BrowsersDto(state.available(),
                        unavailable == null ? state.unavailable() : unavailable.message(), NoticeDto.of(unavailable),
                        bridge.pairings(), vault.browserAccess(), bridge.activity()));
            }
            case "GET /api/browsers/hosts" -> {
                requireUnlocked();
                Http.sendJson(exchange, 200, BrowserHostsDto.of(hosts().status()));
            }
            case "POST /api/browsers/hosts/setup" -> {
                requireUnlocked();
                Http.sendJson(exchange, 200, BrowserHostsDto.of(hosts().setup()));
            }
            case "POST /api/browsers/hosts/remove" -> {
                requireUnlocked();
                Http.sendJson(exchange, 200, BrowserHostsDto.of(hosts().remove()));
            }
            case "POST /api/browsers/pairings/remove-all" -> {
                requireUnlocked();
                Http.sendJson(exchange, 200, new RemovedDto(bridge.removeAllPairings()));
            }
            case "POST /api/browsers/pairing/cancel" -> {
                requireUnlocked();
                bridge.cancelPairing();
                Http.sendNoContent(exchange);
            }
            case "POST /api/browsers/notices/seen" -> {
                requireUnlocked();
                SeenRequest request = Http.readJson(exchange, SeenRequest.class);
                bridge.seen(request.ids());
                Http.sendNoContent(exchange);
            }
            case "POST /api/tags/rename" -> renameTag(exchange);
            case "GET /api/health" -> {
                requireUnlocked();
                HeapCheck.require(vault.healthPassCost()); // the report opens every password once (409 MEMORY_LOW)
                Http.sendJson(exchange, 200, HealthDto.of(vault.passwordHealth()));
            }
            case "POST /api/health" -> passwordHealthWithBreaches(exchange);
            case "DELETE /api/health/breach-file" -> {
                requireUnlocked();
                try {
                    breachFiles.forget();
                } catch (IOException e) {
                    sendError(exchange, 500, "The setting on this computer could not be changed",
                            Code.SETTING_NOT_CHANGED);
                    return;
                }
                Http.sendNoContent(exchange);
            }
            case "POST /api/entries" -> createEntry(exchange);
            case "POST /api/entries/import" -> importEntry(exchange);
            case "POST /api/entries/import-with-master" -> importEntryWithMaster(exchange);
            case "POST /api/entries/stored" -> createStoredEntry(exchange);
            case "POST /api/import/csv" -> importCsv(exchange);
            case "POST /api/import/age", "POST /api/import/encrypted" -> importAge(exchange);
            case "POST /api/export/age" -> exportAge(exchange);
            case "POST /api/export/csv" -> exportCsv(exchange);
            case "POST /api/export/json-age" -> exportJsonAge(exchange);
            case "POST /api/export/json" -> exportJson(exchange);
            case "POST /api/export/selected" -> exportSelected(exchange);
            case "POST /api/reprompt" -> openReprompt(exchange);
            case "PUT /api/vault/master" -> setMaster(exchange);
            case "POST /api/vault/rekey/new" -> offerRekey(exchange);
            case "POST /api/vault/rekey" -> rekey(exchange);
            case "GET /api/rotation" -> rotation(exchange);
            case "POST /api/rotation/forget" -> {
                requireUnlocked();
                ForgetOutcome outcome;
                try (SecretFrame frame = readFrame(exchange, ReEntryFields.MASTER_FIELDS);
                     ReEntryFields reEntry = ReEntryFields.read(frame, 0, preloadedKeyFile)) {
                    outcome = vault.forgetBeforeRekey(reEntry.reEntry());
                }
                Http.sendJson(exchange, 200, new ForgetDto(outcome.previousRemoved(), outcome.stillOld(), outcome.keysKept()));
            }
            case "GET /api/vault/backups" -> Http.sendJson(exchange, 200, new BackupsDto(oldCopies().stream().map(Path::toString).toList()));
            case "POST /api/vault/backups/trash" -> trashOldCopies(exchange);
            case "POST /api/policy" -> strength(exchange);
            case "POST /api/keyfile/new" -> newKeyFile(exchange);
            case "POST /api/passphrase" -> suggestPassphrase(exchange);
            case "GET /api/vaults" -> Http.sendJson(exchange, 200, vaultList());
            case "POST /api/vaults/open" -> switchVault(exchange, false);
            case "POST /api/vaults" -> switchVault(exchange, true);
            case "POST /api/vaults/rename" -> renameVault(exchange);
            case "POST /api/vaults/delete" -> deleteVault(exchange);
            case "POST /api/vaults/backup" -> backupVault(exchange);
            case "GET /api/sync" -> {
                requireVaults();
                requireUnlocked();
                Http.sendJson(exchange, 200, SyncDetailsDto.of(vaults.syncDetails()));
            }
            case "POST /api/sync" -> setUpSync(exchange);
            case "POST /api/sync/now" -> {
                requireVaults();
                requireUnlocked();
                vaults.syncNow();
                Http.sendNoContent(exchange);
            }
            case "POST /api/sync/ignore" -> {
                requireVaults();
                requireUnlocked();
                String id = Http.readJson(exchange, SyncIgnoreRequest.class).id();
                if (id == null) {
                    throw new IllegalArgumentException("id is missing");
                }
                Http.sendJson(exchange, 200, Map.of("result", vaults.ignoreSyncFile(id).name()));
            }
            case "POST /api/sync/leave" -> leaveSync(exchange);
            case "POST /api/sync/join" -> joinSync(exchange, asked);
            case "GET /api/sync/join" -> {
                requireVaults();
                SlowJob<SwitchableVault.Joined> last = join;
                if (last == null) {
                    Http.sendJson(exchange, 200, JoinDto.NONE);
                } else {
                    sendJoin(exchange, last, java.time.Duration.ZERO);
                }
            }
            case "POST /api/sync/rekey/preview" -> previewRekey(exchange, asked);
            case "POST /api/sync/rekey/take" -> decideRekey(exchange, asked, true);
            case "POST /api/sync/rekey/keep" -> decideRekey(exchange, asked, false);
            case "GET /api/sync/slots" -> {
                requireVaults();
                requireUnlocked();
                Http.sendJson(exchange, 200, vaults.heldSlotChanges().stream().map(HeldSlotDto::of).toList());
            }
            case "GET /api/sync/new-devices" -> {
                requireVaults();
                requireUnlocked();
                Http.sendJson(exchange, 200, vaults.newDevices().stream()
                        .map(d -> new NewDeviceDto(d.id(), d.label(), d.added() == null ? null : d.added().toString(),
                                d.removed() == null ? null : d.removed().toString())).toList());
            }
            case "POST /api/sync/new-devices/seen" -> {
                requireVaults();
                requireUnlocked();
                List<String> ids = Http.readJson(exchange, SeenDevicesRequest.class).ids();
                if (ids == null || ids.contains(null)) {
                    throw new IllegalArgumentException("ids must be a list of device ids");
                }
                vaults.seenDevices(ids);
                Http.sendNoContent(exchange);
            }
            case "POST /api/sync/devices/remove" -> removeDevice(exchange);
            case "POST /api/sync/slots/master" -> takeOverMaster(exchange);
            case "POST /api/sync/slots/confirm" -> decideSlotChange(exchange, SwitchableVault::confirmSlotChange);
            case "POST /api/sync/slots/keep" -> decideSlotChange(exchange, SwitchableVault::keepOwnSlot);
            case "POST /api/vault/merge" -> mergeCopy(exchange);
            case "POST /api/vault/merge/trash" -> trashConflictCopy(exchange);
            default -> routeEntry(exchange, method, path);
        }
    }

    private void routeEntry(HttpExchange exchange, String method, String path)
            throws IOException, WrongMasterException, WrongKeyFileException {
        Matcher rotation = ROTATION_PATH.matcher(path);
        if (rotation.matches() && method.equals("POST")) {
            requireUnlocked();
            vault.rotationDone(UUID.fromString(rotation.group(1)));
            Http.sendNoContent(exchange);
            return;
        }
        Matcher browser = BROWSER_PATH.matcher(path);
        if (browser.matches()) {
            routeBrowser(exchange, method, browser.group(1), browser.group(2), browser.group(3));
            return;
        }
        Matcher attachments = ATTACHMENT_PATH.matcher(path);
        if (attachments.matches()) {
            routeAttachment(exchange, method, parseId(attachments.group(1)),
                    attachments.group(2) == null ? null : parseId(attachments.group(2)),
                    attachments.group(3) == null ? "" : attachments.group(3));
            return;
        }
        Matcher fields = FIELD_PATH.matcher(path);
        if (fields.matches()) {
            routeField(exchange, method, parseId(fields.group(1)), fields.group(2) == null ? null : parseId(fields.group(2)),
                    fields.group(3) == null ? "" : fields.group(3));
            return;
        }
        Matcher matcher = ENTRY_PATH.matcher(path);
        if (!matcher.matches()) {
            throw new NotFoundException();
        }
        UUID id = parseId(matcher.group(1));
        String action = matcher.group(2) == null ? "" : matcher.group(2);
        switch (method + " " + action) {
            case "GET " -> {
                requireUnlocked();
                Http.sendJson(exchange, 200, EntryDetailsDto.of(vault.details(id)));
            }
            case "PUT /content" -> editContent(exchange, id);
            case "PUT " -> updateEntry(exchange, id);
            case "DELETE " -> {
                requireUnlocked();
                vault.delete(id);
                Http.sendNoContent(exchange);
            }
            case "POST /trash" -> {
                requireUnlocked();
                Http.sendJson(exchange, 200, dto(vault.moveToTrash(id)));
            }
            case "POST /keep-version" -> {
                requireUnlocked();
                Http.sendJson(exchange, 200, EntryDetailsDto.of(vault.keepConflictVersion(id)));
            }
            case "POST /delete-version" -> {
                requireUnlocked();
                vault.deleteConflictVersion(id);
                Http.sendNoContent(exchange);
            }
            case "POST /restore" -> {
                requireUnlocked();
                Http.sendJson(exchange, 200, dto(vault.restore(id)));
            }
            case "POST /rotate" -> rotate(exchange, id);
            case "POST /password" -> password(exchange, id);
            case "PUT /password" -> setStoredPassword(exchange, id);
            default -> sendError(exchange, 405, "Method not allowed", Code.METHOD_NOT_ALLOWED);
        }
    }

    // ---- handlers ----

    private RecoveryCodeDto recoveryCodeDto() {
        return RecoveryCodeDto.of(vault.recoveryCode().orElse(null));
    }

    private StateDto state() {
        KdfParameters kdf = vault.kdfParameters();
        return new StateDto(vault.state().name(),
                new KdfDto(kdf.memoryKiB() / 1024, kdf.iterations(), kdf.parallelism()),
                idleLockSeconds, MasterPassphrase.MIN_CHARACTERS,
                new KeyFileDto(vault.requiresKeyFile(), preloadedKeyFile != null),
                new VaultNameDto(currentVaultName()), Version.current().orElse(null), tooNew(), vault.format(),
                vault.readOnly().map(ReadOnlyDto::of).orElse(null), SlotsDto.of(vault.slots()), recoveryCodeDto(),
                vault.rotationSummary().map(r -> new RotationStateDto(r.since().toString(), r.open())).orElse(null),
                bridge.uiState(), breachFiles.path(), vaults == null ? null : SyncDto.of(vaults.syncOverview()),
                vaults == null ? 0 : vaults.syncMerges(), vaults == null ? 0 : vaults.slotNews(),
                vaults == null ? null : vaults.waitingMasterNeedsKeyFile().map(WaitingMasterDto::new).orElse(null),
                vaults == null ? null : vaults.masterAtUnlock());
    }

    private TooNewDto tooNew() {
        int format = vault.tooNewFormat();
        if (format == 0) {
            return null;
        }
        return new TooNewDto(format, VaultFormat.firstVersionFor(format).orElse(null), VaultFormat.tooNewMessage(format));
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
            sendError(exchange, 409, "The vault already exists", Code.VAULT_ALREADY_CREATED);
            return;
        }
        // Frame: (1) key file text (empty: none, or the one given at start), (2) master passphrase, (3) and
        // (4) the two groups of the recovery code offered by POST /api/slots/recovery/new
        try (SecretFrame frame = readFrame(exchange, 4);
             KeyFile keyFile = !frame.isEmpty(0) ? KeyFile.parse(frame.field(0))
                     : preloadedKeyFile != null ? KeyFile.read(preloadedKeyFile) : null;
             Secret master = frame.passphrase(1, "master passphrase");
             Groups groups = Groups.read(frame, 2)) {
            MasterPassphrase.requireStrongEnough(master);
            checkLeaks(exchange, master);
            vault.create(master, keyFile, groups.confirmation());
        }
        Http.sendNoContent(exchange);
    }

    /** The two groups that confirm a recovery code, from two fields of a secret frame; wiped on close. */
    private record Groups(char[] first, char[] second) implements AutoCloseable {
        static Groups read(SecretFrame frame, int index) {
            char[] first = frame.chars(index);
            try {
                return new Groups(first, frame.chars(index + 1));
            } catch (RuntimeException e) {
                Arrays.fill(first, '\0');
                throw e;
            }
        }

        RecoveryConfirmation confirmation() {
            return new RecoveryConfirmation.Groups(first, second);
        }

        @Override
        public void close() {
            Arrays.fill(first, '\0');
            Arrays.fill(second, '\0');
        }
    }

    /**
     * A new recovery code to show (docs/API.md, POST /api/slots/recovery/new): before the vault exists
     * (for POST /api/vault) without a body; to replace the current code with
     * a re-entry (a secret frame of three fields). Answers the code as raw UTF-8, like a revealed
     * password, with the groups to confirm and its number in headers.
     */
    private void offerRecoveryCode(HttpExchange exchange) throws IOException, WrongMasterException, WrongKeyFileException {
        VaultService.State current = vault.state();
        if (current == VaultService.State.TOO_NEW) {
            throw new VaultTooNewException(vault.tooNewFormat());
        }
        if (current != VaultService.State.UNINITIALIZED) {
            requireUnlocked();
        }
        byte[] body = Http.readBody(exchange);
        try {
            if (body.length == 0) {
                sendOffer(exchange, vault.offerRecoveryCode(null));
                return;
            }
            Http.requireContentType(exchange, "application/octet-stream");
            try (SecretFrame frame = SecretFrame.parse(body, ReEntryFields.MASTER_FIELDS);
                 ReEntryFields reEntry = ReEntryFields.read(frame, 0, preloadedKeyFile)) {
                sendOffer(exchange, vault.offerRecoveryCode(reEntry.reEntry()));
            }
        } finally {
            Arrays.fill(body, (byte) 0);
        }
    }

    private static void sendOffer(HttpExchange exchange, RecoveryCodeOffer offer) throws IOException {
        try (offer) {
            exchange.getResponseHeaders().set("X-Recovery-Groups", offer.firstGroup() + "," + offer.secondGroup());
            exchange.getResponseHeaders().set("X-Recovery-Sequence", Long.toString(offer.sequence()));
            Http.send(exchange, 200, "text/plain; charset=utf-8", Secret.encodeUtf8(offer.text())); // wiped after sending
        }
    }

    /** Commits the offered recovery code. Frame: (1) and (2) the two groups as typed. */
    private void commitRecoveryCode(HttpExchange exchange) throws IOException {
        requireUnlocked();
        try (SecretFrame frame = readFrame(exchange, 2); Groups groups = Groups.read(frame, 0)) {
            vault.commitRecoveryCode(groups.confirmation());
        }
        Http.sendNoContent(exchange);
    }

    /**
     * "Forgot your master passphrase?" (docs/API.md, POST /api/recover/start). Frame: (1) the recovery
     * code as typed. The vault enters the state RECOVERING; answers the new recovery code like
     * POST /api/slots/recovery/new.
     */
    private void startRecovery(HttpExchange exchange) throws IOException, WrongRecoveryCodeException {
        VaultService.State current = vault.state();
        if (current == VaultService.State.TOO_NEW) {
            throw new VaultTooNewException(vault.tooNewFormat());
        }
        if (current != VaultService.State.LOCKED) {
            if (current == VaultService.State.UNINITIALIZED) {
                sendError(exchange, 409, "The vault does not exist yet", Code.NO_VAULT);
            } else {
                sendError(exchange, 409, "Lock the vault before you recover it", Code.LOCK_FIRST);
            }
            return;
        }
        RecoveryCodeOffer offer;
        try (SecretFrame frame = readFrame(exchange, 1)) {
            char[] code = frame.chars(0);
            try {
                offer = vault.startRecovery(code);
            } finally {
                Arrays.fill(code, '\0');
            }
        }
        sendOffer(exchange, offer);
    }

    /**
     * Ends the recover flow (POST /api/recover/finish). Frame: the master slot spec of
     * PUT /api/vault/master, i.e. (1) key file choice, (2) key file text, (3) new master passphrase,
     * then (4) and (5) the two groups of the new recovery code. One transaction; then the vault is unlocked.
     */
    private void finishRecovery(HttpExchange exchange) throws IOException {
        VaultService.State current = vault.state();
        if (current != VaultService.State.RECOVERING) {
            throw current == VaultService.State.UNLOCKED
                    ? new RefusedException(Code.NOT_RECOVERING, "The vault is not being recovered")
                    : new NotUnlockedException(current);
        }
        try (SecretFrame frame = readFrame(exchange, 5);
             KeyFile newKeyFile = newKeyFileOf(frame, 0);
             Secret next = frame.passphrase(2, "new master passphrase");
             Groups groups = Groups.read(frame, 3)) {
            MasterPassphrase.requireStrongEnough(next);
            checkLeaks(exchange, next);
            vault.finishRecovery(next, newKeyFile, groups.confirmation());
        }
        Http.sendNoContent(exchange);
    }

    /** The user's own lock: the last edits reach the sync folder first, if that is a matter of a moment. */
    private void lockForUser() {
        try {
            vault.syncBeforeLock();
        } finally {
            vault.lockVault();
        }
    }

    private void unlock(HttpExchange exchange) throws IOException, WrongMasterException, WrongKeyFileException {
        if (vault.state() == VaultService.State.TOO_NEW) {
            throw new VaultTooNewException(vault.tooNewFormat()); // before the body is read
        }
        if (vault.state() == VaultService.State.UNINITIALIZED) {
            sendError(exchange, 409, "The vault does not exist yet", Code.NO_VAULT);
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

    /** Lets this computer sync the open vault through a folder (concept folder-sync 8.1); waits up to 10 s for the folder. */
    private void setUpSync(HttpExchange exchange) throws IOException {
        requireVaults();
        requireUnlocked();
        SyncSetUpRequest request = Http.readJson(exchange, SyncSetUpRequest.class);
        if (request.exchange() == null || request.exchange().isEmpty()) {
            throw new InvalidInputException(Code.VALUE_REQUIRED, "The name of the vault's folder is missing",
                    Map.of("what", "exchange"));
        }
        vaults.setUpSync(syncFolder(request.folder()), request.exchange(), request.label() == null ? null : request.label().strip());
        Http.sendNoContent(exchange);
    }

    /**
     * The folder as the user typed it. A path that names another host is refused, as for the Pwned Passwords file: opening
     * it contacts that host, on Windows with the user's credentials. A share that the system has mounted has a local path.
     */
    private static Path syncFolder(String typed) {
        String text = typed == null ? "" : typed.strip();
        if (text.isEmpty()) {
            throw new InvalidInputException(Code.VALUE_REQUIRED, "The folder is missing", Map.of("what", "folder"));
        }
        String problem;
        if (app.hatchlock.health.BreachList.isNetworkPath(text)) {
            problem = "network";
        } else {
            try {
                Path path = Path.of(text);
                if (path.isAbsolute()) {
                    return path;
                }
                problem = "relative";
            } catch (java.nio.file.InvalidPathException e) {
                problem = "path";
            }
        }
        throw new InvalidInputException(Code.SYNC_FOLDER_INVALID, "Not the full path of a folder on this computer",
                Map.of("problem", problem));
    }

    /**
     * Makes a vault on this computer from the snapshots in a sync folder (concept folder-sync 8.2). The join runs on a thread of
     * its own, which owns the secrets; this waits for a while.
     */
    private void joinSync(HttpExchange exchange, SwitchableVault.Moment asked) throws IOException, WrongMasterException, WrongKeyFileException {
        requireVaults();
        SlowJob<SwitchableVault.Joined> started;
        try (SecretFrame frame = readFrame(exchange, 7)) {
            String name = text(frame, 0);
            Path folder = syncFolder(text(frame, 1));
            String file = text(frame, 2);
            String epoch = text(frame, 3);
            String label = text(frame, 4);
            if (isJoining()) { // before the key file is read, whose folder may hang as well
                throw joining();
            }
            KeyFile keyFile = !frame.isEmpty(5) ? KeyFile.parse(frame.field(5))
                    : preloadedKeyFile != null ? KeyFile.read(preloadedKeyFile) : null;
            Secret master;
            try {
                master = frame.passphrase(6, "master passphrase");
            } catch (RuntimeException e) {
                if (keyFile != null) {
                    keyFile.close();
                }
                throw e;
            }
            Runnable wipe = () -> {
                master.close();
                if (keyFile != null) {
                    keyFile.close();
                }
            };
            synchronized (this) {
                started = isJoining() ? null : SlowJob.start("hatchlock-join", () -> vaults.join(name, folder, file, epoch,
                        label == null ? null : label.strip(), master, keyFile, asked), wipe, vaults::lockCount, asked.locks());
                if (started != null) {
                    join = started;
                }
            }
            if (started == null) {
                wipe.run();
                throw joining();
            }
        }
        sendJoin(exchange, started, joinAnswers);
    }

    private boolean isJoining() {
        SlowJob<SwitchableVault.Joined> last = join;
        return last != null && last.isRunning();
    }

    private static RefusedException joining() {
        return new RefusedException(Code.SYNC_JOINING, "Another join is still running");
    }

    /** A field of a frame that is no secret; null if it is empty. */
    private static String text(SecretFrame frame, int index) {
        return frame.isEmpty(index) ? null : new String(frame.chars(index));
    }

    private static void sendJoin(HttpExchange exchange, SlowJob<SwitchableVault.Joined> job, java.time.Duration longest)
            throws IOException, WrongMasterException, WrongKeyFileException {
        SwitchableVault.Joined joined;
        try {
            joined = job.outcome(longest);
        } catch (JoinChoiceException e) {
            if (job.isLockedSince()) {
                sendJoinLocked(exchange, longest);
                return;
            }
            Http.sendError(exchange, 409, e.getMessage(), Code.SYNC_JOIN_CHOICE.name(), Map.of(
                    "choices", e.choices().stream().map(JoinChoiceDto::of).toList(), "unopened", e.unopened(),
                    "unread", e.unread(), "tooMany", e.tooMany()));
            return;
        } catch (Exception e) {
            sendFailure(exchange, e);
            return;
        }
        if (job.isLockedSince()) { // one that still waits for its folder opens nothing any more
            sendJoinLocked(exchange, longest);
            return;
        }
        Http.sendJson(exchange, joined == null && !longest.isZero() ? 202 : 200, JoinDto.of(joined));
    }

    /** What a {@link SlowJob} threw: the rest of the dispatcher would read some of it as an answer about the vault as it is now. */
    private static void sendFailure(HttpExchange exchange, Exception e) throws IOException, WrongMasterException, WrongKeyFileException {
        switch (e) {
            case RefusedException refused when refused.code() == Code.VAULT_STATE -> sendCoded(exchange, 409, e.getMessage(), refused);
            case WrongMasterException told -> throw told;
            case WrongKeyFileException told -> throw told;
            case RuntimeException told when e instanceof Coded || e instanceof SyncSetupException
                    || e instanceof app.hatchlock.vault.CatchUpRefusedException || e instanceof KeyFileRequiredException
                    || e instanceof VaultExistsException || e instanceof VaultInUseException || e instanceof VaultStorageException
                    || e instanceof HeapCheck.Refused -> throw told;
            default -> sendError(exchange, 500, "Internal error", Code.INTERNAL_ERROR);
        }
    }

    // ---- another computer's re-key (concept folder-sync 7.2, 7.3) ----

    private interface RekeyStep {
        OtherRekeyDto run(String job) throws Exception;
    }

    /** What one request about a re-key holds until it has ended: the secrets, and the vault that it is about. */
    private final class RekeyRequest implements AutoCloseable {
        private final SwitchableVault.Moment asked;
        private final SwitchableVault.Rekeyed vault;
        private final List<Runnable> wipes = new java.util.ArrayList<>();
        private KeyFile formerKeyFile;
        private KeyFile keyFile;
        private Secret master;
        private boolean handedOver;

        RekeyRequest(SwitchableVault.Moment asked) {
            if (isRekeying()) { // before the key file is read, whose folder may hang as well
                throw rekeying();
            }
            this.asked = asked;
            this.vault = vaults.rekeyed(asked);
        }

        /** The key file (empty: that given at the start with --keyfile, if any) and the master passphrase of the other computer's re-key. */
        void readTheirs(SecretFrame frame, int keyFileIndex, int masterIndex) throws IOException {
            keyFile = keep(keyFile(frame, keyFileIndex));
            master = frame.passphrase(masterIndex, "master passphrase");
            wipes.add(master::close);
        }

        KeyFile keep(KeyFile file) {
            if (file != null) {
                wipes.add(file::close);
            }
            return file;
        }

        /** Runs on a thread of its own, which owns the secrets from now on, since the folder may hang; this waits for a while. */
        void start(HttpExchange exchange, String decision, RekeyStep step) throws IOException, WrongMasterException, WrongKeyFileException {
            String id = randomId();
            RekeyJob started;
            synchronized (ApiHandler.this) {
                if (isRekeying()) {
                    throw rekeying();
                }
                handedOver = true; // it wipes them also if it cannot start
                started = new RekeyJob(id, decision, asked, SlowJob.start("hatchlock-rekey", () -> step.run(id), this::wipe, vaults::lockCount, asked.locks()));
                rekeyJob = started;
            }
            sendRekey(exchange, started, joinAnswers);
        }

        private void wipe() {
            wipes.forEach(Runnable::run);
        }

        @Override
        public void close() {
            if (!handedOver) {
                wipe();
            }
        }
    }

    private String randomId() {
        byte[] id = new byte[16];
        random.nextBytes(id);
        return java.util.HexFormat.of().formatHex(id);
    }

    /** Frame: (1) a file name or empty, (2) the key file of the other master passphrase, (3) that of this vault's, (4) the other master passphrase. */
    private void previewRekey(HttpExchange exchange, SwitchableVault.Moment asked) throws IOException, WrongMasterException, WrongKeyFileException {
        requireVaults();
        requireUnlocked();
        try (SecretFrame frame = readFrame(exchange, 4); RekeyRequest request = new RekeyRequest(asked)) {
            String file = text(frame, 0);
            request.readTheirs(frame, 1, 3);
            request.formerKeyFile = request.keep(keyFile(frame, 2));
            request.start(exchange, null, job -> {
                shownRekey = null;
                app.hatchlock.vault.CatchUpPreview found = vaults.previewRekey(request.vault, file, request.master, request.keyFile, request.formerKeyFile);
                String id = randomId();
                shownRekey = new ShownRekey(id, found.shown(), asked);
                return new OtherRekeyDto("FOUND", job, RekeyFoundDto.of(id, found), null);
            });
        }
    }

    /**
     * Frame: a re-entry (three fields), (4) the id of the preview, (5) the key file of the other master passphrase, (6) that passphrase.
     *
     * @param take whether the other computer's re-key is taken over, which gives the vault another key. Else this computer's own one is kept: then
     *             nothing of the other one pauses the sync any more, which somebody at an open app must not bring about either
     */
    private void decideRekey(HttpExchange exchange, SwitchableVault.Moment asked, boolean take)
            throws IOException, WrongMasterException, WrongKeyFileException {
        requireVaults();
        int next = ReEntryFields.MASTER_FIELDS;
        try (SecretFrame frame = readFrame(exchange, next + 3)) {
            String decision = (take ? "take " : "keep ") + text(frame, next);
            RekeyJob last = rekeyJob;
            if (last != null && decision.equals(last.decision()) && !last.work().hasFailed(e -> !(e instanceof app.hatchlock.vault.TakenOverException))) {
                sendRekey(exchange, last, joinAnswers); // a browser repeats a request by itself whose connection was cut: the same answer, done once
                return;
            }
            requireUnlocked(); // after it: a lock may have come between the two
            decideRekey(exchange, asked, take, decision, frame);
        }
    }

    private void decideRekey(HttpExchange exchange, SwitchableVault.Moment asked, boolean take, String decision, SecretFrame frame)
            throws IOException, WrongMasterException, WrongKeyFileException {
        int next = ReEntryFields.MASTER_FIELDS;
        try (RekeyRequest request = new RekeyRequest(asked)) {
            ShownRekey shown = requireShown(text(frame, next), asked);
            ReEntryFields reEntry = ReEntryFields.read(frame, 0, preloadedKeyFile);
            request.wipes.add(reEntry::close);
            request.readTheirs(frame, next + 1, next + 2);
            request.formerKeyFile = reEntry.master().keyFile();
            vaults.verifyForRekeyed(request.vault, reEntry.reEntry());
            request.start(exchange, decision, job -> {
                RekeyTakenDto taken = null;
                if (take) {
                    taken = RekeyTakenDto.of(vaults.takeOverRekey(request.vault, shown.shown(), request.master, request.keyFile, request.formerKeyFile));
                } else {
                    vaults.keepOwnRekey(request.vault, shown.shown(), request.master, request.keyFile, request.formerKeyFile);
                }
                shownRekey = null;
                return new OtherRekeyDto(take ? "TAKEN" : "KEPT", job, null, taken);
            });
        }
    }

    /** What the user was shown last in this session of this vault; anything else has to be looked at again. */
    private ShownRekey requireShown(String id, SwitchableVault.Moment asked) {
        ShownRekey last = shownRekey;
        if (last == null || !last.id().equals(id) || !last.when().equals(asked)) {
            throw new RefusedException(Code.SYNC_REKEY_REFUSED, "This is not what was shown last", Map.of("problem", "GONE"));
        }
        return last;
    }

    /** The one in the frame, or that given at the start with --keyfile; null for none. */
    private KeyFile keyFile(SecretFrame frame, int index) throws IOException {
        return !frame.isEmpty(index) ? KeyFile.parse(frame.field(index)) : preloadedKeyFile != null ? KeyFile.read(preloadedKeyFile) : null;
    }

    private boolean isRekeying() {
        RekeyJob last = rekeyJob;
        return last != null && last.work().isRunning();
    }

    private static RefusedException rekeying() {
        return new RefusedException(Code.SYNC_REKEY_RUNNING, "Another computer's re-key is still being looked at");
    }

    private void sendRekey(HttpExchange exchange, RekeyJob job, java.time.Duration longest)
            throws IOException, WrongMasterException, WrongKeyFileException {
        OtherRekeyDto done = null;
        Exception failure = null;
        try {
            done = job.work().outcome(longest);
        } catch (Exception e) {
            failure = e;
        }
        if (!vaults.moment().equals(job.asked())) { // an outcome names computers and entries of that vault
            String bare = failure instanceof app.hatchlock.vault.TakenOverException ? "TAKEN"
                    : job.decides() && done != null ? done.result()
                    : job.decides() && failure == null ? "RUNNING" : null; // a lock that is announced waits for a write that began before
            if (bare != null) {
                Http.sendJson(exchange, bare.equals("RUNNING") && !longest.isZero() ? 202 : 200, new OtherRekeyDto(bare, job.id(), null, null));
            } else {
                Http.sendError(exchange, 409, "The app was locked meanwhile", Code.VAULT_STATE.name(),
                        Map.of("state", VaultService.State.LOCKED.name()));
            }
            return;
        }
        switch (failure) {
            case null -> Http.sendJson(exchange, done == null && !longest.isZero() ? 202 : 200,
                    done == null ? new OtherRekeyDto("RUNNING", job.id(), null, null) : done);
            case app.hatchlock.vault.TakenOverException e -> Http.sendJson(exchange, 200, new OtherRekeyDto("TAKEN", job.id(), null, null));
            case WrongMasterException e -> Http.sendError(exchange, 401, "Wrong master passphrase", Code.WRONG_MASTER.name(), THEIRS);
            case WrongKeyFileException e -> Http.sendError(exchange, 401, "Wrong key file", Code.WRONG_KEY_FILE.name(), THEIRS);
            case KeyFileRequiredException e -> Http.sendError(exchange, 400, "The re-keyed vault needs its key file", Code.KEY_FILE_REQUIRED.name(), THEIRS);
            default -> sendFailure(exchange, failure);
        }
    }

    /** It is about the other computer's re-key, not about the passphrase or key file of this vault. */
    private static final Map<String, Object> THEIRS = Map.of("of", "rekey");

    /** Nobody is told what computers a vault has after a lock, and nobody has to wait for a join that a lock ended. */
    private static void sendJoinLocked(HttpExchange exchange, java.time.Duration longest) throws IOException {
        if (longest.isZero()) {
            Http.sendJson(exchange, 200, JoinDto.NONE);
        } else {
            Http.sendError(exchange, 409, "The app was locked meanwhile", Code.VAULT_STATE.name(),
                    Map.of("state", VaultService.State.LOCKED.name()));
        }
    }

    /** Stops the sync on this computer (concept folder-sync 8.3); waits up to 3 s for a last cycle. */
    private void leaveSync(HttpExchange exchange) throws IOException {
        requireVaults();
        requireUnlocked();
        Boolean tellOthers = Http.readJson(exchange, SyncLeaveRequest.class).tellOthers();
        if (tellOthers == null) {
            throw new IllegalArgumentException("tellOthers must be true or false");
        }
        Http.sendJson(exchange, 200, new SyncLeftDto(vaults.leaveSync(tellOthers).name()));
    }

    /**
     * Takes a master passphrase over that another computer set (docs/API.md, POST /api/sync/slots/master). Frame: (1) the
     * token of the change, (2) the key file text (empty: the one given at start with --keyfile, if any), (3) the new master
     * passphrase, which opening the new slot proves.
     */
    private void takeOverMaster(HttpExchange exchange) throws IOException, WrongMasterException, WrongKeyFileException {
        requireVaults();
        requireUnlocked();
        try (SecretFrame frame = readFrame(exchange, 3)) {
            String token = changeToken(frame, 0);
            try (KeyFile keyFile = !frame.isEmpty(1) ? KeyFile.parse(frame.field(1))
                         : preloadedKeyFile != null ? KeyFile.read(preloadedKeyFile) : null;
                 Secret next = frame.passphrase(2, "new master passphrase")) {
                vaults.takeOverMaster(token, next, keyFile);
            }
        }
        Http.sendNoContent(exchange);
    }

    private interface SlotDecision {
        void on(SwitchableVault vaults, ReEntry reEntry, String token) throws WrongMasterException, WrongKeyFileException;
    }

    /** POST /api/sync/slots/confirm and /keep. Frame: a re-entry (three fields), then (4) the token of the change. */
    private void decideSlotChange(HttpExchange exchange, SlotDecision decision)
            throws IOException, WrongMasterException, WrongKeyFileException {
        requireVaults();
        requireUnlocked();
        try (SecretFrame frame = readFrame(exchange, ReEntryFields.MASTER_FIELDS + 1)) {
            String token = changeToken(frame, ReEntryFields.MASTER_FIELDS);
            try (ReEntryFields reEntry = ReEntryFields.read(frame, 0, preloadedKeyFile)) {
                decision.on(vaults, reEntry.reEntry(), token);
            }
        }
        Http.sendNoContent(exchange);
    }

    /** POST /api/sync/devices/remove. Frame: a re-entry (three fields), (4) the id of the computer, (5) empty or "anyway". */
    private void removeDevice(HttpExchange exchange) throws IOException, WrongMasterException, WrongKeyFileException {
        requireVaults();
        requireUnlocked();
        try (SecretFrame frame = readFrame(exchange, ReEntryFields.MASTER_FIELDS + 2)) {
            String id = new String(frame.field(ReEntryFields.MASTER_FIELDS), java.nio.charset.StandardCharsets.US_ASCII);
            String anyway = new String(frame.field(ReEntryFields.MASTER_FIELDS + 1), java.nio.charset.StandardCharsets.US_ASCII);
            if (!DEVICE_ID.matcher(id).matches() || !anyway.isEmpty() && !anyway.equals("anyway")) {
                throw new InvalidInputException(Code.MALFORMED_REQUEST, "Malformed request");
            }
            try (ReEntryFields reEntry = ReEntryFields.read(frame, 0, preloadedKeyFile)) {
                vaults.removeDevice(reEntry.reEntry(), id, !anyway.isEmpty());
            }
        }
        Http.sendNoContent(exchange);
    }

    /** The hash that names a change: 64 lower-case hex digits. */
    private static String changeToken(SecretFrame frame, int index) {
        String token = new String(frame.field(index), java.nio.charset.StandardCharsets.US_ASCII);
        if (!CHANGE_TOKEN.matcher(token).matches()) {
            throw new InvalidInputException(Code.MALFORMED_REQUEST, "Malformed request");
        }
        return token;
    }

    /**
     * Merges a conflict copy of the vault folder into the open vault (concept folder-sync 8.4): only a file that
     * {@code conflictCopies} lists, by its name, never a path from the request.
     */
    private void mergeCopy(HttpExchange exchange) throws IOException {
        requireVaults();
        requireUnlocked();
        Http.sendJson(exchange, 200, MergeDto.of(vault.mergeCopy(
                conflictCopy(Http.readJson(exchange, MergeRequest.class).file()))));
    }

    /** Moves a conflict copy, once merged, into the trash folder of the vault folder; nothing is deleted. */
    private void trashConflictCopy(HttpExchange exchange) throws IOException {
        requireVaults();
        requireUnlocked();
        TrashCopyRequest request = Http.readJson(exchange, TrashCopyRequest.class);
        Path copy = conflictCopy(request.file());
        if (request.sha256() == null) {
            throw new InvalidInputException(Code.VALUE_REQUIRED, "The hash of the merged file is missing",
                    Map.of("what", "sha256"));
        }
        Path trashed = vaults.trashCopy(copy, request.sha256());
        Http.sendJson(exchange, 200, new TrashedDto(trashed.toString()));
    }

    /** The file a request names: one that {@code conflictCopies} lists, never a path from the request. */
    private Path conflictCopy(String name) {
        return vaults.directory().conflictCopies().stream()
                .map(VaultDirectory.ConflictCopy::file)
                .filter(f -> f.getFileName().toString().equals(name))
                .findFirst()
                .orElseThrow(() -> new InvalidInputException(Code.VALUE_REQUIRED, "Choose one of the possible conflict"
                        + " copies of the vault folder", Map.of("what", "file")));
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
            sendError(exchange, 500, e.getMessage(), Code.WORD_LIST_UNAVAILABLE);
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

    /**
     * Writes a new master slot: a new (or the same) master passphrase, with or without a key file
     * (docs/API.md, PUT /api/vault/master). Frame: a re-entry (three fields), then the master slot
     * spec: (4) key file choice, one byte: 0 none, 1 the key file of field 5, 2 the key file given at
     * start (--keyfile); (5) the key file text (only with choice 1); (6) the new master passphrase.
     * The choice is explicit, so a vault's key file is never dropped because a field was left empty.
     */
    private void setMaster(HttpExchange exchange) throws IOException, WrongMasterException, WrongKeyFileException {
        requireUnlocked();
        try (SecretFrame frame = readFrame(exchange, ReEntryFields.MASTER_FIELDS + 3);
             ReEntryFields reEntry = ReEntryFields.read(frame, 0, preloadedKeyFile);
             KeyFile newKeyFile = newKeyFileOf(frame, ReEntryFields.MASTER_FIELDS);
             Secret next = frame.passphrase(ReEntryFields.MASTER_FIELDS + 2, "new master passphrase")) {
            MasterPassphrase.requireStrongEnough(next);
            if (!MasterPassphrase.same(reEntry.master().passphrase(), next)) {
                checkLeaks(exchange, next); // not when only the key file changes: the master stays what it was
            }
            vault.setMaster(reEntry.reEntry(), next, newKeyFile);
        }
        Http.sendNoContent(exchange);
    }

    /** Fields of a re-key request before the two groups: a re-entry, the master slot spec (3), the consent byte. */
    private static final int REKEY_FIELDS = ReEntryFields.MASTER_FIELDS + 4;

    /** The consent byte of a re-key frame: 1 removes the vault's passkey and device slots, 0 refuses to. */
    private static boolean removeOtherSlots(SecretFrame frame, int index) {
        byte[] consent = frame.field(index);
        if (consent.length != 1 || (consent[0] != 0 && consent[0] != 1)) {
            throw new InvalidInputException(Code.MALFORMED_REQUEST, "Malformed request");
        }
        return consent[0] == 1;
    }

    /**
     * The first step of a re-key (docs/API.md, POST /api/vault/rekey/new). Frame: a re-entry (three fields), the master
     * slot spec as for PUT /api/vault/master (key file choice, key file text, new master passphrase) and (7) one byte,
     * 1 if the vault's passkey and device slots may be removed. Checks everything and answers the new recovery code
     * like POST /api/slots/recovery/new; writes nothing.
     */
    private void offerRekey(HttpExchange exchange) throws IOException, WrongMasterException, WrongKeyFileException {
        requireUnlocked();
        try (SecretFrame frame = readFrame(exchange, REKEY_FIELDS);
             ReEntryFields reEntry = ReEntryFields.read(frame, 0, preloadedKeyFile);
             KeyFile newKeyFile = newKeyFileOf(frame, ReEntryFields.MASTER_FIELDS);
             Secret next = frame.passphrase(ReEntryFields.MASTER_FIELDS + 2, "new master passphrase")) {
            MasterPassphrase.requireStrongEnough(next);
            if (!MasterPassphrase.same(reEntry.master().passphrase(), next)) {
                checkLeaks(exchange, next); // the same master is SAME_MASTER, refused first by the vault
            }
            sendOffer(exchange, vault.offerRekey(reEntry.reEntry(), next, newKeyFile,
                    removeOtherSlots(frame, REKEY_FIELDS - 1)));
        }
    }

    /**
     * The re-key (docs/API.md, POST /api/vault/rekey). Frame: the fields of POST /api/vault/rekey/new, then (8) and (9)
     * the two groups of the offered recovery code. Answers what it did, or after a while that it goes on: a large vault takes longer
     * than the server lets a request last ({@link JdkServerLimits#SLOW_ANSWERS}), and a repeated request would find the offered code used.
     */
    private void rekey(HttpExchange exchange) throws IOException, WrongMasterException, WrongKeyFileException {
        requireUnlocked();
        java.util.Deque<AutoCloseable> secrets = new java.util.ArrayDeque<>();
        Runnable wipe = () -> secrets.forEach(ApiHandler::closeQuietly);
        boolean handedOver = false;
        try (SecretFrame frame = readFrame(exchange, REKEY_FIELDS + 2)) {
            ReEntryFields reEntry = keep(secrets, ReEntryFields.read(frame, 0, preloadedKeyFile));
            KeyFile newKeyFile = keep(secrets, newKeyFileOf(frame, ReEntryFields.MASTER_FIELDS));
            Secret next = keep(secrets, frame.passphrase(ReEntryFields.MASTER_FIELDS + 2, "new master passphrase"));
            Groups groups = keep(secrets, Groups.read(frame, REKEY_FIELDS));
            boolean removeOtherSlots = removeOtherSlots(frame, REKEY_FIELDS - 1);
            MasterPassphrase.requireStrongEnough(next);
            if (!MasterPassphrase.same(reEntry.master().passphrase(), next)) {
                checkLeaks(exchange, next); // the same master is SAME_MASTER, refused first by the vault
            }
            handedOver = true; // it wipes them also if it cannot start
            VaultRekey started = new VaultRekey(randomId(), SlowJob.start("hatchlock-vault-rekey",
                    () -> vault.rekey(reEntry.reEntry(), next, newKeyFile, removeOtherSlots, groups.confirmation()), wipe, () -> 0, 0));
            vaultRekey = started;
            sendVaultRekey(exchange, started, joinAnswers);
        } finally {
            if (!handedOver) {
                wipe.run();
            }
        }
    }

    /** A re-key that was asked for, by the id that the page asks for it. */
    private record VaultRekey(String id, SlowJob<RekeyOutcome> work) {
    }

    private volatile VaultRekey vaultRekey;

    /** Nothing in the answer is secret, and it stays true after a lock. An error is the one that the request itself would have got. */
    private static void sendVaultRekey(HttpExchange exchange, VaultRekey rekey, java.time.Duration longest) throws IOException {
        RekeyOutcome outcome;
        try {
            outcome = rekey.work().outcome(longest);
        } catch (java.util.concurrent.ExecutionException e) { // an Error, perhaps after the commit: an answer, or the page asks for ever
            Http.sendError(exchange, 500, "Internal error", Code.INTERNAL_ERROR.name(), Map.of());
            return;
        } catch (Exception e) {
            throw ApiHandler.<RuntimeException>unchecked(e);
        }
        if (outcome == null) {
            Http.sendJson(exchange, longest.isZero() ? 200 : 202, Map.of("result", "RUNNING", "job", rekey.id()));
            return;
        }
        Http.sendJson(exchange, 200, new RekeyDto(outcome.since().toString(), outcome.open(), outcome.removedPasskeys(),
                outcome.removedDevices(), outcome.recoverySequence()));
    }

    /** For the caller's own handling of errors, which knows the checked ones of the vault. */
    @SuppressWarnings("unchecked")
    private static <E extends Exception> E unchecked(Exception e) throws E {
        throw (E) e;
    }

    private static <T extends AutoCloseable> T keep(java.util.Deque<AutoCloseable> secrets, T secret) {
        if (secret != null) {
            secrets.push(secret);
        }
        return secret;
    }

    private static void closeQuietly(AutoCloseable secret) {
        try {
            secret.close();
        } catch (Exception e) {
            throw new IllegalStateException(e); // none of them throws
        }
    }

    private static final Pattern CHANGE_TOKEN = Pattern.compile("[0-9a-f]{64}");
    private static final Pattern DEVICE_ID = Pattern.compile("[0-9a-f]{8}");

    /** A slot id in a request: 32 hex digits. */
    private static final Pattern SLOT_ID = Pattern.compile("[0-9a-fA-F]{32}");

    /**
     * Removes a device slot (docs/API.md, POST /api/slots/remove). Frame: a re-entry (three fields), then (4) the slot
     * id, 32 hex digits. Answers the slot removed.
     */
    private void removeDeviceSlot(HttpExchange exchange) throws IOException, WrongMasterException, WrongKeyFileException {
        requireUnlocked();
        app.hatchlock.vault.SlotInfo removed;
        try (SecretFrame frame = readFrame(exchange, ReEntryFields.MASTER_FIELDS + 1);
             ReEntryFields reEntry = ReEntryFields.read(frame, 0, preloadedKeyFile)) {
            String id = new String(frame.field(ReEntryFields.MASTER_FIELDS), java.nio.charset.StandardCharsets.US_ASCII);
            if (!SLOT_ID.matcher(id).matches()) {
                throw new InvalidInputException(Code.MALFORMED_REQUEST, "Malformed request");
            }
            removed = vault.removeDeviceSlot(reEntry.reEntry(), id);
        }
        Http.sendJson(exchange, 200, SlotDto.of(removed));
    }

    /** GET /api/rotation: the open rotation list, or 409 NO_ROTATION. */
    private void rotation(HttpExchange exchange) throws IOException {
        requireUnlocked();
        RotationList list = vault.rotation().orElseThrow(() -> new app.hatchlock.message.RefusedException(
                Code.NO_ROTATION, "There is no rotation list: the vault has not been re-keyed, or its list was closed."));
        Http.sendJson(exchange, 200, new RotationDto(list.since().toString(), list.items().stream()
                .map(item -> new RotationItemDto(item.id().toString(), item.kind(), item.title(), item.username(),
                        item.url(), item.password(), item.generated(), item.rotated(), item.trashed(), item.readOnly()))
                .toList()));
    }

    /** The key file of a master slot spec: choice byte at {@code index}, text at {@code index + 1}. */
    private KeyFile newKeyFileOf(SecretFrame frame, int index) {
        byte[] choice = frame.field(index);
        if (choice.length != 1) {
            throw new InvalidInputException(Code.MALFORMED_REQUEST, "Malformed request");
        }
        return switch (choice[0]) {
            case 0 -> {
                requireEmpty(frame, index + 1);
                yield null;
            }
            case 1 -> {
                if (frame.isEmpty(index + 1)) {
                    throw new InvalidInputException(Code.VALUE_REQUIRED, "The key file is missing", Map.of("what", "keyFile"));
                }
                yield KeyFile.parse(frame.field(index + 1));
            }
            case 2 -> {
                requireEmpty(frame, index + 1);
                if (preloadedKeyFile == null) {
                    throw new InvalidInputException(Code.NO_KEY_FILE_GIVEN, "The app was not started with --keyfile");
                }
                yield KeyFile.read(preloadedKeyFile);
            }
            default -> throw new InvalidInputException(Code.MALFORMED_REQUEST, "Malformed request");
        };
    }

    private static void requireEmpty(SecretFrame frame, int index) {
        if (!frame.isEmpty(index)) {
            throw new InvalidInputException(Code.MALFORMED_REQUEST, "Malformed request");
        }
    }

    /**
     * The copies of the open vault that still open with an earlier master passphrase or key file
     * (concept 15.4): its backups in {@code backups/}. Unlocked vault only.
     */
    private List<Path> oldCopies() {
        requireUnlocked();
        java.util.Set<Path> copies = new java.util.TreeSet<>();
        if (vaults != null) {
            copies.addAll(vaults.directory().backupsOf(vaults.currentName()));
        }
        return List.copyOf(copies);
    }

    /**
     * Moves copies of the open vault into the trash folder of the vault folder, e.g. after a change
     * of the master passphrase. Only files that {@link #oldCopies} lists are accepted, so the request
     * cannot move anything else.
     */
    private void trashOldCopies(HttpExchange exchange) throws IOException {
        requireVaults();
        TrashRequest request = Http.readJson(exchange, TrashRequest.class);
        if (request.files() == null || request.files().isEmpty()) {
            throw new InvalidInputException(Code.VALUE_REQUIRED, "No files given", Map.of("what", "files"));
        }
        List<Path> known = oldCopies();
        List<Path> chosen = new ArrayList<>();
        for (String file : request.files()) {
            Path path;
            try {
                path = Path.of(file).toAbsolutePath().normalize();
            } catch (java.nio.file.InvalidPathException e) {
                throw new InvalidInputException(Code.NOT_A_COPY, "Not a copy of this vault: " + file, Map.of("file", file), e);
            }
            if (!known.contains(path)) {
                throw new InvalidInputException(Code.NOT_A_COPY, "Not a copy of this vault: " + file, Map.of("file", file));
            }
            chosen.add(path);
        }
        List<String> trashed = new ArrayList<>();
        for (Path copy : chosen) {
            trashed.add(vaults.directory().moveToTrash(copy).toString());
        }
        Http.sendJson(exchange, 200, new TrashedFilesDto(trashed));
    }

    private List<EntryDto> entries() {
        requireUnlocked();
        List<Entry> all = vault.entries();
        // the list with its details is the largest JSON answer: refuse it before it is built if the heap is short
        // (about 4 KiB of JSON per entry is generous; most take well under one)
        HeapCheck.require((long) all.size() * LIST_BYTES_PER_ENTRY);
        return all.stream().map(this::dto).toList();
    }

    /** What the heap check of GET /api/entries counts per entry. */
    static final int LIST_BYTES_PER_ENTRY = 4096;

    private void createEntry(HttpExchange exchange) throws IOException {
        requireUnlocked();
        CreateEntryRequest request = Http.readJson(exchange, CreateEntryRequest.class);
        PasswordPolicy policy = requirePolicy(request.policy());
        Entry entry = vault.add(new EntryDraft(request.site(), request.url(), request.username(), request.notes()), policy);
        Http.sendJson(exchange, 201, dto(entry));
    }

    private void importEntry(HttpExchange exchange) throws IOException, InvalidTokenException {
        requireUnlocked();
        ImportEntryRequest request = Http.readJson(exchange, ImportEntryRequest.class);
        Token token = TokenCodec.decode(request.token());
        Entry entry = vault.importToken(new EntryDraft(request.site(), request.url(), request.username(), request.notes()), token);
        Http.sendJson(exchange, 201, dto(entry));
    }

    /** Frame: (1) JSON as for POST /api/entries/import, then a re-entry with the master (three fields). */
    private void importEntryWithMaster(HttpExchange exchange)
            throws IOException, InvalidTokenException, WrongMasterException, WrongKeyFileException {
        requireUnlocked();
        try (SecretFrame frame = readFrame(exchange, 1 + ReEntryFields.MASTER_FIELDS)) {
            ImportEntryRequest request = Http.parseJson(frame.field(0), ImportEntryRequest.class);
            Token token = TokenCodec.decode(request.token());
            EntryDraft draft = new EntryDraft(request.site(), request.url(), request.username(), request.notes());
            try (ReEntryFields reEntry = ReEntryFields.read(frame, 1, preloadedKeyFile)) {
                Http.sendJson(exchange, 201, dto(vault.importToken(draft, token, reEntry.master())));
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
        Http.sendJson(exchange, 201, dto(entry));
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
        Http.sendJson(exchange, 200, dto(entry));
    }

    /**
     * Import of an unencrypted file (preview or import): a CSV export or a JSON export (Bitwarden's, or the
     * complete export of this app), recognised by its content ({@link ImportFile}). The file bytes and every
     * password are wiped; responses never contain a password.
     */
    private void importCsv(HttpExchange exchange) throws IOException {
        requireUnlocked();
        Http.requireContentType(exchange, "application/octet-stream");
        CsvQuery query = CsvQuery.parse(exchange.getRequestURI().getRawQuery());
        int max = app.hatchlock.importer.BitwardenJson.MAX_OWN_EXPORT_FILE_BYTES; // CSV and other JSON: 5 MiB, checked by their readers
        requireHeapForImport(exchange, max);
        byte[] csv = Http.readBody(exchange, max);
        try {
            previewOrImport(exchange, query, csv);
        } finally {
            Arrays.fill(csv, (byte) 0);
        }
    }

    /**
     * Import of an encrypted file: an age file with a passphrase (this app's encrypted export, CSV or JSON
     * inside) or a password-protected Bitwarden or Proton Pass export. Frame: (1) the passphrase, (2) the file.
     * <p>
     * The body is never held whole: the frame is read from the request stream, the passphrase into memory and the
     * file straight into a private temporary file (owner only, ciphertext only, deleted when the request ends). An age
     * file is then decrypted as a stream, twice ({@link ImportFile.Opened}): once for the entries, once for the
     * attachments, which go straight into the arrays the import keeps (none in a preview). The other encrypted
     * formats (at most 16 MiB) are read from the file and decrypted as before. The passphrase and every decrypted byte
     * are wiped.
     */
    private void importAge(HttpExchange exchange) throws IOException, AgeException {
        requireUnlocked();
        Http.requireContentType(exchange, "application/octet-stream");
        CsvQuery query = CsvQuery.parse(exchange.getRequestURI().getRawQuery());
        long declared = Http.declaredLength(exchange);
        if (declared > ImportFile.MAX_FILE_BYTES + 4096L) {
            throw new Http.BodyTooLargeException();
        }
        HeapCheck.require(IMPORT_STREAM_BYTES); // the buffers of the streams; the content has checks of its own
        byte[] passphraseBytes = null;
        java.nio.file.Path temp = null;
        try {
            InputStream in = exchange.getRequestBody(); // closed by the exchange
            passphraseBytes = frameField(in, MAX_PASSPHRASE_FIELD);
            if (passphraseBytes.length == 0) { // before the file is copied
                throw new InvalidInputException(Code.VALUE_REQUIRED, "The export passphrase is required", Map.of("what", "exportPassphrase"));
            }
            long fileLength = frameLength(in);
            if (fileLength > ImportFile.MAX_FILE_BYTES) {
                throw importFileTooLarge();
            }
            temp = privateTempFile();
            copyExactly(in, temp, fileLength);
            if (in.read() != -1) {
                throw new InvalidInputException(Code.MALFORMED_REQUEST, "Malformed request");
            }
            try (Secret passphrase = AgeFile.passphraseFromUtf8(passphraseBytes.clone())) {
                if (ImportFile.isAgeFile(temp)) {
                    try (ImportFile.Opened opened = ImportFile.open(temp, passphrase)) {
                        previewOrImport(exchange, query, keep -> ImportFile.plan(opened, vault.entries(),
                                query.duplicates(), vault.attachmentRoom(), keep));
                    }
                    return;
                }
                if (fileLength > app.hatchlock.importer.BitwardenJson.MAX_OWN_EXPORT_BYTES) {
                    throw importFileTooLarge(); // the other encrypted formats: at most 16 MiB
                }
                byte[] file = java.nio.file.Files.readAllBytes(temp);
                byte[] csv = null;
                try {
                    csv = ImportFile.decrypt(file, passphrase);
                    byte[] content = csv;
                    previewOrImport(exchange, query, keep -> ImportFile.plan(content, vault.entries(), query.duplicates(),
                            vault.attachmentRoom(), keep));
                } finally {
                    Arrays.fill(file, (byte) 0);
                    if (csv != null) {
                        Arrays.fill(csv, (byte) 0);
                    }
                }
            }
        } finally {
            if (passphraseBytes != null) {
                Arrays.fill(passphraseBytes, (byte) 0);
            }
            if (temp != null) {
                try {
                    java.nio.file.Files.deleteIfExists(temp);
                } catch (IOException e) {
                    // never masks the outcome of the request; the startup sweep removes it (sweepImportFiles)
                }
            }
        }
    }

    /**
     * The owner a file this process creates gets, as the file system reports it: compared with the owner of a stale
     * file, it means the same on every system (a name looked up from {@code user.name} does not on Windows, where an
     * owner is {@code DOMAIN\\user} or a group such as Administrators).
     */
    private static java.nio.file.attribute.UserPrincipal ownerOfNewFile(java.nio.file.Path folder) throws IOException {
        java.nio.file.Path probe = java.nio.file.Files.createTempFile(folder, "hatchlock-owner-", ".probe");
        try {
            return java.nio.file.Files.getOwner(probe, java.nio.file.LinkOption.NOFOLLOW_LINKS);
        } finally {
            java.nio.file.Files.deleteIfExists(probe);
        }
    }

    /** Prefix of the temporary files of an encrypted import ({@link #privateTempFile}). */
    static final String IMPORT_FILE_PREFIX = "hatchlock-import-";

    /**
     * Deletes the temporary files an encrypted import of this user left behind (a crash or a failed delete): files
     * named {@code hatchlock-import-*.tmp} in the temporary folder that this user owns and that were last written
     * more than an hour ago (another instance of the app, for another vault, may be importing right now). They hold
     * ciphertext only. Called once when the server starts; failures are ignored.
     */
    static void sweepImportFiles() {
        java.nio.file.Path folder = java.nio.file.Path.of(System.getProperty("java.io.tmpdir"));
        try (java.nio.file.DirectoryStream<java.nio.file.Path> files = java.nio.file.Files.newDirectoryStream(folder,
                IMPORT_FILE_PREFIX + "*.tmp")) {
            java.nio.file.attribute.UserPrincipal me = null;
            for (java.nio.file.Path file : files) {
                try {
                    if (me == null) {
                        me = ownerOfNewFile(folder);
                    }
                    java.time.Instant written = java.nio.file.Files.getLastModifiedTime(file,
                            java.nio.file.LinkOption.NOFOLLOW_LINKS).toInstant();
                    if (java.nio.file.Files.isRegularFile(file, java.nio.file.LinkOption.NOFOLLOW_LINKS)
                            && written.isBefore(java.time.Instant.now().minus(java.time.Duration.ofHours(1)))
                            && me.equals(java.nio.file.Files.getOwner(file, java.nio.file.LinkOption.NOFOLLOW_LINKS))) {
                        java.nio.file.Files.deleteIfExists(file);
                    }
                } catch (IOException | UnsupportedOperationException e) {
                    // left for the next start
                }
            }
        } catch (IOException e) {
            // no temporary folder to sweep
        }
    }

    /** The buffers an encrypted import streams through: the request, the file, two age chunks and the reader. */
    static final long IMPORT_STREAM_BYTES = 2L * 1024 * 1024;
    /** Longest passphrase field of an encrypted import. */
    private static final int MAX_PASSPHRASE_FIELD = 64 * 1024;

    private static InvalidInputException importFileTooLarge() {
        int mib = app.hatchlock.importer.BitwardenJson.MAX_OWN_EXPORT_FILE_BYTES >> 20;
        return new InvalidInputException(Code.IMPORT_FILE_TOO_LARGE, "The file is larger than " + mib + " MiB",
                Map.of("max", mib));
    }

    /** The length of the next field of a secret frame read from a stream (four bytes, big-endian). */
    private static long frameLength(InputStream in) throws IOException {
        byte[] length = in.readNBytes(4);
        if (length.length != 4) {
            throw new InvalidInputException(Code.MALFORMED_REQUEST, "Malformed request");
        }
        return ((long) (length[0] & 0xFF) << 24) | ((length[1] & 0xFF) << 16) | ((length[2] & 0xFF) << 8)
                | (length[3] & 0xFF);
    }

    /** The next field of a secret frame read from a stream, at most {@code max} bytes; the caller wipes it. */
    private static byte[] frameField(InputStream in, int max) throws IOException {
        long length = frameLength(in);
        if (length > max) {
            throw new InvalidInputException(Code.MALFORMED_REQUEST, "Malformed request");
        }
        byte[] field = in.readNBytes((int) length);
        if (field.length != length) {
            Arrays.fill(field, (byte) 0);
            throw new InvalidInputException(Code.MALFORMED_REQUEST, "Malformed request");
        }
        return field;
    }

    /**
     * A new, empty temporary file only the owner can read and write (POSIX {@code rw-------}; elsewhere the user's own
     * temporary folder), for the ciphertext of an import. The caller deletes it.
     */
    private static java.nio.file.Path privateTempFile() throws IOException {
        java.nio.file.Path temp;
        if (java.nio.file.FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            temp = java.nio.file.Files.createTempFile(IMPORT_FILE_PREFIX, ".tmp",
                    java.nio.file.attribute.PosixFilePermissions.asFileAttribute(
                            java.nio.file.attribute.PosixFilePermissions.fromString("rw-------")));
        } else {
            temp = java.nio.file.Files.createTempFile(IMPORT_FILE_PREFIX, ".tmp");
        }
        return temp;
    }

    /** Copies exactly {@code length} bytes of {@code in} into {@code file} through one buffer of 64 KiB. */
    private static void copyExactly(InputStream in, java.nio.file.Path file, long length) throws IOException {
        byte[] buffer = new byte[64 * 1024];
        try (OutputStream out = java.nio.file.Files.newOutputStream(file, java.nio.file.StandardOpenOption.WRITE,
                java.nio.file.StandardOpenOption.TRUNCATE_EXISTING)) {
            long left = length;
            while (left > 0) {
                int read = in.read(buffer, 0, (int) Math.min(buffer.length, left));
                if (read < 0) {
                    throw new InvalidInputException(Code.MALFORMED_REQUEST, "Malformed request");
                }
                out.write(buffer, 0, read);
                left -= read;
            }
        }
    }

    /**
     * The heap check before the body of an import is read (up to 64 MiB with attachments): the body, the frame's copy
     * of it, the decrypted content and the attachments decoded from it are about four times its size, what
     * {@link HeapCheck} asks room for. Refused before a byte is read; a body without a length counts as {@code max}.
     */
    private static void requireHeapForImport(HttpExchange exchange, int max) {
        long declared = Http.declaredLength(exchange);
        HeapCheck.require(declared >= 0 && declared <= max ? declared : max);
    }

    /**
     * Preview or import of an unencrypted file: CSV, JSON or a ZIP archive (Proton Pass, 1PUX) (not modified; the
     * caller wipes it).
     */
    private void previewOrImport(HttpExchange exchange, CsvQuery query, byte[] csv) throws IOException {
        previewOrImport(exchange, query, keep -> ImportFile.plan(csv, vault.entries(), query.duplicates(),
                vault.attachmentRoom(), keep));
    }

    /** The plan of an import file: {@code keepAttachments} false for a preview (they are checked, not kept). */
    @FunctionalInterface
    private interface Planner {
        ImportPreview plan(boolean keepAttachments);
    }

    private void previewOrImport(HttpExchange exchange, CsvQuery query, Planner planner) throws IOException {
        try (ImportPreview plan = planner.plan(!query.preview())) {
            if (query.preview()) {
                List<CsvItemDto> items = new ArrayList<>(plan.count());
                for (int i = 0; i < plan.count(); i++) {
                    ImportPreview.Item item = plan.item(i);
                    items.add(new CsvItemDto(item.title(), item.username(), item.url(), plan.isDuplicate(i), item.kind()));
                }
                List<NotImportedDto> notImported = plan.notImported().stream().map(NotImportedDto::of).toList();
                Http.sendJson(exchange, 200, new CsvPreviewDto(plan.format(), plan.count(), plan.duplicates(),
                        plan.skipped(), messages(plan.warnings()), NoticeDto.of(plan.warnings()), notImported, items));
                return;
            }
            ImportReport report = plan.importInto(vault); // one transaction
            Http.sendJson(exchange, 200, new CsvImportDto(report.imported(), report.duplicatesSkipped(), report.skipped(),
                    messages(report.warnings()), NoticeDto.of(report.warnings()), report.generated()));
        }
    }

    /**
     * Encrypted export: every entry with its current password as Bitwarden CSV, encrypted to an
     * age file with the export passphrase. Frame: a re-entry (three fields), checked first (an
     * unattended unlocked vault must not hand out its passwords), then (4) the export passphrase, at
     * least {@link AgeFile#MIN_PASSPHRASE_CHARACTERS} characters. The CSV is wiped; the file is
     * not secret without the passphrase.
     */
    private void exportAge(HttpExchange exchange) throws IOException, WrongMasterException, WrongKeyFileException {
        requireUnlocked();
        byte[] file;
        int count;
        List<String> skipped = new ArrayList<>();
        List<Notice> warnings = new ArrayList<>(); // fields of later kinds, left out
        int last = ReEntryFields.MASTER_FIELDS;
        try (SecretFrame frame = readFrame(exchange, last + 1);
             ReEntryFields reEntry = ReEntryFields.read(frame, 0, preloadedKeyFile)) {
            if (frame.isEmpty(last)) {
                throw new InvalidInputException(Code.VALUE_REQUIRED, "The export passphrase is required", Map.of("what", "exportPassphrase"));
            }
            try (Secret passphrase = AgeFile.passphraseFromUtf8(frame.field(last).clone())) {
                AgeFile.requireStrongEnough(passphrase);
                checkLeaks(exchange, passphrase);
                vault.verifyReEntry(reEntry.reEntry());
                List<Entry> entries = vault.entries();
                count = entries.size();
                byte[] csv = CsvExport.build(vault, entries, skipped, warnings);
                try {
                    file = AgeFile.encrypt(csv, passphrase, exportLogN, random);
                } finally {
                    Arrays.fill(csv, (byte) 0);
                }
            }
        }
        setExportWarnings(exchange, warnings);
        sendExport(exchange, "application/octet-stream", ".csv.age", count, skipped, file);
    }

    /**
     * Unencrypted export: the Bitwarden CSV in plain text. Frame: a re-entry (three fields),
     * checked first. The frontend makes the user type the vault name before it asks.
     */
    private void exportCsv(HttpExchange exchange) throws IOException, WrongMasterException, WrongKeyFileException {
        requireUnlocked();
        byte[] csv;
        int count;
        List<String> skipped = new ArrayList<>();
        List<Notice> warnings = new ArrayList<>(); // fields of later kinds, left out
        try (SecretFrame frame = readFrame(exchange, ReEntryFields.MASTER_FIELDS);
             ReEntryFields reEntry = ReEntryFields.read(frame, 0, preloadedKeyFile)) {
            vault.verifyReEntry(reEntry.reEntry());
            List<Entry> entries = vault.entries();
            count = entries.size();
            csv = CsvExport.build(vault, entries, skipped, warnings);
        }
        setExportWarnings(exchange, warnings);
        sendExport(exchange, "text/csv; charset=utf-8", ".csv", count, skipped, csv); // wiped after sending
    }

    /**
     * Encrypted complete export: every entry of every kind as Bitwarden JSON ({@link BitwardenJsonExport}), with the
     * attachments, encrypted to an age file with the export passphrase. Frame and checks as for {@code /api/export/age}.
     */
    private void exportJsonAge(HttpExchange exchange) throws IOException, WrongMasterException, WrongKeyFileException {
        requireUnlocked();
        List<String> skipped = new ArrayList<>();
        List<Notice> warnings = new ArrayList<>(); // what Bitwarden would refuse, a file too large for the import
        int last = ReEntryFields.MASTER_FIELDS;
        try (SecretFrame frame = readFrame(exchange, last + 1);
             ReEntryFields reEntry = ReEntryFields.read(frame, 0, preloadedKeyFile)) {
            if (frame.isEmpty(last)) {
                throw new InvalidInputException(Code.VALUE_REQUIRED, "The export passphrase is required", Map.of("what", "exportPassphrase"));
            }
            try (Secret passphrase = AgeFile.passphraseFromUtf8(frame.field(last).clone())) {
                AgeFile.requireStrongEnough(passphrase);
                checkLeaks(exchange, passphrase);
                vault.verifyReEntry(reEntry.reEntry());
                List<Entry> entries = vault.entries();
                sendStreamedExport(exchange, ".json.age", entries, skipped, warnings, passphrase);
            }
        }
    }

    /**
     * Unencrypted complete export: Bitwarden JSON in plain text. Frame: a re-entry (three fields), checked
     * first. The frontend makes the user type the vault name before it asks.
     */
    private void exportJson(HttpExchange exchange) throws IOException, WrongMasterException, WrongKeyFileException {
        requireUnlocked();
        byte[] json;
        int count;
        List<String> skipped = new ArrayList<>();
        List<Notice> warnings = new ArrayList<>();
        try (SecretFrame frame = readFrame(exchange, ReEntryFields.MASTER_FIELDS);
             ReEntryFields reEntry = ReEntryFields.read(frame, 0, preloadedKeyFile)) {
            vault.verifyReEntry(reEntry.reEntry());
            List<Entry> entries = vault.entries();
            count = entries.size();
            json = BitwardenJsonExport.build(vault, entries, skipped, warnings);
        }
        setExportWarnings(exchange, warnings);
        sendExport(exchange, "application/json; charset=utf-8", ".json", count, skipped, json); // wiped after sending
    }

    /**
     * Encrypted complete export of chosen entries only, e.g. to give some logins to another person: the same
     * Bitwarden JSON as {@code /api/export/json-age}, holding just these entries and their attachments, always encrypted (there is no
     * plain variant: a file to hand over should not carry secrets in plain text). Frame: a re-entry (three
     * fields), (4) the export passphrase, (5) the ids of the entries, UTF-8, separated by commas. The ids and the
     * passphrase are checked before the master; an id that is not (or no longer) an entry of the list is
     * {@code 404 ENTRY_NOT_FOUND}, none at all {@code 400 NO_ENTRIES_SELECTED}.
     */
    private void exportSelected(HttpExchange exchange) throws IOException, WrongMasterException, WrongKeyFileException {
        requireUnlocked();
        List<String> skipped = new ArrayList<>();
        List<Notice> warnings = new ArrayList<>();
        int last = ReEntryFields.MASTER_FIELDS;
        try (SecretFrame frame = readFrame(exchange, last + 2);
             ReEntryFields reEntry = ReEntryFields.read(frame, 0, preloadedKeyFile)) {
            Set<UUID> ids = selectedIds(frame.field(last + 1));
            if (frame.isEmpty(last)) {
                throw new InvalidInputException(Code.VALUE_REQUIRED, "The export passphrase is required", Map.of("what", "exportPassphrase"));
            }
            try (Secret passphrase = AgeFile.passphraseFromUtf8(frame.field(last).clone())) {
                AgeFile.requireStrongEnough(passphrase);
                checkLeaks(exchange, passphrase);
                vault.verifyReEntry(reEntry.reEntry());
                List<Entry> entries = vault.entries().stream().filter(e -> ids.contains(e.id())).toList();
                if (entries.size() != ids.size()) {
                    throw new NoSuchElementException("An entry of the selection is gone");
                }
                sendStreamedExport(exchange, "-selection.json.age", entries, skipped, warnings, passphrase);
            }
        }
    }

    /** Most entries one selection may name: as many as a vault holds at most is far below. */
    static final int MAX_SELECTED = 100_000;

    /** The ids of field (5) of {@code /api/export/selected}: UUIDs separated by commas, duplicates counted once. */
    private static Set<UUID> selectedIds(byte[] field) {
        String text = new String(field, java.nio.charset.StandardCharsets.UTF_8).strip();
        if (text.isEmpty()) {
            throw new InvalidInputException(Code.NO_ENTRIES_SELECTED, "Select at least one entry to export", Map.of());
        }
        String[] parts = text.split(",", -1);
        if (parts.length > MAX_SELECTED) {
            throw new IllegalArgumentException("Too many entries in the selection");
        }
        Set<UUID> ids = new java.util.LinkedHashSet<>();
        for (String part : parts) {
            try {
                ids.add(UUID.fromString(part.strip()));
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("The selection is not a list of entry ids", e);
            }
        }
        return ids;
    }

    /**
     * Opens the entries with the re-prompt flag for {@link VaultService#REPROMPT_WINDOW} (concept entry-model-2 4.2).
     * Frame: a re-entry (three fields), as for the export: one Argon2id run. Answers until when.
     */
    private void openReprompt(HttpExchange exchange) throws IOException, WrongMasterException, WrongKeyFileException {
        requireUnlocked();
        try (SecretFrame frame = readFrame(exchange, ReEntryFields.MASTER_FIELDS);
             ReEntryFields reEntry = ReEntryFields.read(frame, 0, preloadedKeyFile)) {
            vault.verifyReEntry(reEntry.reEntry());
        }
        Optional<java.time.Instant> until = vault.repromptOpenUntil();
        Http.sendJson(exchange, 200, new RepromptDto(until.map(java.time.Instant::toString).orElse(null)));
    }

    /** Until when a re-entry opened the entries with the re-prompt flag (ISO-8601, wall clock of the server). */
    record RepromptDto(String openUntil) {
    }

    /**
     * Sends an export. Values that could not be opened (damaged secret records) were left out: {@code
     * X-Export-Skipped} lists them as a JSON array of {@code "<title>: <label>"}, percent-encoded as UTF-8
     * (decodeURIComponent, then JSON.parse); absent if none.
     */
    private void sendExport(HttpExchange exchange, String contentType, String extension, int count, List<String> skipped,
                            byte[] body) throws IOException {
        exchange.getResponseHeaders().set("Content-Disposition", "attachment; filename=\"hatchlock-"
                + currentVaultName() + "-" + LocalDate.now() + extension + "\"");
        exchange.getResponseHeaders().set("X-Export-Entries", Integer.toString(count));
        if (!skipped.isEmpty()) {
            exchange.getResponseHeaders().set("X-Export-Skipped", percentEncoded(Http.JSON.writeValueAsString(skipped)));
        }
        Http.send(exchange, 200, contentType, body);
    }

    /**
     * Sends the encrypted complete export of {@code entries} as a stream: the entries are built first (their warnings
     * and skipped values go into the headers), then the response declares the exact length of the age file and the
     * JSON is encrypted chunk by chunk into it, each attachment read, encoded and wiped on the way
     * ({@link BitwardenJsonExport.Streamed}). Neither the JSON nor the age file is ever whole in memory. An
     * attachment that turns out damaged while the body is being sent cannot be left out of a declared length: the
     * response is cut off, so the download fails instead of giving a file without it (the vault names the damaged
     * attachment when it is downloaded).
     */
    private void sendStreamedExport(HttpExchange exchange, String extension, List<Entry> entries, List<String> skipped,
                                    List<Notice> warnings, Secret passphrase) throws IOException {
        try (BitwardenJsonExport.Streamed export = BitwardenJsonExport.stream(vault, entries, skipped, warnings, true);
             AgeFile.Encryptor encryptor = AgeFile.encryptor(passphrase, exportLogN, random)) {
            long length = encryptor.fileLength(export.length());
            Http.endRequestBody(exchange);
            com.sun.net.httpserver.Headers headers = exchange.getResponseHeaders();
            Http.securityHeaders(headers);
            headers.set("Content-Type", "application/octet-stream");
            headers.set("Content-Disposition", "attachment; filename=\"hatchlock-" + currentVaultName() + "-"
                    + LocalDate.now() + extension + "\"");
            headers.set("X-Export-Entries", Integer.toString(entries.size()));
            if (!skipped.isEmpty()) {
                headers.set("X-Export-Skipped", percentEncoded(Http.JSON.writeValueAsString(skipped)));
            }
            setExportWarnings(exchange, warnings);
            exchange.sendResponseHeaders(200, length);
            OutputStream body = exchange.getResponseBody();
            AgeFile.Stream age = null;
            try {
                age = encryptor.open(body);
                export.writeTo(age, false, skipped);
                age.close(); // complete: only now the last chunk is sealed
                body.close();
            } catch (RuntimeException | IOException e) {
                // never seal a partial content; the headers are sent, so no error response is possible any more:
                // the cut body fails the download
                if (age != null) {
                    age.abort();
                }
                exchange.close();
                return;
            }
            exchange.close();
        }
    }

    /**
     * The warnings of an export: {@code X-Export-Warnings} their English texts, {@code X-Export-Notices} the
     * same with their codes ({@link NoticeDto}); both JSON arrays, percent-encoded like {@code X-Export-Skipped}. At most
     * {@link ExportWarnings#MAX_SENT} warnings and one with the number of the others.
     */
    private static void setExportWarnings(HttpExchange exchange, List<Notice> all) throws IOException {
        List<Notice> warnings = ExportWarnings.capped(all); // headers stay small, whatever the vault holds
        exchange.getResponseHeaders().set("X-Export-Warnings", percentEncoded(Http.JSON.writeValueAsString(messages(warnings))));
        exchange.getResponseHeaders().set("X-Export-Notices",
                percentEncoded(Http.JSON.writeValueAsString(NoticeDto.of(warnings))));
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
                    throw new InvalidInputException(Code.MALFORMED_REQUEST, "Invalid query: use mode=preview or mode=import, "
                            + "optionally duplicates=skip or duplicates=add");
                }
            }
            if (mode == null) {
                throw new InvalidInputException(Code.MALFORMED_REQUEST,
                        "Invalid query: mode=preview or mode=import is required");
            }
            return new CsvQuery(mode.equals("preview"), duplicates == null ? DuplicateMode.SKIP : duplicates);
        }
    }

    private void updateEntry(HttpExchange exchange, UUID id) throws IOException {
        requireUnlocked();
        EditEntryRequest request = Http.readJson(exchange, EditEntryRequest.class);
        EntryDraft draft = new EntryDraft(request.site(), request.url(), request.username(), request.notes());
        Entry entry = request.was() == null ? vault.update(id, draft) : vault.update(id, draft, request.was().toDraft());
        Http.sendJson(exchange, 200, dto(entry));
    }

    private void rotate(HttpExchange exchange, UUID id) throws IOException {
        requireUnlocked();
        RotateRequest request = Http.readJson(exchange, RotateRequest.class);
        Http.sendJson(exchange, 200, dto(vault.rotate(id, requirePolicy(request.policy()))));
    }

    private void password(HttpExchange exchange, UUID id) throws IOException {
        requireUnlocked();
        Integer historyIndex = historyIndex(exchange.getRequestURI().getRawQuery());
        try (Password password = historyIndex == null ? vault.password(id) : vault.previousPassword(id, historyIndex)) {
            // raw bytes straight from the char[]; Http.send wipes the byte[] afterwards
            Http.send(exchange, 200, "text/plain; charset=utf-8", Secret.encodeUtf8(password.characters()));
        }
    }

    // ---- kinds and fields ----

    private void routeField(HttpExchange exchange, String method, UUID id, UUID fieldId, String action) throws IOException {
        String route = method + " " + (fieldId == null ? "" : "{field}") + action;
        switch (route) {
            case "POST " -> addField(exchange, id);
            case "PUT " -> reorderFields(exchange, id);
            case "PUT {field}" -> updateField(exchange, id, fieldId);
            case "DELETE {field}" -> removeField(exchange, id, fieldId);
            case "POST {field}/value" -> fieldValue(exchange, id, fieldId);
            case "GET {field}/code" -> {
                requireUnlocked();
                Totp.Code code = vault.oneTimeCode(id, fieldId);
                Http.sendJson(exchange, 200, new CodeDto(code.code(), code.remaining()));
            }
            default -> sendError(exchange, 405, "Method not allowed", Code.METHOD_NOT_ALLOWED);
        }
    }

    // ---- attachments of format 7 (docs/API.md, "Attachments")

    private void routeAttachment(HttpExchange exchange, String method, UUID id, UUID attachmentId, String action)
            throws IOException {
        String route = method + " " + (attachmentId == null ? "" : "{attachment}") + action;
        switch (route) {
            case "GET " -> {
                requireUnlocked();
                Http.sendJson(exchange, 200, vault.attachments(id).stream().map(AttachmentDto::of).toList());
            }
            case "POST " -> upload(exchange, id);
            case "POST {attachment}/content" -> download(exchange, id, attachmentId);
            case "DELETE {attachment}" -> {
                requireUnlocked();
                vault.detach(id, attachmentId);
                Http.sendNoContent(exchange);
            }
            default -> sendError(exchange, 405, "Method not allowed", Code.METHOD_NOT_ALLOWED);
        }
    }

    /**
     * Frame: (1) the file name as UTF-8, (2) the content. The body limit is {@link #MAX_UPLOAD_BYTES}; the heap
     * check runs before the body is read, on its declared length.
     */
    private void upload(HttpExchange exchange, UUID id) throws IOException {
        requireUnlocked();
        Http.requireContentType(exchange, "application/octet-stream");
        long declared = Http.declaredLength(exchange);
        if (declared > MAX_UPLOAD_BYTES) {
            throw new Http.BodyTooLargeException();
        }
        HeapCheck.require(declared >= 0 ? declared : MAX_UPLOAD_BYTES);
        // the checks that need no content, before 1 MiB is read: the file has at least the declared length less the
        // name and the framing; the full checks follow with the content
        vault.checkAttach(id, Math.max(0, declared - UPLOAD_FRAMING));
        byte[] body = Http.readBody(exchange, MAX_UPLOAD_BYTES);
        AttachmentInfo info;
        try (SecretFrame frame = SecretFrame.parse(body, 2)) {
            Arrays.fill(body, (byte) 0);
            String name = new String(frame.chars(0)); // a name is not secret
            info = vault.attach(id, name, frame.field(1));
        } finally {
            Arrays.fill(body, (byte) 0);
        }
        Http.sendJson(exchange, 201, AttachmentDto.of(info));
    }

    /**
     * The content as opaque bytes: {@code application/octet-stream}, {@code Content-Disposition: attachment}
     * with the name for saving (control and format characters replaced) in RFC 6266 form, {@code nosniff}.
     * Sent only after every check of the download passed; wiped after sending.
     */
    private void download(HttpExchange exchange, UUID id, UUID attachmentId) throws IOException {
        requireUnlocked();
        AttachmentInfo info = vault.attachments(id).stream().filter(a -> a.id().equals(attachmentId)).findFirst()
                .orElseThrow(() -> new NoSuchElementException("No such attachment"));
        byte[] content = vault.attachment(id, attachmentId);
        exchange.getResponseHeaders().set("Content-Disposition", contentDisposition(info.suggestedFileName()));
        Http.send(exchange, 200, "application/octet-stream", content);
    }

    /** Every byte of the UTF-8 but A-Z, a-z, 0-9 and {@code -._~} as {@code %XX}: safe in a header, decodeURIComponent reads it. */
    static String percentEncoded(String text) {
        StringBuilder encoded = new StringBuilder(text.length() * 3);
        for (byte b : text.getBytes(java.nio.charset.StandardCharsets.UTF_8)) {
            int c = b & 0xff;
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || "-._~".indexOf(c) >= 0) {
                encoded.append((char) c);
            } else {
                encoded.append('%').append(Character.toUpperCase(Character.forDigit(c >> 4, 16)))
                        .append(Character.toUpperCase(Character.forDigit(c & 0xf, 16)));
            }
        }
        return encoded.toString();
    }

    /**
     * {@code attachment; filename="<ASCII fallback>"; filename*=UTF-8''<percent-encoded name>} (RFC 6266,
     * RFC 8187): the fallback replaces everything but printable ASCII, {@code "} and {@code \} by {@code _}.
     */
    static String contentDisposition(String name) {
        StringBuilder ascii = new StringBuilder(name.length());
        StringBuilder encoded = new StringBuilder(name.length() * 3);
        for (int i = 0; i < name.length(); ) {
            int c = name.codePointAt(i);
            ascii.append(c >= 0x20 && c < 0x7f && c != '"' && c != '\\' ? (char) c : '_');
            i += Character.charCount(c);
        }
        for (byte b : name.getBytes(java.nio.charset.StandardCharsets.UTF_8)) {
            int c = b & 0xff;
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || "!#$&+-.^_`|~".indexOf(c) >= 0) {
                encoded.append((char) c);
            } else {
                encoded.append('%').append(Character.toUpperCase(Character.forDigit(c >> 4, 16)))
                        .append(Character.toUpperCase(Character.forDigit(c & 0xf, 16)));
            }
        }
        return "attachment; filename=\"" + ascii + "\"; filename*=UTF-8''" + encoded;
    }

    /**
     * Frame: (1) JSON {@link CreateKindRequest}, then one field per hidden or TOTP field, in the order of
     * {@code fields}: its value as UTF-8.
     */
    private void createKind(HttpExchange exchange) throws IOException {
        requireUnlocked();
        Http.requireContentType(exchange, "application/octet-stream");
        byte[] body = Http.readBody(exchange);
        List<char[]> secrets = new ArrayList<>();
        EntryDetails created;
        try (SecretFrame frame = SecretFrame.parseAll(body)) {
            CreateKindRequest request = Http.parseJson(frame.field(0), CreateKindRequest.class);
            if (request.kind() == null) {
                throw new InvalidInputException(Code.VALUE_REQUIRED, "The kind is required", Map.of("what", "kind"));
            }
            List<FieldDraft> fields = fieldDrafts(request.fields(), frame, 1, secrets);
            created = vault.createEntry(new EntryContent(request.kind(), request.title(), "", request.urls(),
                    request.notes(), request.tags(), Boolean.TRUE.equals(request.favorite()), request.expires(),
                    Boolean.TRUE.equals(request.reprompt())), fields);
        } finally {
            Arrays.fill(body, (byte) 0);
            secrets.forEach(secret -> Arrays.fill(secret, '\0'));
        }
        Http.sendJson(exchange, 201, EntryDetailsDto.of(created));
    }

    /**
     * The fields of a new entry: one frame field per hidden or TOTP field, in the order of {@code requests},
     * from frame field {@code first} on; the frame must end with the last of them. Every value read is added to
     * {@code secrets} at once, for the caller to wipe.
     */
    private static List<FieldDraft> fieldDrafts(List<FieldRequest> requests, SecretFrame frame, int first,
                                                List<char[]> secrets) {
        List<FieldDraft> fields = new ArrayList<>();
        int next = first;
        for (FieldRequest field : requests == null ? List.<FieldRequest>of() : requests) {
            if (field == null || field.kind() == null) {
                throw new InvalidInputException(Code.VALUE_REQUIRED, "A field needs its kind", Map.of("what", "fieldKind"));
            }
            char[] secret = null;
            if (field.kind().equals(FieldDraft.HIDDEN) || field.kind().equals(FieldDraft.TOTP)) {
                if (next >= frame.size()) {
                    throw new InvalidInputException(Code.MALFORMED_REQUEST, "Malformed request");
                }
                secret = frame.chars(next++);
                secrets.add(secret);
            }
            fields.add(FieldDraft.of(field.kind(), field.label(), field.role(), field.value(), secret));
        }
        if (next != frame.size()) {
            throw new InvalidInputException(Code.MALFORMED_REQUEST, "Malformed request");
        }
        return fields;
    }

    /**
     * Frame: (1) JSON {@link CreateLoginRequest}, (2) the saved password as UTF-8 (empty for a generated one),
     * then one field per hidden or TOTP field, in the order of {@code fields}: its value as UTF-8. Created in
     * one transaction; the answer is the entry as in the list.
     */
    private void createLogin(HttpExchange exchange) throws IOException {
        requireUnlocked();
        Http.requireContentType(exchange, "application/octet-stream");
        byte[] body = Http.readBody(exchange);
        List<char[]> secrets = new ArrayList<>();
        Entry created;
        try (SecretFrame frame = SecretFrame.parseAll(body)) {
            if (frame.size() < 2) {
                throw new InvalidInputException(Code.MALFORMED_REQUEST, "Malformed request");
            }
            CreateLoginRequest request = Http.parseJson(frame.field(0), CreateLoginRequest.class);
            boolean generated = request.policy() != null;
            if (generated && !frame.isEmpty(1)) {
                throw new InvalidInputException(Code.MALFORMED_REQUEST, "Malformed request"); // a policy and a password: which one?
            }
            char[] password = generated ? null : frame.chars(1);
            if (password != null) {
                secrets.add(password);
            }
            List<FieldDraft> fields = fieldDrafts(request.fields(), frame, 2, secrets);
            EntryContent content = new EntryContent(EntryContent.LOGIN, request.title(), request.username(),
                    request.urls(), request.notes(), request.tags(), Boolean.TRUE.equals(request.favorite()),
                    request.expires(), Boolean.TRUE.equals(request.reprompt()));
            created = generated
                    ? vault.createLogin(content, fields, request.policy().toPolicy())
                    : vault.createStoredLogin(content, fields, password);
        } finally {
            Arrays.fill(body, (byte) 0);
            secrets.forEach(secret -> Arrays.fill(secret, '\0'));
        }
        Http.sendJson(exchange, 201, dto(created));
    }

    private void editContent(HttpExchange exchange, UUID id) throws IOException {
        requireUnlocked();
        EditContentRequest request = Http.readJson(exchange, EditContentRequest.class);
        EntryDetails saved = request.was() == null ? vault.editEntry(id, request.toContent())
                : vault.editEntry(id, request.toContent(), request::undoesNothing);
        Http.sendJson(exchange, 200, EntryDetailsDto.of(saved));
    }

    /** Frame: (1) JSON {@link FieldRequest}, (2) the hidden or TOTP value as UTF-8 (empty for text and date). */
    private void addField(HttpExchange exchange, UUID id) throws IOException {
        requireUnlocked();
        EntryDetails details;
        try (SecretFrame frame = readFrame(exchange, 2)) {
            FieldRequest request = Http.parseJson(frame.field(0), FieldRequest.class);
            char[] secret = frame.isEmpty(1) ? null : frame.chars(1);
            try {
                details = vault.addField(id, fieldDraft(request, secret));
            } finally {
                if (secret != null) {
                    Arrays.fill(secret, '\0');
                }
            }
        }
        Http.sendJson(exchange, 201, EntryDetailsDto.of(details));
    }

    /** Frame as for adding; an empty value keeps the current hidden or TOTP value. */
    private void updateField(HttpExchange exchange, UUID id, UUID fieldId) throws IOException {
        requireUnlocked();
        EntryDetails details;
        try (SecretFrame frame = readFrame(exchange, 2)) {
            EditFieldRequest request = Http.parseJson(frame.field(0), EditFieldRequest.class);
            char[] secret = frame.isEmpty(1) ? null : frame.chars(1);
            try {
                FieldDraft draft = fieldDraft(request.field(), secret);
                details = request.was() == null ? vault.updateField(id, fieldId, draft)
                        : vault.updateField(id, fieldId, draft, now -> request.undoesNothing(now, draft));
            } finally {
                if (secret != null) {
                    Arrays.fill(secret, '\0');
                }
            }
        }
        Http.sendJson(exchange, 200, EntryDetailsDto.of(details));
    }

    private static FieldDraft fieldDraft(FieldRequest request, char[] secret) {
        if (request.kind() == null) {
            throw new InvalidInputException(Code.VALUE_REQUIRED, "The kind of the field is required", Map.of("what", "fieldKind"));
        }
        return FieldDraft.of(request.kind(), request.label(), request.role(), request.value(), secret);
    }

    private void reorderFields(HttpExchange exchange, UUID id) throws IOException {
        requireUnlocked();
        FieldOrderRequest request = Http.readJson(exchange, FieldOrderRequest.class);
        if (request.order() == null) {
            throw new InvalidInputException(Code.VALUE_REQUIRED, "The order is required", Map.of("what", "order"));
        }
        List<UUID> order = fieldIds(request.order());
        EntryDetails details = request.was() == null ? vault.reorderFields(id, order)
                : vault.reorderFields(id, order, fieldIds(request.was()));
        Http.sendJson(exchange, 200, EntryDetailsDto.of(details));
    }

    private static List<UUID> fieldIds(List<String> ids) {
        List<UUID> parsed = new ArrayList<>();
        for (String fieldId : ids) {
            parsed.add(parseId(fieldId));
        }
        return parsed;
    }

    /** With an optional JSON body {@link RemoveFieldRequest}; without one the field is removed as it is. */
    private void removeField(HttpExchange exchange, UUID id, UUID fieldId) throws IOException {
        requireUnlocked();
        // a body that was announced and did not come is refused, not taken for a request without one
        FieldState was = Http.mayHaveBody(exchange) ? Http.readJson(exchange, RemoveFieldRequest.class).was() : null;
        Http.sendJson(exchange, 200, EntryDetailsDto.of(was == null ? vault.removeField(id, fieldId)
                : vault.removeField(id, fieldId, was::matches)));
    }

    /** A hidden value or the stored otpauth:// URI ("show secret"), like a password: raw UTF-8, only on a POST. */
    private void fieldValue(HttpExchange exchange, UUID id, UUID fieldId) throws IOException {
        requireUnlocked();
        try (Password value = vault.fieldValue(id, fieldId)) {
            Http.send(exchange, 200, "text/plain; charset=utf-8", Secret.encodeUtf8(value.characters()));
        }
    }

    private void setCardNumberHint(HttpExchange exchange) throws IOException {
        requireUnlocked();
        CardNumberHintRequest request = Http.readJson(exchange, CardNumberHintRequest.class);
        if (request.enabled() == null) {
            throw new InvalidInputException(Code.VALUE_REQUIRED, "enabled is required", Map.of("what", "enabled"));
        }
        CardNumberHintChange change = vault.setCardNumberHint(request.enabled());
        Http.sendJson(exchange, 200, new CardNumberHintDto(change.enabled(), change.changed(), change.skipped()));
    }

    private void setBrowserAccess(HttpExchange exchange) throws IOException {
        requireUnlocked();
        BrowserAccessRequest request = Http.readJson(exchange, BrowserAccessRequest.class);
        if (request.enabled() == null) {
            throw new InvalidInputException(Code.VALUE_REQUIRED, "enabled is required", Map.of("what", "enabled"));
        }
        vault.setBrowserAccess(request.enabled());
        Http.sendJson(exchange, 200, new BrowserAccessDto(vault.browserAccess()));
    }

    /**
     * The browser bridge's pairings and the requests that wait for the user (docs/API.md, "Browsers"):
     * {@code DELETE /api/browsers/pairings/{id}}, {@code POST /api/browsers/confirmations/{id}/allow},
     * {@code …/refuse}, {@code …/remove-pairing}, {@code …/reprompt} (with a re-entry) and
     * {@code PUT /api/browsers/pairings/{id}/write} ("may save logins"), {@code …/identities} ("may fill identities"), {@code POST /api/browsers/picks/{id}/choose}
     * and {@code …/cancel} ("Search in Hatchlock"), {@code POST /api/browsers/health/{id}/shown} (the password
     * check a browser asked for was shown).
     */
    private void routeBrowser(HttpExchange exchange, String method, String collection, String id, String action)
            throws IOException, WrongMasterException, WrongKeyFileException {
        requireUnlocked();
        String route = method + " " + collection + (action == null ? "" : action);
        BridgeService.Decision decision;
        switch (route) {
            case "DELETE pairings" -> decision = bridge.removePairing(id) ? BridgeService.Decision.DONE
                    : BridgeService.Decision.NOT_FOUND;
            case "PUT pairings/write" -> {
                BrowserAccessRequest request = Http.readJson(exchange, BrowserAccessRequest.class);
                if (request.enabled() == null) {
                    throw new InvalidInputException(Code.VALUE_REQUIRED, "enabled is required",
                            Map.of("what", "enabled"));
                }
                if (!bridge.setWriteScope(id, request.enabled())) {
                    throw new NotFoundException();
                }
                Http.sendJson(exchange, 200, new WriteScopeDto(request.enabled()));
                return;
            }
            case "PUT pairings/identities" -> {
                BrowserAccessRequest request = Http.readJson(exchange, BrowserAccessRequest.class);
                if (request.enabled() == null) {
                    throw new InvalidInputException(Code.VALUE_REQUIRED, "enabled is required",
                            Map.of("what", "enabled"));
                }
                if (!bridge.setIdentityScope(id, request.enabled())) {
                    throw new NotFoundException();
                }
                Http.sendJson(exchange, 200, new IdentityScopeDto(request.enabled()));
                return;
            }
            case "POST picks/choose" -> {
                PickRequest request = Http.readJson(exchange, PickRequest.class);
                UUID entry;
                try {
                    entry = request.entry() == null ? null : UUID.fromString(request.entry());
                } catch (IllegalArgumentException e) {
                    entry = null;
                }
                if (entry == null) {
                    throw new InvalidInputException(Code.VALUE_REQUIRED, "entry is required", Map.of("what", "entry"));
                }
                decision = bridge.choosePick(id, entry, Boolean.TRUE.equals(request.addWebsite()),
                        Boolean.TRUE.equals(request.otherSite()));
            }
            case "POST picks/sites" -> {
                PickRequest request = Http.readJson(exchange, PickRequest.class);
                BridgeService.PickSites sites;
                try {
                    sites = request.entry() == null ? null : bridge.pickSites(id, UUID.fromString(request.entry()));
                } catch (IllegalArgumentException e) {
                    sites = null;
                }
                if (sites == null) {
                    throw new NotFoundException();
                }
                Http.sendJson(exchange, 200, sites);
                return;
            }
            case "POST picks/cancel" -> decision = bridge.cancelPick(id);
            case "POST health/shown" -> decision = bridge.healthFocusShown(id);
            case "POST confirmations/allow" -> decision = bridge.allow(id);
            case "POST confirmations/refuse" -> decision = bridge.refuse(id);
            case "POST confirmations/remove-pairing" -> {
                String pairing = bridge.pairingOf(id);
                decision = pairing != null && bridge.removePairing(pairing) ? BridgeService.Decision.DONE
                        : BridgeService.Decision.NOT_FOUND;
            }
            case "POST confirmations/reprompt" -> {
                if (bridge.pairingOf(id) == null) {
                    throw new NotFoundException();
                }
                try (SecretFrame frame = readFrame(exchange, ReEntryFields.MASTER_FIELDS);
                     ReEntryFields reEntry = ReEntryFields.read(frame, 0, preloadedKeyFile)) {
                    vault.verifyReEntry(reEntry.reEntry()); // one Argon2id run in the app, never in the browser
                }
                decision = bridge.grantReprompt(id);
            }
            default -> throw new NotFoundException();
        }
        switch (decision) {
            case DONE -> Http.sendNoContent(exchange);
            case NOT_FOUND -> throw new NotFoundException();
            case TOO_EARLY -> sendError(exchange, 409, "Look at the request for a second before you allow it.",
                    Code.TOO_EARLY);
            case CONFIRM_OTHER_SITE -> throw new InvalidInputException(Code.VALUE_REQUIRED,
                    "This page is none of the login's websites: confirm adding it", Map.of("what", "otherSite"));
        }
    }

    private void renameTag(HttpExchange exchange) throws IOException {
        requireUnlocked();
        RenameTagRequest request = Http.readJson(exchange, RenameTagRequest.class);
        TagRename result = vault.renameTag(request.from(), request.to());
        Http.sendJson(exchange, 200, new TagRenameDto(result.tag(), result.changed(), result.skipped()));
    }

    /**
     * The report with every password also looked up in a Pwned Passwords file that the user downloaded; the file
     * is only read, a few hundred bytes per password, and closed before the answer. Its path is remembered.
     */
    private void passwordHealthWithBreaches(HttpExchange exchange) throws IOException {
        requireUnlocked();
        HealthRequest request = Http.readJson(exchange, HealthRequest.class);
        if (request.breachFile() == null || request.breachFile().isBlank()) {
            throw new InvalidInputException(Code.VALUE_REQUIRED, "The path of the Pwned Passwords file is required", Map.of("what", "breachFile"));
        }
        Path path = app.hatchlock.health.BreachList.localPath(request.breachFile());
        PasswordHealth health;
        HeapCheck.require(vault.healthPassCost()); // the report opens every password once (409 MEMORY_LOW)
        try (app.hatchlock.health.BreachList breaches = app.hatchlock.health.BreachList.open(path)) {
            health = vault.passwordHealth(breaches);
        } catch (java.io.UncheckedIOException e) {
            throw new InvalidInputException(Code.BREACH_FILE_INVALID, "Cannot read the Pwned Passwords file " + path,
                    Map.of("problem", "unreadable", "file", path.toString()));
        }
        BreachFileStore store = breachFiles;
        BreachFileStore.Remembered remembered = store.remember(path); // before the answer: the next state has it
        Http.sendJson(exchange, 200, HealthDto.of(health, store.path(), remembered));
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
                throw new InvalidInputException(Code.VALUE_REQUIRED, "The master passphrase is required", Map.of("what", "master"));
            }
            int keyLength = ((body[0] & 0xFF) << 8) | (body[1] & 0xFF);
            if (keyLength > body.length - 2) {
                throw new InvalidInputException(Code.MALFORMED_REQUEST, "Malformed request");
            }
            keyText = Arrays.copyOfRange(body, 2, 2 + keyLength);
            passphrase = Arrays.copyOfRange(body, 2 + keyLength, body.length);
            if (passphrase.length == 0) {
                throw new InvalidInputException(Code.VALUE_REQUIRED, "The master passphrase is required", Map.of("what", "master"));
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

    /**
     * The leak check of a new master or export passphrase (DESIGN.md 6.2, docs/API.md "Leak check of a new
     * passphrase"): with the request header {@code X-Breach-File} (the path of a Pwned Passwords file on this
     * computer, percent-encoded UTF-8) the passphrase is looked up there and refused if found
     * ({@code PASSPHRASE_BREACHED}). The answer says what happened in {@code X-Breach-Check}: {@code checked}, or
     * {@code skipped} with {@code X-Breach-Check-Problem} (a problem of {@code BREACH_FILE_INVALID}) when the file
     * cannot be used, which never blocks. Without the header nothing is checked and nothing is said.
     */
    private static void checkLeaks(HttpExchange exchange, Secret passphrase) {
        String header = exchange.getRequestHeaders().getFirst("X-Breach-File");
        if (header == null || header.isBlank()) {
            return;
        }
        String path;
        try {
            // encodeURIComponent never sends '+', so a '+' is the character itself
            path = java.net.URLDecoder.decode(header.strip().replace("+", "%2B"), java.nio.charset.StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            path = "";
        }
        app.hatchlock.health.PassphraseLeaks.Outcome outcome = path.isBlank()
                ? new app.hatchlock.health.PassphraseLeaks.Outcome(false, "path")
                : app.hatchlock.health.PassphraseLeaks.check(path, passphrase.bytes());
        exchange.getResponseHeaders().set("X-Breach-Check", outcome.checked() ? "checked" : "skipped");
        if (!outcome.checked()) {
            exchange.getResponseHeaders().set("X-Breach-Check-Problem", outcome.problem());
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

    /**
     * A re-entry in a secret frame (docs/API.md, "Re-entry"): (1) its kind, one byte (1: master),
     * then the kind's fields; for the master (2) the key file text (empty: the one given at start
     * with --keyfile, if any) and (3) the master passphrase. Passkeys (kind 2) come later.
     */
    static final class ReEntryFields implements AutoCloseable {
        /** Fields of a master re-entry: kind, key file text, passphrase. */
        static final int MASTER_FIELDS = 3;
        static final byte MASTER = 1;

        private final Secret passphrase;
        private final KeyFile keyFile;

        private ReEntryFields(Secret passphrase, KeyFile keyFile) {
            this.passphrase = passphrase;
            this.keyFile = keyFile;
        }

        static ReEntryFields read(SecretFrame frame, int index, Path preloadedKeyFile) {
            byte[] kind = frame.field(index);
            if (kind.length != 1) {
                throw new InvalidInputException(Code.MALFORMED_REQUEST, "Malformed request");
            }
            if (kind[0] != MASTER) {
                throw new InvalidInputException(Code.MASTER_RE_ENTRY_ONLY,
                        "This version confirms sensitive operations with the master passphrase only");
            }
            KeyFile keyFile = !frame.isEmpty(index + 1) ? KeyFile.parse(frame.field(index + 1))
                    : preloadedKeyFile != null ? KeyFile.read(preloadedKeyFile) : null;
            try {
                return new ReEntryFields(frame.passphrase(index + 2, "master passphrase"), keyFile);
            } catch (RuntimeException e) {
                if (keyFile != null) {
                    keyFile.close();
                }
                throw e;
            }
        }

        ReEntry reEntry() {
            return master();
        }

        ReEntry.Master master() {
            return new ReEntry.Master(passphrase, keyFile);
        }

        @Override
        public void close() {
            passphrase.close();
            if (keyFile != null) {
                keyFile.close();
            }
        }
    }

    /** Unlocked and open. */
    private void requireUnlocked() {
        VaultService.State state = vault.state();
        if (state != VaultService.State.UNLOCKED) {
            throw new NotUnlockedException(state);
        }
    }

    private static PasswordPolicy requirePolicy(PolicyDto policy) {
        if (policy == null) {
            throw new InvalidInputException(Code.VALUE_REQUIRED, "Policy is required", Map.of("what", "policy"));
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
            throw new InvalidInputException(Code.MALFORMED_REQUEST, "Invalid query");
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
            throw new InvalidInputException(Code.MALFORMED_REQUEST, "Invalid query: use words=<n>");
        }
        int words = Integer.parseInt(matcher.group(1));
        PassphraseGenerator.requireWordCount(words);
        return words;
    }

    private static double round(double bits) {
        return Math.round(bits * 10) / 10.0;
    }
}
