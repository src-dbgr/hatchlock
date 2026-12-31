package app.hatchlock.vault;

import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.KeyDerivationFunction;
import app.hatchlock.crypto.KeyFile;
import app.hatchlock.crypto.Secret;
import app.hatchlock.message.RefusedException;
import app.hatchlock.sync.Envelope;
import app.hatchlock.sync.Epochs;
import app.hatchlock.sync.ExchangeFolder;
import app.hatchlock.sync.SyncSetupException;
import app.hatchlock.sync.SyncSetupException.Problem;
import app.hatchlock.sync.UnlockCandidates;
import app.hatchlock.vault.SqliteVault.Verified;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Finds the snapshot from which a computer joins a synced vault (concept folder-sync 8.2), with nothing but the folder
 * and the master passphrase. Nothing in the folder is trusted: the headers only say which master slots to try, at most
 * {@link UnlockCandidates#MAX_RUNS} runs of Argon2id are spent on them, and SQLite sees a file only after its tag was
 * right under the key that the passphrase led to.
 * <p>
 * Works without any vault and without a monitor, since the folder may be slow.
 */
final class SyncJoin {

    /** Read from the folder in all: a file with a copied header and another content costs its whole size. */
    static final long MAX_BYTES = 512L << 20;
    private static final HexFormat HEX = HexFormat.of();

    /** A file and the master slot in its header, which nothing vouches for. */
    private record Seen(String name, long size, Envelope.Header header, Envelope.UnlockSlot slot, SlotParams.Master params) {

        String epoch() {
            return header.epochHex();
        }

        boolean carries(UnlockCandidates.Candidate candidate) {
            return slot != null && epoch().equals(candidate.epoch()) && HEX.formatHex(slot.id()).equals(candidate.slotId())
                    && HEX.formatHex(slot.params()).equals(candidate.params());
        }
    }

    private final ExchangeFolder folder;
    private final Path temporary;
    private final long maxBytes;
    private final List<Seen> files = new ArrayList<>();
    private final List<String> unread = new ArrayList<>();
    private boolean notDownloaded;
    private boolean tooMany;
    private long bytesRead;

    /** Why nothing opened, if nothing does. */
    private boolean ran;
    private boolean unusual;
    private boolean keyFileMissing;
    private boolean keyFileWrong;
    private RuntimeException failure;

    private SyncJoin(ExchangeFolder folder, Path temporary, long maxBytes) {
        this.folder = folder;
        this.temporary = temporary;
        this.maxBytes = maxBytes;
    }

    static Verified find(Path exchange, String file, String epoch, Secret master, KeyFile keyFile,
                         KeyDerivationFunction kdf, Path temporary) throws WrongMasterException, WrongKeyFileException {
        return find(exchange, file, epoch, master, keyFile, kdf, temporary, MAX_BYTES);
    }

    /**
     * @param exchange  the exchange folder
     * @param file      the name of the file to try, or null. Only a hint: whoever can write the folder can put another one there
     * @param epoch     the epoch that the user chose ({@link JoinChoiceException.Choice#epoch}), or null
     * @param temporary a private folder for this alone; the caller empties it
     * @return the snapshot; its payload lies in {@code temporary}
     * @throws JoinChoiceException    if the user has to choose
     * @throws WrongMasterException   if the passphrase opens none of the files that were tried
     * @throws WrongKeyFileException  if they need another key file
     * @throws KeyFileRequiredException if they need one
     * @throws SyncSetupException     if there is nothing to join, for a reason that the user can act on
     * @throws VaultStorageException  if a file on this computer cannot be written
     */
    static Verified find(Path exchange, String file, String epoch, Secret master, KeyFile keyFile,
                         KeyDerivationFunction kdf, Path temporary, long maxBytes)
            throws WrongMasterException, WrongKeyFileException {
        ExchangeFolder open;
        try {
            open = ExchangeFolder.open(exchange);
        } catch (IOException | SecurityException e) {
            throw unusable(exchange, e);
        }
        try (open) {
            SyncJoin join = new SyncJoin(open, temporary, maxBytes);
            try {
                join.look(file);
            } catch (IOException | SecurityException e) {
                throw unusable(exchange, e);
            }
            return join.choose(file, epoch, master, keyFile, kdf);
        } catch (IOException e) {
            throw new VaultStorageException("Cannot copy a snapshot to this computer: " + e.getMessage(), e);
        }
    }

    private static SyncSetupException unusable(Path exchange, Exception e) {
        return new SyncSetupException(Problem.EXCHANGE, "Cannot use the folder " + exchange + ": " + e.getMessage(), e);
    }

    // ------------------------------------------------------------------ the headers

    private void look(String named) throws IOException {
        ExchangeFolder.Scan scan = folder.scanToJoin();
        tooMany = scan.more() || scan.excess() > 0;
        notDownloaded = !scan.notDownloaded().isEmpty();
        unread.addAll(scan.notDownloaded());
        List<String> names = new ArrayList<>(scan.files().stream().map(ExchangeFolder.Entry::name).toList());
        if (named != null && !names.contains(named) && !unread.contains(named)) {
            names.add(named); // beyond the files that were listed
        }
        for (String name : names) {
            ExchangeFolder.Pulled pulled;
            try {
                pulled = folder.header(name);
            } catch (IllegalArgumentException e) { // the caller's name can be no file's
                continue;
            }
            bytesRead += pulled.bytesRead();
            Envelope.Header header = pulled.header();
            if (header != null) {
                Envelope.UnlockSlot slot = header.unlock().slots().stream()
                        .filter(s -> SqliteVault.masterOf(s) != null).findFirst().orElse(null);
                files.add(new Seen(name, pulled.size(), header, slot, slot == null ? null : SqliteVault.masterOf(slot)));
                continue;
            }
            switch (pulled.status()) {
                case NOT_DOWNLOADED, CHANGING -> {
                    notDownloaded = true;
                    unread.add(name);
                }
                case DAMAGED, UNREADABLE, TOO_LARGE -> unread.add(name);
                default -> {
                    // gone, or never a snapshot
                }
            }
        }
    }

    // ------------------------------------------------------------------ the passphrase

    private Verified choose(String file, String epoch, Secret master, KeyFile keyFile, KeyDerivationFunction kdf)
            throws IOException, WrongMasterException, WrongKeyFileException {
        // an epoch that is not there any more is no answer: what is there now is another question
        boolean chosen = epoch != null && files.stream().anyMatch(seen -> seen.epoch().equals(epoch));
        List<Seen> tried = chosen ? files.stream().filter(seen -> seen.epoch().equals(epoch)).toList() : files;
        if (file != null && tried.stream().anyMatch(seen -> seen.name().equals(file))) {
            tried = tried.stream().filter(seen -> seen.name().equals(file)).toList();
        }
        Map<String, Verified> opened = new LinkedHashMap<>();
        boolean done = false;
        try {
            tryPassphrase(tried, file, master, keyFile, kdf, opened);
            if (opened.isEmpty()) {
                throw nothingOpened();
            }
            List<JoinChoiceException.Unopened> others = unopened(opened);
            if (!chosen && (epoch != null || opened.size() > 1 || !others.isEmpty() || !unread.isEmpty() || tooMany)) {
                throw new JoinChoiceException(choices(opened), others, unread, tooMany);
            }
            done = true;
            return opened.values().iterator().next();
        } finally {
            if (!done) {
                opened.values().forEach(Verified::close);
            }
        }
    }

    /** One run for each candidate, until none is left whose epoch did not open. */
    private void tryPassphrase(List<Seen> tried, String named, Secret master, KeyFile keyFile, KeyDerivationFunction kdf,
                               Map<String, Verified> opened) throws IOException {
        List<Seen> usable = tried.stream().filter(seen -> isUsable(seen, named, keyFile)).toList();
        List<UnlockCandidates.FileSlot> slots = usable.stream().map(seen -> new UnlockCandidates.FileSlot(seen.name(),
                seen.epoch(), HEX.formatHex(seen.slot().id()), HEX.formatHex(seen.slot().params()))).toList();
        for (UnlockCandidates.Candidate candidate : UnlockCandidates.choose(slots, null)) {
            if (opened.containsKey(candidate.epoch())) {
                continue;
            }
            List<Seen> carriers = usable.stream().filter(seen -> seen.carries(candidate)).toList();
            SlotParams.Master params = carriers.getFirst().params();
            try {
                kdf.requireMemory(params.kdf());
            } catch (RefusedException e) {
                failure = failure == null ? e : failure;
                continue;
            }
            ran = true;
            try (Secret kek = kdf.deriveKey(master, params.kekSalt(), params.kdf());
                 Secret slotKey = SlotKeys.master(kek, params.hasKeyFile() ? keyFile : null)) {
                Verified verified = open(carriers, slotKey);
                if (verified != null) {
                    opened.put(candidate.epoch(), verified);
                }
            }
        }
    }

    private boolean isUsable(Seen seen, String named, KeyFile keyFile) {
        if (seen.slot() == null) {
            return false;
        }
        // anyone could make this computer spend memory that it never gets back
        if (seen.params().kdf().memoryKiB() > KdfParameters.DEFAULT.memoryKiB() && !seen.name().equals(named)) {
            unusual = true;
            return false;
        }
        if (seen.params().hasKeyFile()) {
            if (keyFile == null) {
                keyFileMissing = true;
                return false;
            }
            if (!MessageDigest.isEqual(keyFile.id(), seen.params().keyFileId())) {
                keyFileWrong = true;
                return false;
            }
        }
        return true;
    }

    /** The first good file of those that carry a slot. Each distinct wrap is tried: a planted copy may have a broken one. */
    private Verified open(List<Seen> carriers, Secret slotKey) throws IOException {
        List<byte[]> broken = new ArrayList<>();
        for (Seen seen : carriers) {
            byte[] wrapped = seen.slot().wrapped();
            if (broken.stream().anyMatch(one -> Arrays.equals(one, wrapped))) {
                continue;
            }
            Secret dataKey = SqliteVault.dataKeyOf(slotKey, seen.slot());
            if (dataKey == null) {
                broken.add(wrapped);
                continue;
            }
            Verified verified = read(seen, dataKey);
            if (verified != null) {
                return verified;
            }
        }
        return null;
    }

    /** @param dataKey this method's; the result has it */
    private Verified read(Seen seen, Secret dataKey) throws IOException {
        boolean passedOn = false;
        byte[] key = null;
        try {
            if (bytesRead > 0 && bytesRead + seen.size() > maxBytes) {
                tooMany = true;
                return null;
            }
            key = SqliteVault.snapshotKeyOf(dataKey);
            ExchangeFolder.Pulled pulled = folder.read(seen.name(), seen.epoch(), key, temporary, header -> false);
            bytesRead += pulled.bytesRead();
            if (pulled.status() != ExchangeFolder.Status.VERIFIED) {
                if (pulled.status() == ExchangeFolder.Status.DAMAGED) {
                    failure = failure != null ? failure : new SyncSetupException(Problem.DAMAGED_SNAPSHOT,
                            "The snapshot " + seen.name() + " is damaged");
                } else {
                    notDownloaded = true; // replaced or evicted since its header was read
                }
                return null;
            }
            if (pulled.header().unlock().slots().stream().noneMatch(slot -> isSame(slot, seen.slot()))) {
                notDownloaded = true; // replaced: a newer one, with a master that this passphrase may not open
                Files.deleteIfExists(pulled.payload());
                return null;
            }
            passedOn = true;
            try {
                return SqliteVault.verifyToJoin(pulled, dataKey);
            } catch (VaultStorageException e) {
                throw e;
            } catch (RuntimeException e) { // the next one may be good
                failure = e;
                Files.deleteIfExists(pulled.payload());
                return null;
            }
        } finally {
            if (key != null) {
                Arrays.fill(key, (byte) 0);
            }
            if (!passedOn) {
                dataKey.close();
            }
        }
    }

    private static boolean isSame(Envelope.UnlockSlot a, Envelope.UnlockSlot b) {
        return a.kind() == b.kind() && Arrays.equals(a.id(), b.id()) && Arrays.equals(a.params(), b.params())
                && Arrays.equals(a.wrapped(), b.wrapped());
    }

    // ------------------------------------------------------------------ what came of it

    private RuntimeException nothingOpened() throws WrongMasterException, WrongKeyFileException {
        if (failure != null) {
            return failure;
        }
        if (notDownloaded && (ran || files.isEmpty())) { // the right one may be among those
            return new SyncSetupException(Problem.NOT_DOWNLOADED, "Some files in the folder are not downloaded yet");
        }
        if (tooMany || unusual && !ran) {
            return new SyncSetupException(Problem.NAME_A_FILE, "Not every file in the folder was tried: choose one");
        }
        if (ran) {
            throw new WrongMasterException();
        }
        if (keyFileMissing) {
            return new KeyFileRequiredException();
        }
        if (keyFileWrong) {
            throw new WrongKeyFileException();
        }
        return new SyncSetupException(Problem.NO_SNAPSHOT, "The folder holds no snapshot that a master passphrase opens");
    }

    private List<JoinChoiceException.Unopened> unopened(Map<String, Verified> opened) {
        Map<String, List<String>> byEpoch = new LinkedHashMap<>();
        for (Seen seen : files) {
            if (!opened.containsKey(seen.epoch())) {
                byEpoch.computeIfAbsent(seen.epoch(), e -> new ArrayList<>()).add(seen.name());
            }
        }
        List<JoinChoiceException.Unopened> others = new ArrayList<>();
        byEpoch.forEach((epoch, names) -> others.add(new JoinChoiceException.Unopened(epoch, List.copyOf(names),
                opened.values().stream().anyMatch(one -> one.epochs().contains(epoch)))));
        return others;
    }

    private static List<JoinChoiceException.Choice> choices(Map<String, Verified> opened) {
        List<JoinChoiceException.Choice> choices = new ArrayList<>();
        for (Verified one : opened.values()) {
            Map<String, Epochs.Verdict> relations = new LinkedHashMap<>();
            for (Verified other : opened.values()) {
                if (other != one) {
                    relations.put(other.epoch(), Epochs.classify(one.syncId(), one.epochs(), other.syncId(),
                            other.epochs(), false));
                }
            }
            choices.add(new JoinChoiceException.Choice(one.epoch(), one.file(), one.label(), one.publishedAt(),
                    one.needsKeyFile(), one.recoveryCode().orElse(null), one.slots(), Map.copyOf(relations)));
        }
        return choices;
    }
}
