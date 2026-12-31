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
import java.util.Comparator;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;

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
    private final Consumer<String> beforeRead;
    private final List<Seen> files = new ArrayList<>();
    private final List<String> unread = new ArrayList<>();
    private boolean notDownloaded;
    private boolean tooMany;
    private long bytesRead;

    /** Why nothing opened, if nothing does. */
    private boolean ran;
    private boolean untried;
    private boolean keyFileMissing;
    private boolean keyFileWrong;
    private RuntimeException failure;

    private SyncJoin(ExchangeFolder folder, Path temporary, long maxBytes, Consumer<String> beforeRead) {
        this.beforeRead = beforeRead;
        this.folder = folder;
        this.temporary = temporary;
        this.maxBytes = maxBytes;
    }

    static Verified find(Path exchange, String file, String epoch, Secret master, KeyFile keyFile,
                         KeyDerivationFunction kdf, Path temporary) throws WrongMasterException, WrongKeyFileException {
        return find(exchange, file, epoch, master, keyFile, kdf, temporary, MAX_BYTES, name -> {
        });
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
                         KeyDerivationFunction kdf, Path temporary, long maxBytes, Consumer<String> beforeRead)
            throws WrongMasterException, WrongKeyFileException {
        ExchangeFolder open;
        try {
            open = ExchangeFolder.open(exchange);
        } catch (IOException | SecurityException e) {
            throw unusable(exchange, e);
        }
        try (open) {
            SyncJoin join = new SyncJoin(open, temporary, maxBytes, beforeRead);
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
                default -> { // damaged, cut, a folder, or gone by now: it may be the one that matters
                    if (pulled.status() == ExchangeFolder.Status.DAMAGED || ExchangeFolder.isLikeSnapshot(name)) {
                        unread.add(name);
                    }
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
            boolean fromRemoved = opened.values().stream().anyMatch(Verified::isFromRemoved);
            if (!chosen && (epoch != null || opened.size() > 1 || !others.isEmpty() || !unread.isEmpty() || tooMany
                    || fromRemoved)) {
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
        List<UnlockCandidates.Candidate> candidates = UnlockCandidates.choose(slots, null);
        untried |= usable.stream().anyMatch(seen -> candidates.stream().noneMatch(seen::carries));
        for (UnlockCandidates.Candidate candidate : candidates) {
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
            untried = true;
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

    /**
     * The vault from a good file of those that carry a slot. Each distinct wrap is tried: a planted copy may have a broken one.
     * The other files of the epoch are read as well: a computer that one of them marks as removed is passed over, since
     * the others take nothing from it any more (concept folder-sync 7.4).
     */
    private Verified open(List<Seen> carriers, Secret slotKey) throws IOException {
        List<byte[]> tried = new ArrayList<>();
        for (Seen seen : carriers) {
            byte[] wrapped = seen.slot().wrapped();
            if (tried.stream().anyMatch(one -> Arrays.equals(one, wrapped))) {
                continue;
            }
            tried.add(wrapped);
            try (Secret dataKey = SqliteVault.dataKeyOf(slotKey, seen.slot())) {
                if (dataKey != null) {
                    Verified verified = firstGood(seen, dataKey, carriers.stream()
                            .filter(other -> Arrays.equals(other.slot().wrapped(), wrapped)).toList());
                    if (verified != null) {
                        return verified;
                    }
                }
            }
        }
        return null;
    }

    private Verified firstGood(Seen opened, Secret dataKey, List<Seen> carriers) throws IOException {
        List<Seen> order = new ArrayList<>(carriers);
        files.stream().filter(seen -> seen.epoch().equals(opened.epoch()) && !carriers.contains(seen)).forEach(order::add);
        List<ExchangeFolder.Pulled> good = new ArrayList<>();
        Set<String> marked = new HashSet<>();
        byte[] key = SqliteVault.snapshotKeyOf(dataKey);
        try {
            for (Seen seen : order) {
                ExchangeFolder.Pulled pulled;
                try {
                    pulled = read(seen, key);
                } catch (IOException e) {
                    if (good.isEmpty()) {
                        throw e;
                    }
                    unread.add(seen.name()); // no room on this computer for one more
                    continue;
                }
                if (pulled == null) {
                    continue;
                }
                Set<String> marks = SqliteVault.removedBy(pulled, dataKey);
                if (marks == null) {
                    unread.add(seen.name());
                } else {
                    marked.addAll(marks);
                }
                if (!carriers.contains(seen)) {
                    Files.deleteIfExists(pulled.payload());
                } else if (pulled.header().unlock().slots().stream().noneMatch(slot -> isSame(slot, opened.slot()))) {
                    notDownloaded = true; // replaced: a newer one, with a master that this passphrase may not open
                    Files.deleteIfExists(pulled.payload());
                } else {
                    good.add(pulled);
                }
            }
        } finally {
            Arrays.fill(key, (byte) 0);
        }
        good.sort(Comparator.comparing(pulled -> marked.contains(pulled.header().devHex()))); // stable
        for (ExchangeFolder.Pulled pulled : good) {
            try {
                Verified verified = SqliteVault.verifyToJoin(pulled, Secret.wrap(dataKey.bytes().clone()));
                if (marked.contains(verified.device())) {
                    verified.markRemoved();
                }
                return verified;
            } catch (VaultTooNewException e) { // the next one may be good
                failure = e;
            } catch (VaultStorageException e) {
                throw e;
            } catch (RuntimeException e) {
                failure = e;
            }
        }
        return null;
    }

    /** A file whose tag is right; null if it is not, or cannot be read now. */
    private ExchangeFolder.Pulled read(Seen seen, byte[] key) throws IOException {
        if (bytesRead > 0 && bytesRead + seen.size() > maxBytes) {
            tooMany = true;
            return null;
        }
        beforeRead.accept(seen.name());
        ExchangeFolder.Pulled pulled = folder.read(seen.name(), seen.epoch(), key, temporary, header -> false);
        bytesRead += pulled.bytesRead();
        if (pulled.status() == ExchangeFolder.Status.VERIFIED) {
            return pulled;
        }
        unread.add(seen.name()); // what it says of the others is not known
        if (pulled.status() == ExchangeFolder.Status.DAMAGED) {
            failure = failure != null ? failure : new SyncSetupException(Problem.DAMAGED_SNAPSHOT,
                    "The snapshot " + seen.name() + " is damaged");
        } else { // replaced or evicted since its header was read
            notDownloaded = true;
        }
        return null;
    }

    private static boolean isSame(Envelope.UnlockSlot a, Envelope.UnlockSlot b) {
        return a.kind() == b.kind() && Arrays.equals(a.id(), b.id()) && Arrays.equals(a.params(), b.params())
                && Arrays.equals(a.wrapped(), b.wrapped());
    }

    // ------------------------------------------------------------------ what came of it

    private RuntimeException nothingOpened() throws WrongMasterException, WrongKeyFileException {
        boolean partly = untried || notDownloaded || tooMany || keyFileMissing || keyFileWrong;
        if (failure != null && !(partly && failure instanceof SyncSetupException)) {
            return failure;
        }
        if (ran) {
            if (partly || !unread.isEmpty()) { // the right one may be among those
                return new SyncSetupException(Problem.NOT_ALL_TRIED, "The passphrase opened none of the files that were tried."
                        + " Others were not tried, need a key file, or cannot be read yet");
            }
            throw new WrongMasterException();
        }
        if (untried) {
            return new SyncSetupException(Problem.NAME_A_FILE, "No file in the folder was tried: choose one");
        }
        if (keyFileMissing) {
            return new KeyFileRequiredException();
        }
        if (keyFileWrong) {
            throw new WrongKeyFileException();
        }
        if (notDownloaded) {
            return new SyncSetupException(Problem.NOT_DOWNLOADED, "The files in the folder are not downloaded yet");
        }
        if (tooMany) {
            return new SyncSetupException(Problem.NAME_A_FILE, "The folder holds too many files: choose one");
        }
        if (!unread.isEmpty()) {
            return new SyncSetupException(Problem.DAMAGED_SNAPSHOT, "No snapshot in the folder can be read");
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
                    one.needsKeyFile(), one.recoveryCode().orElse(null), one.slots(), one.isFromRemoved(), Map.copyOf(relations)));
        }
        return choices;
    }
}
