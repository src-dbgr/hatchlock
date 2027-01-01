package app.hatchlock.vault;

import app.hatchlock.sync.DeviceCounters;
import app.hatchlock.sync.DeviceCounters.Held;
import app.hatchlock.sync.HighWater;
import app.hatchlock.sync.LiveState;
import app.hatchlock.sync.LocalMerge;
import app.hatchlock.sync.LocalRecord;
import app.hatchlock.sync.WaitingMaster;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedByInterruptException;
import java.nio.channels.FileChannel;
import java.nio.charset.CharacterCodingException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;

import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * This device's id for one vault (concept folder-sync 3.3): 8 hex digits, kept with the counters given out under it
 * ({@link DeviceCounters}) in the vault's local sync configuration {@code sync/<sha256>.json} beside the lock files
 * (never in the vault folder, which may be synced, and never in the vault, which is copied). Every edit by this
 * version counts itself under this id in {@code ext.sync}. The file holds no secret; losing it costs a new id, never
 * data: a new id only makes later edits of this device concurrent with its earlier ones where they meet in a merge (a
 * spurious conflict copy at worst). Using a counter twice would lose an edit, so every doubt ends in a new id.
 * <p>
 * Once the vault syncs through a folder, the file also says how, and the <b>high-water file</b> {@code sync/<sha256>.hw}
 * stands beside it ({@link HighWater}). The two are written in an order in which a crash or a failed write costs at
 * most an id or a sequence number: the counters before the commit that uses them, a sequence number before its
 * snapshot can appear in the folder, the generation only after the commit. A high-water file that cannot be brought up
 * to date is deleted (none: a new id at the next unlock), since an old one would accept a restored vault; while it can
 * be neither written nor deleted, nothing more is committed.
 */
final class DeviceIdentity {

    /** Far above the 50 bytes per entry and tombstone that a vault needs. */
    private static final int MAX_FILE = 16 * 1024 * 1024;
    private static final int MAX_HIGH_FILE = 1024;
    /** A high-water file beside which every configuration gives a new id. */
    private static final byte[] AGREES_WITH_NOTHING = "{}\n".getBytes(UTF_8);

    private final Path config;
    private final Path highFile;
    private LocalRecord record;
    /** What the high-water file holds or should hold; null without folder sync. */
    private HighWater high;
    /** Whether the configuration on disk lacks counters given out: until it has them there is no high-water file. */
    private boolean behind;
    /** Whether the high-water file is behind the vault: it is written, or deleted, before anything more is committed. */
    private boolean outdated;

    private DeviceIdentity(Path config, LocalRecord record, HighWater high) {
        this.config = config;
        this.highFile = highFile(config);
        this.record = record;
        this.high = high;
    }

    /**
     * This device's id for the vault that holds these entries and tombstones: the one in {@code config} if the
     * vault agrees with what is recorded there, otherwise (also for a missing or damaged file) a new one,
     * written to the file. Null if the files cannot be written: the caller then writes as a version without sync would,
     * and no id is used up.
     *
     * @throws VaultStorageException if that would leave an old high-water file behind; nothing may be committed
     */
    static DeviceIdentity of(Path config, Iterable<Held> vault, LiveState live, SecureRandom random) {
        Path highFile = highFile(config);
        String text;
        String highText;
        try {
            text = read(config, MAX_FILE);
            highText = read(highFile, MAX_HIGH_FILE);
        } catch (IOException | SecurityException e) {
            if (Files.notExists(highFile)) { // no folder sync: nothing is lost with the old file
                return renewed(config, null, vault, live, random);
            }
            if (Files.exists(highFile)) { // replacing the configuration would forget the folder
                spoil(highFile, e);
            } // else the folder cannot be entered: the files stay as they are, and nothing is counted
            return null;
        }
        LocalRecord recorded = text == null ? null : LocalRecord.parse(text);
        HighWater high = highText == null ? null : HighWater.parse(highText);
        // a high-water file without a setup: the record is older than folder sync
        boolean agrees = recorded != null && recorded.agreesWith(high, vault, live)
                && (recorded.folder() != null || Files.notExists(highFile));
        if (!agrees) {
            return renewed(config, recorded, vault, live, random);
        }
        if (recorded.folder() == null) {
            return new DeviceIdentity(config, recorded, null);
        }
        DeviceIdentity identity = new DeviceIdentity(config, recorded, HighWater.of(recorded, live));
        identity.outdated = !identity.high.equals(high);
        return identity;
    }

    /** This vault under a new id, for the reason that the caller found; null as in {@link #of}. */
    DeviceIdentity renewed(Iterable<Held> vault, LiveState live, SecureRandom random) {
        return renewed(config, record, vault, live, random);
    }

    /** A new id that nothing in the vault names, written to {@code config}. */
    private static DeviceIdentity renewed(Path config, LocalRecord recorded, Iterable<Held> vault, LiveState live,
                                          SecureRandom random) {
        String device = newDevice(recorded, vault, live, random);
        LocalRecord next = recorded == null ? new LocalRecord(DeviceCounters.none(device), null)
                : recorded.renewed(device, live);
        try {
            return written(config, next, live);
        } catch (IOException | SecurityException | java.io.UncheckedIOException e) {
            if (Files.exists(highFile(config))) {
                spoil(highFile(config), e); // edits without an id raise the generation: an old file would accept them
            }
            return null;
        }
    }

    private static String newDevice(LocalRecord recorded, Iterable<Held> vault, LiveState live, SecureRandom random) {
        String device;
        do {
            device = LocalMerge.newDeviceId(random);
        } while (DeviceCounters.none(device).usedElsewhere(vault) || device.equals(live.publisher())
                || live.devices().contains(device) || recorded != null && (device.equals(recorded.device())
                || recorded.folder() != null && recorded.folder().retire().contains(device)));
        return device;
    }

    /**
     * Both files for a new id, the high-water file first: if it cannot be written, no id is used up. Without folder
     * sync there is none; an old one goes last, since beside the old configuration it shows that this is an old one.
     */
    private static DeviceIdentity written(Path config, LocalRecord next, LiveState live) throws IOException {
        HighWater high = next.folder() == null ? null : HighWater.of(next, live);
        if (high != null) {
            write(highFile(config), text(high), true);
        }
        write(config, next.toText().getBytes(UTF_8), false);
        if (high == null) {
            Files.deleteIfExists(highFile(config));
        }
        return new DeviceIdentity(config, next, high);
    }

    String device() {
        return record.device();
    }

    LocalRecord record() {
        return record;
    }

    /** The sync index of this vault, for its sync id. */
    SyncIndexFile index(String syncId) {
        return new SyncIndexFile(indexFile(config), syncId);
    }

    /** Whether a file holds counters under this id that this device did not give out. */
    boolean usedElsewhere(Iterable<Held> file) {
        return record.counters().usedElsewhere(file);
    }

    /**
     * Records the counters of the versions a transaction is about to commit, on disk before the commit: a crash in
     * between leaves the file ahead of the vault, which gives a new id, never a counter behind it that would be given
     * out again. If the file cannot be written, it is removed (no file: a new id at the next unlock), or with folder
     * sync the high-water file, which has the same effect and does not forget the folder; if that fails as well,
     * nothing may be committed.
     *
     * @return the counters as they were, for {@link #restore} if the transaction did not commit
     * @throws VaultStorageException if neither works, or if an old high-water file is still there
     */
    DeviceCounters reserve(Iterable<Held> written) {
        DeviceCounters before = record.counters();
        if (outdated) {
            bringUpToDate();
        }
        LocalRecord next = record.with(before.with(written));
        if (next == record) {
            return before;
        }
        try {
            writeConfig(next);
        } catch (IOException | SecurityException | java.io.UncheckedIOException e) {
            behind = true;
            invalidate(next.folder() == null ? config : highFile, e);
        }
        record = next;
        return before;
    }

    /** Takes a reservation back whose transaction certainly did not commit. */
    void restore(DeviceCounters before) {
        if (record.counters() == before) {
            return;
        }
        LocalRecord restored = record.with(before);
        try {
            writeConfig(restored);
            record = restored;
        } catch (IOException | SecurityException | java.io.UncheckedIOException e) {
            // the file stays ahead of the vault: a new id at the next unlock
        }
    }

    /** After a commit, never before it: a high-water file ahead of the vault costs the id. Nothing without folder sync. */
    void committed(LiveState live) {
        if (high == null) {
            return;
        }
        high = HighWater.of(record, live);
        try {
            bringUpToDate();
        } catch (RuntimeException e) {
            outdated = true; // this commit is done; the next one is refused if it is still so
        }
    }

    /** @throws VaultStorageException if an old high-water file stays */
    private void bringUpToDate() {
        try {
            if (behind) {
                writeConfig(record);
            }
            write(highFile, text(high), true);
        } catch (IOException | SecurityException | java.io.UncheckedIOException e) {
            invalidate(highFile, e);
        }
        outdated = false;
    }

    /**
     * Makes the high-water file one that agrees with nothing: whatever configuration is found beside it, also one
     * without folder sync, the next unlock takes a new id. Deletes it if that does not work.
     */
    private static void spoil(Path highFile, Exception cause) {
        try {
            write(highFile, AGREES_WITH_NOTHING, true);
        } catch (IOException | SecurityException | java.io.UncheckedIOException e) {
            invalidate(highFile, cause);
        }
    }

    /** Deletes a local file that no longer says what this device did, so that the next unlock takes a new id. */
    private static void invalidate(Path file, Exception cause) {
        try {
            Files.deleteIfExists(file);
            syncFolder(file.getParent());
        } catch (IOException | SecurityException e) {
            throw new VaultStorageException("Cannot write " + file + ": " + cause.getMessage()
                    + ". Nothing was changed.", cause);
        }
    }

    // ------------------------------------------------------------------ folder sync

    /** The configuration as it is on disk, for a vault that is locked; null if there is none that can be read. */
    static LocalRecord recorded(Path config) {
        try {
            String text = read(config, MAX_FILE);
            return text == null ? null : LocalRecord.parse(text);
        } catch (IOException | SecurityException e) {
            return null;
        }
    }

    /**
     * Keeps the master slot that the unlock may try, or none. If it cannot be written, the old one stays, which the sync
     * index does not confirm any more, and the next call tries again. Never before a commit has been remembered.
     */
    void waitFor(WaitingMaster master) {
        if (record.folder() == null || java.util.Objects.equals(record.waiting(), master)) {
            return;
        }
        LocalRecord next = record.waitingFor(master);
        try {
            writeConfig(next);
            record = next;
        } catch (IOException | SecurityException | java.io.UncheckedIOException e) {
            // see above
        }
    }

    /**
     * Records which other devices the user has seen; only with folder sync.
     *
     * @throws VaultStorageException if it cannot be written; then nothing has changed
     */
    void know(java.util.List<String> devices) {
        if (record.folder().known().equals(devices)) {
            return;
        }
        LocalRecord next = record.knowing(devices);
        try {
            writeConfig(next);
        } catch (IOException | SecurityException | java.io.UncheckedIOException e) {
            throw new VaultStorageException("Cannot write " + config + ": " + e.getMessage(), e);
        }
        record = next;
    }

    /**
     * Keeps what the user or the folder says of files with an unknown epoch.
     *
     * @throws VaultStorageException if it cannot be written; then nothing has changed
     */
    void keep(java.util.function.UnaryOperator<LocalRecord> change) {
        LocalRecord next = change.apply(record);
        if (next.equals(record)) {
            return;
        }
        try {
            writeConfig(next);
        } catch (IOException | SecurityException | java.io.UncheckedIOException e) {
            throw new VaultStorageException("Cannot write " + config + ": " + e.getMessage(), e);
        }
        record = next;
    }

    /**
     * Keeps which snapshots of other devices were merged last, for the user. If it cannot be written, nothing has changed.
     * Never before a commit has been remembered.
     */
    void hear(java.util.SortedMap<String, app.hatchlock.sync.FolderSetup.Heard> devices) {
        if (record.folder() == null || record.folder().heard().equals(devices)) {
            return;
        }
        LocalRecord next = record.hearing(devices);
        try {
            writeConfig(next);
            record = next;
        } catch (IOException | SecurityException | java.io.UncheckedIOException e) {
            // see above
        }
    }

    /** An id for this device that neither the vault nor this computer has ever used. */
    String newId(Iterable<Held> vault, LiveState live, SecureRandom random) {
        return newDevice(record, vault, live, random);
    }

    /**
     * Turns folder sync on for this vault, which has a sync id, or leads it through another folder.
     *
     * @param device a {@link #newId}
     * @param label  the name of this device
     * @param live   the vault with its sync id, also if that is not saved yet: until it is, the next unlock finds a setup
     *               that is not this vault's and drops it
     * @return this device under its new id
     * @throws VaultStorageException if that cannot be recorded; folder sync is not on
     */
    DeviceIdentity syncThrough(String device, String syncFolder, String exchange, String label, LiveState live) {
        LocalRecord next = record.syncingThrough(device, syncFolder, exchange, label, live);
        try {
            return written(config, next, live);
        } catch (IOException | SecurityException | java.io.UncheckedIOException e) {
            throw new VaultStorageException("Cannot write " + config + ": " + e.getMessage(), e);
        }
    }

    /**
     * This device without folder sync, under an id that nothing in the vault or here has used. The configuration decides:
     * once it is written, the set-up is gone. A high-water file that cannot be deleted then shows that the configuration
     * beside it has none, which only costs the id at the next unlock; the index is sealed and belongs to nothing.
     *
     * @throws VaultStorageException if the configuration cannot be written; nothing has changed
     */
    DeviceIdentity withoutFolder(Iterable<Held> vault, LiveState live, SecureRandom random) {
        LocalRecord next = new LocalRecord(DeviceCounters.none(newDevice(record, vault, live, random)), null);
        try {
            write(config, next.toText().getBytes(UTF_8), false);
        } catch (IOException | SecurityException | java.io.UncheckedIOException e) {
            throw new VaultStorageException("Cannot write " + config + ": " + e.getMessage(), e);
        }
        for (Path file : new Path[] {highFile, indexFile(config)}) {
            try {
                Files.deleteIfExists(file);
            } catch (IOException | SecurityException e) {
                // see above
            }
        }
        syncFolder(config.getParent());
        return new DeviceIdentity(config, next, null);
    }

    /** The number for the next snapshot, which the vault's publisher block takes first. */
    long nextSequence(LiveState live) {
        return record.nextSequence(high, live);
    }

    /**
     * Records the snapshot with the number that the vault now holds, on disk in both files. Only after this may it
     * appear in the exchange folder: a published file that this device does not know looks like a second device.
     *
     * @param ident SHA-256 of the snapshot's manifest record, 64 hex digits
     * @throws VaultStorageException if it cannot be recorded; it must not be published
     */
    void publishing(LiveState live, String ident) {
        LocalRecord next = record.published(live, ident);
        try {
            writeConfig(next);
            record = next;
            high = HighWater.of(next, live);
            write(highFile, text(high), true);
        } catch (IOException | SecurityException | java.io.UncheckedIOException e) {
            outdated = true;
            throw new VaultStorageException("Cannot write " + config.getParent() + ": " + e.getMessage(), e);
        }
    }

    // ------------------------------------------------------------------ files

    /**
     * The files of a vault that was renamed go with it, while the caller holds the locks of both names; files that an
     * earlier vault left under the new name go away. A high-water file may be what shows that the configuration beside
     * it is an old one, so there is never a moment without one: a file that agrees with nothing stands under the new
     * name until all is moved. Wherever this stops from then on, the next unlock takes a new id. Before that, it finds
     * the files of the new name as they were and compares them with the vault as always. An error costs the id, and the
     * folder's settings if the configuration could not be moved, but never data, so none is reported, whatever it is: the vault has its new name already, and the caller must learn that.
     *
     * @param from the configuration under the old name
     * @param to   the configuration under the new name
     */
    static void follow(Path from, Path to) {
        follow(from, to, () -> {
        });
    }

    /** {@link #follow(Path, Path)}, running {@code beforeMove} before each of the two moves (tests). */
    static void follow(Path from, Path to, Runnable beforeMove) {
        Path fromHigh = highFile(from);
        Path toHigh = highFile(to);
        try {
            if (Files.notExists(from) && Files.notExists(fromHigh) && Files.notExists(to) && Files.notExists(toHigh)) {
                return;
            }
            write(toHigh, AGREES_WITH_NOTHING, true);
            beforeMove.run();
            if (Files.notExists(from)) {
                Files.deleteIfExists(to);
            } else {
                Files.move(from, to, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            }
            indexFollows(indexFile(from), indexFile(to));
            syncFolder(to.getParent());
            beforeMove.run();
            if (Files.notExists(fromHigh)) { // not "!exists": in doubt the invalid file stays
                Files.deleteIfExists(toHigh);
            } else {
                Files.move(fromHigh, toHigh, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            }
            syncFolder(to.getParent());
        } catch (IOException | RuntimeException | Error e) {
            // a new id at the next unlock
        }
    }

    /**
     * The sync index ({@link SyncIndexFile}) goes along if it can. If it stays, or another vault's stays under the new
     * name, the vault has none: an index names the vault and the state it belongs to.
     */
    private static void indexFollows(Path from, Path to) {
        try {
            if (Files.exists(from)) {
                Files.move(from, to, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } else {
                Files.deleteIfExists(to);
            }
        } catch (IOException | SecurityException e) {
            // no index
        }
    }

    /**
     * Removes what an earlier vault left under a name that no vault has now, or a join that failed. As in {@link #follow}
     * there is no moment in which an old configuration looks valid. The caller holds the lock of the name.
     *
     * @throws VaultStorageException if something stays
     */
    static void forget(Path config) {
        Path high = highFile(config);
        try {
            if (!Files.isDirectory(config.getParent())
                    || Files.notExists(config) && Files.notExists(high) && Files.notExists(indexFile(config))) {
                return;
            }
            write(high, AGREES_WITH_NOTHING, true);
            Files.deleteIfExists(config);
            Files.deleteIfExists(indexFile(config));
            syncFolder(config.getParent());
            Files.deleteIfExists(high);
            syncFolder(config.getParent());
        } catch (IOException | SecurityException | java.io.UncheckedIOException e) {
            throw new VaultStorageException("Cannot remove the old sync files " + config + ": " + e.getMessage(), e);
        }
    }

    private static Path highFile(Path config) {
        return beside(config, ".hw");
    }

    static Path indexFile(Path config) {
        return beside(config, ".idx");
    }

    private static Path beside(Path config, String suffix) {
        String name = config.getFileName().toString();
        return config.resolveSibling(name.substring(0, name.length() - ".json".length()) + suffix);
    }

    private static byte[] text(HighWater high) {
        return high.toText().getBytes(UTF_8);
    }

    /**
     * The text of a local file; null if there is none, or something that this class did not write.
     *
     * @throws IOException if it cannot be read, now or ever
     */
    private static String read(Path file, int max) throws IOException {
        if (!Files.isDirectory(file.getParent())) {
            return null;
        }
        try {
            BasicFileAttributes found = Files.readAttributes(file, BasicFileAttributes.class);
            return found.isRegularFile() && found.size() <= max ? Files.readString(file, UTF_8) : null;
        } catch (CharacterCodingException | NoSuchFileException e) {
            return null;
        }
    }

    private void writeConfig(LocalRecord next) throws IOException {
        write(config, next.toText().getBytes(UTF_8), false);
        behind = false;
    }

    /**
     * Also in an interrupted thread: when the app ends during a save, a commit that is done must still be recorded.
     *
     * @param noBackup whether the file is to stay out of backups
     */
    static void write(Path file, byte[] content, boolean noBackup) throws IOException {
        boolean interrupted = Thread.interrupted();
        try {
            try {
                writeOnce(file, content, noBackup);
            } catch (ClosedByInterruptException e) {
                Thread.interrupted();
                interrupted = true;
                writeOnce(file, content, noBackup);
            }
        } finally {
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private static void writeOnce(Path file, byte[] content, boolean noBackup) throws IOException {
        Path folder = file.getParent();
        createPrivateDirectories(folder);
        Path temporary = folder.resolve("." + file.getFileName() + "-" + java.util.UUID.randomUUID() + ".tmp");
        try {
            try {
                FileAttribute<?> owner = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"));
                Files.createFile(temporary, owner);
            } catch (UnsupportedOperationException e) {
                Files.createFile(temporary);
            }
            try (FileChannel channel = FileChannel.open(temporary, StandardOpenOption.WRITE)) {
                ByteBuffer bytes = ByteBuffer.wrap(content);
                while (bytes.hasRemaining()) {
                    channel.write(bytes);
                }
                channel.force(true);
            }
            if (noBackup) {
                BackupExclusion.set(temporary);
            }
            try {
                Files.move(temporary, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(temporary, file, StandardCopyOption.REPLACE_EXISTING);
            }
            syncFolder(folder);
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    /** Makes a rename in the folder durable where the system can (Windows cannot open a folder). */
    private static void syncFolder(Path folder) {
        try (FileChannel channel = FileChannel.open(folder, StandardOpenOption.READ)) {
            channel.force(true);
        } catch (IOException | UnsupportedOperationException e) {
            // best effort
        }
    }

    private static void createPrivateDirectories(Path directory) throws IOException {
        if (Files.isDirectory(directory)) {
            return;
        }
        try {
            Files.createDirectories(directory,
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        } catch (UnsupportedOperationException e) {
            Files.createDirectories(directory);
        }
    }
}
