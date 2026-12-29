package app.hatchlock.vault;

import app.hatchlock.sync.DeviceCounters;
import app.hatchlock.sync.DeviceCounters.Held;
import app.hatchlock.sync.HighWater;
import app.hatchlock.sync.LiveState;
import app.hatchlock.sync.LocalMerge;
import app.hatchlock.sync.LocalRecord;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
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

    private final Path config;
    private final Path highFile;
    private LocalRecord record;
    /** What the high-water file holds or should hold; null without folder sync. */
    private HighWater high;
    /** Whether the configuration on disk lacks counters given out: until it has them there is no high-water file. */
    private boolean behind;
    /** Whether an old high-water file could not be deleted. */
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
        String text = read(config);
        LocalRecord recorded = text == null ? null : LocalRecord.parse(text);
        if (recorded == null) {
            return renewed(config, null, vault, live, random);
        }
        String highText = recorded.folder() == null ? null : read(highFile(config));
        HighWater high = highText == null ? null : HighWater.parse(highText);
        return recorded.agreesWith(high, vault, live) ? new DeviceIdentity(config, recorded, high)
                : renewed(config, recorded, vault, live, random);
    }

    /** This vault under a new id, for the reason that the caller found; null as in {@link #of}. */
    DeviceIdentity renewed(Iterable<Held> vault, LiveState live, SecureRandom random) {
        return renewed(config, record, vault, live, random);
    }

    /** A new id that nothing in the vault names, written to {@code config}. */
    private static DeviceIdentity renewed(Path config, LocalRecord recorded, Iterable<Held> vault, LiveState live,
                                          SecureRandom random) {
        DeviceCounters fresh;
        do {
            fresh = DeviceCounters.none(LocalMerge.newDeviceId(random));
        } while (fresh.usedElsewhere(vault) || fresh.device().equals(live.publisher())
                || recorded != null && recorded.device().equals(fresh.device()));
        LocalRecord next = recorded == null ? new LocalRecord(fresh, null) : recorded.renewed(fresh.device(), live);
        HighWater high = next.folder() == null ? null
                : new HighWater(fresh.device(), live.epoch(), 0, 0, live.generation());
        Path highFile = highFile(config);
        try {
            if (high != null) { // first: if it cannot be written, no id is used up
                write(highFile, high.toText(), true);
            } else {
                Files.deleteIfExists(highFile);
            }
            write(config, next.toText(), false);
        } catch (IOException | SecurityException | java.io.UncheckedIOException e) {
            if (Files.exists(highFile)) {
                invalidate(highFile, e); // edits without an id raise the generation: the old file would accept them
            }
            return null;
        }
        return new DeviceIdentity(config, next, high);
    }

    String device() {
        return record.device();
    }

    LocalRecord record() {
        return record;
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
        high = high.after(record.counters(), live);
        try {
            bringUpToDate();
        } catch (VaultStorageException e) {
            outdated = true; // this commit is done; the next one is refused if it is still so
        }
    }

    /** @throws VaultStorageException if an old high-water file stays */
    private void bringUpToDate() {
        if (!behind) {
            try {
                write(highFile, high.toText(), true);
                outdated = false;
                return;
            } catch (IOException | SecurityException | java.io.UncheckedIOException e) {
                invalidate(highFile, e);
            }
        } else {
            invalidate(highFile, null);
        }
        outdated = false;
    }

    /** Deletes a local file that no longer says what this device did, so that the next unlock takes a new id. */
    private static void invalidate(Path file, Exception cause) {
        try {
            Files.deleteIfExists(file);
            syncFolder(file.getParent());
        } catch (IOException | SecurityException e) {
            throw new VaultStorageException("Cannot write " + file + ": "
                    + (cause == null ? e : cause).getMessage() + ". Nothing was changed.", cause == null ? e : cause);
        }
    }

    // ------------------------------------------------------------------ folder sync

    /** Turns folder sync on for this vault, which has a sync id. */
    void syncThrough(String syncFolder, String exchange, LiveState live) {
        HighWater first = new HighWater(device(), live.epoch(), 0, record.counters().total(), live.generation());
        LocalRecord next = record.syncingThrough(syncFolder, exchange, live);
        try {
            write(highFile, first.toText(), true); // first: it means nothing without the setup
            writeConfig(next);
        } catch (IOException | SecurityException | java.io.UncheckedIOException e) {
            throw new VaultStorageException("Cannot write " + config + ": " + e.getMessage(), e);
        }
        record = next;
        high = first;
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
        HighWater reached = new HighWater(device(), live.epoch(), live.sequence(), record.counters().total(),
                live.generation());
        try {
            writeConfig(next);
            record = next;
            write(highFile, reached.toText(), true);
            high = reached;
        } catch (IOException | SecurityException | java.io.UncheckedIOException e) {
            throw new VaultStorageException("Cannot write " + config.getParent() + ": " + e.getMessage(), e);
        }
    }

    // ------------------------------------------------------------------ files

    private static Path highFile(Path config) {
        String name = config.getFileName().toString();
        return config.resolveSibling(name.substring(0, name.length() - ".json".length()) + ".hw");
    }

    private static String read(Path file) {
        try {
            return Files.isRegularFile(file) && Files.size(file) <= MAX_FILE ? Files.readString(file, UTF_8) : null;
        } catch (IOException | SecurityException e) {
            return null;
        }
    }

    private void writeConfig(LocalRecord next) throws IOException {
        write(config, next.toText(), false);
        behind = false;
    }

    /** @param noBackup whether the file is to stay out of backups */
    private static void write(Path file, String content, boolean noBackup) throws IOException {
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
                ByteBuffer bytes = ByteBuffer.wrap(content.getBytes(UTF_8));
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
