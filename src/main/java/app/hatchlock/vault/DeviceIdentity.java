package app.hatchlock.vault;

import app.hatchlock.sync.DeviceCounters;
import app.hatchlock.sync.DeviceCounters.Held;
import app.hatchlock.sync.LocalMerge;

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
 */
final class DeviceIdentity {

    /** Far above the 50 bytes per entry and tombstone that a vault needs. */
    private static final int MAX_FILE = 16 * 1024 * 1024;

    private final Path config;
    private DeviceCounters counters;

    private DeviceIdentity(Path config, DeviceCounters counters) {
        this.config = config;
        this.counters = counters;
    }

    /**
     * This device's id for the vault that holds these entries and tombstones: the one in {@code config} if the
     * vault holds exactly the counters recorded with it, otherwise (also for a missing or damaged file) a new one,
     * written to the file. Null if the file cannot be written: the caller then writes as a version without sync would.
     */
    static DeviceIdentity of(Path config, Iterable<Held> vault, SecureRandom random) {
        DeviceCounters recorded = read(config);
        if (recorded != null && recorded.agreeWith(vault)) {
            return new DeviceIdentity(config, recorded);
        }
        return renewed(config, vault, random);
    }

    /** A new id that no entry or tombstone of the vault names, written to {@code config}; null as in {@link #of}. */
    static DeviceIdentity renewed(Path config, Iterable<Held> vault, SecureRandom random) {
        DeviceCounters fresh;
        do {
            fresh = DeviceCounters.none(LocalMerge.newDeviceId(random));
        } while (fresh.usedElsewhere(vault));
        try {
            write(config, fresh.toText());
        } catch (IOException | SecurityException | java.io.UncheckedIOException e) {
            return null;
        }
        return new DeviceIdentity(config, fresh);
    }

    String device() {
        return counters.device();
    }

    /** Whether a file holds counters under this id that this device did not give out. */
    boolean usedElsewhere(Iterable<Held> file) {
        return counters.usedElsewhere(file);
    }

    /**
     * Records the counters of the versions a transaction is about to commit, on disk before the commit: a crash in
     * between leaves the file ahead of the vault, which gives a new id, never a counter behind it that would be given
     * out again. If the file cannot be written, it is removed (no file: a new id at the next unlock); if that fails as
     * well, nothing may be committed.
     *
     * @return the counters as they were, for {@link #restore} if the transaction did not commit
     * @throws VaultStorageException if neither works
     */
    DeviceCounters reserve(Iterable<Held> written) {
        DeviceCounters before = counters;
        DeviceCounters next = before.with(written);
        if (next == before) {
            return before;
        }
        try {
            write(config, next.toText());
        } catch (IOException | SecurityException | java.io.UncheckedIOException e) {
            try {
                Files.deleteIfExists(config);
                syncFolder(config.getParent());
            } catch (IOException | SecurityException again) {
                throw new VaultStorageException("Cannot write " + config + ": " + e.getMessage()
                        + ". Nothing was changed.", e);
            }
        }
        counters = next;
        return before;
    }

    /** Takes a reservation back whose transaction certainly did not commit. */
    void restore(DeviceCounters before) {
        if (counters == before) {
            return;
        }
        try {
            write(config, before.toText());
            counters = before;
        } catch (IOException | SecurityException | java.io.UncheckedIOException e) {
            // the file stays ahead of the vault: a new id at the next unlock
        }
    }

    private static DeviceCounters read(Path config) {
        try {
            return Files.isRegularFile(config) && Files.size(config) <= MAX_FILE
                    ? DeviceCounters.parse(Files.readString(config, UTF_8)) : null;
        } catch (IOException | SecurityException e) {
            return null;
        }
    }

    private static void write(Path config, String content) throws IOException {
        Path folder = config.getParent();
        createPrivateDirectories(folder);
        Path temporary = folder.resolve("." + config.getFileName() + "-" + java.util.UUID.randomUUID() + ".tmp");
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
            try {
                Files.move(temporary, config, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(temporary, config, StandardCopyOption.REPLACE_EXISTING);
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
