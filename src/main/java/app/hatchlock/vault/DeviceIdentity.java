package app.hatchlock.vault;

import app.hatchlock.sync.LocalMerge;

import java.io.IOException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * This device's id for one vault (concept folder-sync 3.3): 8 hex digits, kept in the vault's local
 * sync configuration {@code sync/<sha256>.json} beside the lock files (never in the vault folder,
 * which may be synced, and never in the vault, which is copied). Every edit by this version counts
 * itself under this id in {@code ext.sync}. The file holds no secret; losing it costs a new id, never
 * data: a new id only makes later edits of this device concurrent with its earlier ones where they
 * meet in a merge (a spurious conflict copy at worst).
 */
final class DeviceIdentity {

    private static final Pattern DEVICE = Pattern.compile("\"device\"\\s*:\\s*\"([0-9a-f]{8})\"");
    private static final Pattern GENERATION = Pattern.compile("\"generation\"\\s*:\\s*([0-9]{1,18})");
    private static final int MAX_FILE = 4096;

    private DeviceIdentity() {
    }

    /**
     * The device id in {@code config}, unless the vault went back (concept folder-sync 3.3): if the file is
     * missing or unreadable, or records a later manifest generation than the vault's ({@code generation}: the
     * vault was restored from a backup or copied back, and its counters may already have been used), a new id is
     * written to it (owner-only, by an atomic rename) and returned, so that no counter is ever reused. Null if
     * the file cannot be written: the caller then writes as a version without sync would.
     */
    static String deviceId(Path config, long generation, SecureRandom random) {
        try {
            if (Files.isRegularFile(config) && Files.size(config) <= MAX_FILE) {
                String text = Files.readString(config, UTF_8);
                Matcher m = DEVICE.matcher(text);
                Matcher g = GENERATION.matcher(text);
                if (m.find() && (!g.find() || Long.parseLong(g.group(1)) <= generation)) {
                    return m.group(1);
                }
            }
            String id = LocalMerge.newDeviceId(random);
            write(config, json(id, generation));
            return id;
        } catch (IOException | SecurityException | java.io.UncheckedIOException e) {
            return null;
        }
    }

    /**
     * Records the manifest generation a write of this device committed (only after the commit: a crash before
     * this leaves the file one generation behind, which changes nothing). Failures are ignored.
     */
    static void recordGeneration(Path config, String device, long generation) {
        try {
            write(config, json(device, generation));
        } catch (IOException | SecurityException | java.io.UncheckedIOException e) {
            // the next write records it; a file behind the vault is harmless
        }
    }

    private static String json(String device, long generation) {
        return "{\"device\":\"" + device + "\",\"generation\":" + generation + "}\n";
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
            Files.writeString(temporary, content, UTF_8);
            try {
                Files.move(temporary, config, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(temporary, config, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(temporary);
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
