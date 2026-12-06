package app.hatchlock.vault;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/**
 * The stand-ins for vaults of a newer format in {@code src/test/resources/fixtures/newer}
 * (see the README there): {@code PRAGMA user_version} 6 and 7 with the planned table layout
 * of format 6.
 */
public final class NewerFormats {

    private NewerFormats() {
    }

    /** Copies {@code format<n>.db} to {@code target} (its folder is created) and returns it. */
    public static Path copy(int format, Path target) {
        try (InputStream in = NewerFormats.class.getResourceAsStream("/fixtures/newer/format" + format + ".db")) {
            if (in == null) {
                throw new IllegalArgumentException("no fixture for format " + format);
            }
            Files.createDirectories(target.toAbsolutePath().getParent());
            Files.copy(in, target);
            return target;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** The format in a file's header, -1 if it is no SQLite file. */
    public static int format(Path file) {
        return VaultRepository.headerVersion(file).orElse(-1);
    }

    /** Hex SHA-256 of a file's bytes, to show that it stayed byte-identical. */
    public static String sha256(Path file) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(file)));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
