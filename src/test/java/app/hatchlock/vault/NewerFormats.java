package app.hatchlock.vault;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;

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

    /**
     * Writes a format 5 vault (as versions 1.0 to 1.5 did) with one generated entry
     * {@code github.com} and one stored entry {@code shop.example} ("stored password"), for the
     * update tests of other packages.
     */
    public static void format5(Path file, app.hatchlock.crypto.KeyDerivationFunction kdf, String master) {
        try {
            Files.createDirectories(file.toAbsolutePath().getParent());
            byte[] salt = new byte[32];
            new java.security.SecureRandom().nextBytes(salt);
            byte[] seed = new byte[app.hatchlock.token.Token.SEED_LENGTH];
            new java.security.SecureRandom().nextBytes(seed);
            app.hatchlock.token.Token own = new app.hatchlock.token.Token(app.hatchlock.crypto.KdfParameters.DEFAULT, salt, seed,
                    app.hatchlock.password.PasswordPolicy.DEFAULT);
            List<Version4Vaults.V4Entry> entries = List.of(
                    Version4Vaults.V4Entry.generated(new EntryDraft("github.com", "", "octo", ""), own, List.of()),
                    Version4Vaults.V4Entry.stored(new EntryDraft("shop.example", "", "", ""), "stored password", List.of()));
            try (app.hatchlock.crypto.Secret secret = app.hatchlock.crypto.Secret.fromPassphrase(master.toCharArray());
                 app.hatchlock.crypto.Secret dk = Version4Vaults.writeFormat5(file, kdf, secret, null, salt,
                         app.hatchlock.crypto.KdfParameters.DEFAULT, entries, new java.security.SecureRandom())) {
                java.util.Objects.requireNonNull(dk);
            }
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
