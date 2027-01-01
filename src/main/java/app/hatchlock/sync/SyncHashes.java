package app.hatchlock.sync;

import app.hatchlock.crypto.Hkdf;
import app.hatchlock.crypto.Hmac;
import app.hatchlock.vault.JsonValue;
import app.hatchlock.vault.JsonValue.Obj;
import org.bouncycastle.crypto.digests.SHA512Digest;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HexFormat;

import static java.nio.charset.StandardCharsets.US_ASCII;

/** The hashes, derived ids and keys of docs/sync-1.md (section 2). */
public final class SyncHashes {

    private static final HexFormat HEX = HexFormat.of();
    static final byte[] DERIVED_LABEL = "seed-perm-pw-mgr/v1/sync/derived-id\0".getBytes(US_ASCII);
    static final byte[] SNAPSHOT_LABEL = "seed-perm-pw-mgr/v1/sync/snapshot".getBytes(US_ASCII);
    static final byte[] REKEY_COPIES_LABEL = "seed-perm-pw-mgr/v1/sync/rekey-copies".getBytes(US_ASCII);

    private SyncHashes() {
    }

    static byte[] sha512(byte[] data) {
        return digest("SHA-512", data);
    }

    static byte[] sha256(byte[] data) {
        return digest("SHA-256", data);
    }

    private static byte[] digest(String algorithm, byte[] data) {
        try {
            return MessageDigest.getInstance(algorithm).digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * The content hash {@code H(x)}: the first 8 bytes of SHA-512, as 16 hex digits, of the
     * canonical form of the object without the member {@code sync} of its top-level {@code ext}.
     * Used for entries and tombstones alike.
     */
    public static String contentHash(Obj object) {
        return HEX.formatHex(Arrays.copyOf(sha512(withoutSync(object).canonical()), 8));
    }

    /** The object without {@code ext.sync} (top level only). */
    static Obj withoutSync(Obj object) {
        if (object.get("ext") instanceof Obj ext && ext.has("sync")) {
            return Json.with(object, "ext", Json.without(ext, "sync"));
        }
        return object;
    }

    /** The hash {@code v} of a setting: first 8 bytes of SHA-256 of its canonical JSON, of the empty string if absent. */
    public static String valueHash(JsonValue value) {
        byte[] bytes = value == null ? new byte[0] : value.canonical();
        return HEX.formatHex(Arrays.copyOf(sha256(bytes), 8));
    }

    /** The epoch of a token salt: the first 8 bytes of its SHA-256, as 16 hex digits. */
    public static String epoch(byte[] tokenSalt) {
        return HEX.formatHex(Arrays.copyOf(sha256(tokenSalt), 8));
    }

    /**
     * {@code derived(purpose, inputs)}: the UUID form of the first 16 bytes of
     * {@code HMAC-SHA-512(K_sync, label || purpose || 0x00 || inputs)} with version 4 and variant 10.
     * The inputs are the ASCII texts of the ids and hashes, concatenated without separator.
     */
    public static String derivedId(byte[] kSync, String purpose, String... inputs) {
        byte[] mac;
        try (Hmac hmac = new Hmac(new SHA512Digest(), kSync)) {
            hmac.update(DERIVED_LABEL);
            hmac.update(purpose.getBytes(US_ASCII));
            hmac.update((byte) 0);
            for (String input : inputs) {
                hmac.update(input.getBytes(US_ASCII));
            }
            mac = hmac.doFinal();
        }
        byte[] id = Arrays.copyOf(mac, 16);
        id[6] = (byte) ((id[6] & 0x0f) | 0x40);
        id[8] = (byte) ((id[8] & 0x3f) | 0x80);
        String hex = HEX.formatHex(id);
        return hex.substring(0, 8) + "-" + hex.substring(8, 12) + "-" + hex.substring(12, 16) + "-"
                + hex.substring(16, 20) + "-" + hex.substring(20);
    }

    /** {@code K_snap = HKDF-Expand(RK, "seed-perm-pw-mgr/v1/sync/snapshot", 64)}. */
    public static byte[] snapshotKey(byte[] recordKey) {
        return Hkdf.sha512().expand(recordKey, SNAPSHOT_LABEL, 64);
    }

    /**
     * {@code K_rekey = HKDF-Expand(RK, "seed-perm-pw-mgr/v1/sync/rekey-copies", 64)}, {@code RK} the one of the new epoch: in the
     * place of {@code K_sync} for the ids of the copies that a catch-up makes. Whoever has the former key knows {@code K_sync}, and
     * could put something under the id of a copy before it is made.
     */
    public static byte[] rekeyCopyKey(byte[] recordKey) {
        return Hkdf.sha512().expand(recordKey, REKEY_COPIES_LABEL, 64);
    }
}
