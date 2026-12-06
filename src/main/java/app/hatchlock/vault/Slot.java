package app.hatchlock.vault;

import java.util.Arrays;
import java.util.HexFormat;
import java.util.Optional;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * One row of the {@code slots} table of format 6, exactly as stored (docs/vault-format-6.md, 4):
 * <pre>
 *   id       16 random bytes
 *   kind     {@link SlotKind} code, 1..255
 *   params   {@link SlotParams}, canonical encoding
 *   wrapped  seal(SK, aad, DK)                              SK: the slot key, see {@link SlotKeys}
 *   meta     seal(RK, "vault-slot-meta/" || hex(id), JSON)  label, created, transports
 *   aad      "vault-slot/" || kind name || "/" || hex(id) || "/" || hex(SHA-512(params))
 * </pre>
 * The aad binds the wrapped data key to the slot's kind, id and every public parameter: a
 * changed salt, credential id or key file flag, or a wrap moved to another slot, fails the tag.
 * A slot of a kind this version does not know is kept byte for byte; it has no aad here.
 */
record Slot(byte[] id, int kind, byte[] params, byte[] wrapped, byte[] meta) {

    static final int ID_LENGTH = 16;
    static final String AAD_PREFIX = "vault-slot/";
    static final String META_AAD_PREFIX = "vault-slot-meta/";

    Slot {
        if (id == null || id.length != ID_LENGTH) {
            throw new IllegalArgumentException("A slot id has " + ID_LENGTH + " bytes");
        }
        if (kind < 1 || kind > SlotKind.MAX_CODE) {
            throw new IllegalArgumentException("Invalid slot kind " + kind);
        }
        if (params == null || wrapped == null || meta == null) {
            throw new IllegalArgumentException("A slot needs params, wrapped and meta");
        }
        id = id.clone();
        params = params.clone();
        wrapped = wrapped.clone();
        meta = meta.clone();
    }

    @Override
    public byte[] id() {
        return id.clone();
    }

    @Override
    public byte[] params() {
        return params.clone();
    }

    @Override
    public byte[] wrapped() {
        return wrapped.clone();
    }

    @Override
    public byte[] meta() {
        return meta.clone();
    }

    /** Lower-case hex of the id: the key of the slot in maps, sorted like the bytes. */
    String idHex() {
        return HexFormat.of().formatHex(id);
    }

    Optional<SlotKind> knownKind() {
        return SlotKind.of(kind);
    }

    /**
     * @return the parameters, empty if this version does not understand them
     * @throws IllegalArgumentException if they are malformed
     */
    Optional<SlotParams> decodedParams() {
        return SlotParams.decode(kind, params);
    }

    /** The associated data of the wrapped data key of a slot of a known kind. */
    byte[] aad() {
        return aad(knownKind().orElseThrow(() -> new IllegalStateException("Unknown slot kind " + kind)), id, params);
    }

    static byte[] aad(SlotKind kind, byte[] id, byte[] params) {
        return (AAD_PREFIX + kind.label() + "/" + HexFormat.of().formatHex(id) + "/"
                + HexFormat.of().formatHex(Manifest.sha512(params))).getBytes(US_ASCII);
    }

    /** The associated data of the meta record. */
    byte[] metaAad() {
        return metaAad(id);
    }

    static byte[] metaAad(byte[] id) {
        return (META_AAD_PREFIX + HexFormat.of().formatHex(id)).getBytes(US_ASCII);
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof Slot that && kind == that.kind && Arrays.equals(id, that.id)
                && Arrays.equals(params, that.params) && Arrays.equals(wrapped, that.wrapped)
                && Arrays.equals(meta, that.meta);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(id);
    }

    @Override
    public String toString() {
        return "Slot[" + idHex() + ", kind " + kind + "]";
    }
}
