package app.hatchlock.sync;

import app.hatchlock.crypto.Hmac;
import org.bouncycastle.crypto.digests.SHA512Digest;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * The snapshot envelope {@code hlsync2} (docs/sync-1.md, section 14) over byte arrays: encoding,
 * the header and {@code unlock} grammar, and the tag. {@link #write} streams the encoding from file to
 * file; {@link ExchangeFolder} streams the checks over a file, with the header from {@link #parse(byte[], long)}.
 */
public final class Envelope {

    public static final byte[] MAGIC = "hlsync2\0".getBytes(US_ASCII);
    /** Bytes before the {@code unlock} block: magic, epoch, dev, seq, ident, unlock length. */
    static final int FIXED = 8 + 8 + 4 + 8 + 32 + 4;
    public static final int TAG = 64;
    public static final int MAX_UNLOCK = 32 * 1024;
    public static final long MAX_PAYLOAD = 128L * 1024 * 1024;
    /** The longest header: a file is never longer than this, the tag and {@link #MAX_PAYLOAD}. */
    public static final int MAX_HEADER = FIXED + MAX_UNLOCK + 8;
    static final int WRAPPED = 161;
    static final long MAX_SEQ = Json.MAX_INTEGER;
    private static final HexFormat HEX = HexFormat.of();

    private Envelope() {
    }

    /** A file refused; {@code reason} is one of the codes of section 14.3. */
    public static final class Refused extends Exception {
        @java.io.Serial
        private static final long serialVersionUID = 1L;
        private final String reason;

        public Refused(String reason) {
            super(reason, null, false, false);
            this.reason = reason;
        }

        public String reason() {
            return reason;
        }
    }

    /** One slot of the {@code unlock} block: id (16 bytes), kind (1 or 2), {@code params}, {@code wrapped} (161 bytes). */
    public record UnlockSlot(byte[] id, int kind, byte[] params, byte[] wrapped) {
    }

    /** The {@code unlock} block: the payload's token salt and parameters, its master and passkey slots sorted by id. */
    public record Unlock(byte[] tokenSalt, long m, int t, int p, List<UnlockSlot> slots) {

        public byte[] encode() {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            out.writeBytes(tokenSalt);
            out.writeBytes(ByteBuffer.allocate(4).putInt((int) m).array());
            out.write(t);
            out.write(p);
            out.write(slots.size());
            for (UnlockSlot s : slots) {
                out.writeBytes(s.id());
                out.write(s.kind());
                out.writeBytes(ByteBuffer.allocate(2).putShort((short) s.params().length).array());
                out.writeBytes(s.params());
                out.writeBytes(ByteBuffer.allocate(2).putShort((short) s.wrapped().length).array());
                out.writeBytes(s.wrapped());
            }
            return out.toByteArray();
        }

        /** Whether the block equals the payload's {@code vault} row and its master and passkey slots (section 14.4). */
        public boolean matches(byte[] payloadTokenSalt, long payloadM, int payloadT, int payloadP,
                               List<UnlockSlot> payloadSlots) {
            List<UnlockSlot> expected = new ArrayList<>(payloadSlots.stream().filter(s -> s.kind() == 1 || s.kind() == 2)
                    .toList());
            expected.sort((a, b) -> Arrays.compareUnsigned(a.id(), b.id()));
            if (!Arrays.equals(tokenSalt, payloadTokenSalt) || m != payloadM || t != payloadT || p != payloadP
                    || expected.size() != slots.size()) {
                return false;
            }
            for (int i = 0; i < slots.size(); i++) {
                UnlockSlot a = slots.get(i);
                UnlockSlot b = expected.get(i);
                if (!Arrays.equals(a.id(), b.id()) || a.kind() != b.kind() || !Arrays.equals(a.params(), b.params())
                        || !Arrays.equals(a.wrapped(), b.wrapped())) {
                    return false;
                }
            }
            return true;
        }
    }

    /** The authenticated header fields of a file. */
    public record Header(byte[] epoch, byte[] dev, long seq, byte[] ident, Unlock unlock, int headerLength,
                         long payloadLength) {

        public String epochHex() {
            return HEX.formatHex(epoch);
        }

        public String devHex() {
            return HEX.formatHex(dev);
        }
    }

    /** {@code header || tag || payload} for these fields; {@code epoch} is computed from the token salt. */
    public static byte[] encode(byte[] snapshotKey, byte[] dev, long seq, byte[] ident, Unlock unlock, byte[] payload) {
        byte[] header = header(dev, seq, ident, unlock, payload.length);
        byte[] tag = tag(snapshotKey, header, payload);
        ByteBuffer out = ByteBuffer.allocate(header.length + TAG + payload.length);
        return out.put(header).put(tag).put(payload).array();
    }

    /**
     * {@link #encode} from a file into a new file, in one pass through one buffer, brought to the disk. If it fails, an
     * incomplete file may stay for the caller to delete.
     *
     * @param target must not exist; readable by the owner only
     */
    public static void write(byte[] snapshotKey, byte[] dev, long seq, byte[] ident, Unlock unlock, Path payload,
                             Path target) throws IOException {
        Set<StandardOpenOption> create = Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        FileAttribute<?>[] owner = target.getFileSystem().supportedFileAttributeViews().contains("posix")
                ? new FileAttribute<?>[] {PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))}
                : new FileAttribute<?>[0];
        try (FileChannel in = FileChannel.open(payload, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS);
             FileChannel out = FileChannel.open(target, create, owner);
             Hmac hmac = tagger(snapshotKey)) {
            long size = in.size();
            byte[] header = header(dev, seq, ident, unlock, size);
            hmac.update(header);
            writeAll(out, ByteBuffer.wrap(header), 0);
            long at = header.length + TAG; // the tag goes before the payload, once it is known
            byte[] buffer = new byte[64 * 1024];
            long copied = 0;
            for (int count; (count = in.read(ByteBuffer.wrap(buffer))) > 0; copied += count) {
                hmac.update(buffer, 0, count);
                writeAll(out, ByteBuffer.wrap(buffer, 0, count), at + copied);
            }
            if (copied != size) {
                throw new IOException("The snapshot changed while it was read.");
            }
            writeAll(out, ByteBuffer.wrap(hmac.doFinal()), header.length);
            out.force(true);
        }
    }

    private static void writeAll(FileChannel out, ByteBuffer bytes, long position) throws IOException {
        for (long at = position; bytes.hasRemaining(); ) {
            at += out.write(bytes, at);
        }
    }

    static byte[] header(byte[] dev, long seq, byte[] ident, Unlock unlock, long payloadLength) {
        byte[] block = unlock.encode();
        ByteBuffer h = ByteBuffer.allocate(FIXED + block.length + 8);
        h.put(MAGIC).put(Arrays.copyOf(SyncHashes.sha256(unlock.tokenSalt()), 8)).put(dev).putLong(seq).put(ident)
                .putInt(block.length).put(block).putLong(payloadLength);
        return h.array();
    }

    static byte[] tag(byte[] snapshotKey, byte[] header, byte[] payload) {
        try (Hmac hmac = tagger(snapshotKey)) {
            hmac.update(header);
            hmac.update(payload);
            return hmac.doFinal();
        }
    }

    /** The MAC of the tag, for a caller that streams {@code header || payload} into it. */
    static Hmac tagger(byte[] snapshotKey) {
        return new Hmac(new SHA512Digest(), snapshotKey);
    }

    /**
     * Reads and checks the header of a file (section 14.3, steps 1 to 7), before any key is
     * derived: magic, {@code seq}, the {@code unlock} length and grammar, {@code payload length}
     * and {@code epoch}.
     */
    public static Header parse(byte[] file) throws Refused {
        return parse(file, file.length);
    }

    /**
     * The length of a file's header (steps 1 to 4), from its first {@link #FIXED} bytes: what has to be read, and
     * no more, before {@link #parse(byte[], long)}.
     *
     * @param start    the start of the file, at least {@code min(FIXED, fileSize)} bytes
     * @param fileSize the size of the whole file
     */
    static int headerLength(byte[] start, long fileSize) throws Refused {
        if (fileSize < FIXED) {
            throw new Refused("truncated");
        }
        if (!Arrays.equals(start, 0, MAGIC.length, MAGIC, 0, MAGIC.length)) {
            throw new Refused("magic");
        }
        ByteBuffer b = ByteBuffer.wrap(start);
        long seq = b.getLong(8 + 8 + 4);
        if (seq < 1 || seq > MAX_SEQ) {
            throw new Refused("seq");
        }
        long unlockLength = b.getInt(FIXED - 4) & 0xffffffffL;
        if (unlockLength > MAX_UNLOCK || FIXED + unlockLength + 8 + TAG > fileSize) {
            throw new Refused("unlock-length");
        }
        return FIXED + (int) unlockLength + 8;
    }

    /**
     * {@link #parse(byte[])} for a file that is not in memory.
     *
     * @param start    the start of the file, at least its {@link #headerLength} bytes (what follows is not looked at)
     * @param fileSize the size of the whole file
     */
    static Header parse(byte[] start, long fileSize) throws Refused {
        int headerLength = headerLength(start, fileSize);
        ByteBuffer b = ByteBuffer.wrap(start, MAGIC.length, headerLength - MAGIC.length);
        byte[] epoch = new byte[8];
        b.get(epoch);
        byte[] dev = new byte[4];
        b.get(dev);
        long seq = b.getLong();
        byte[] ident = new byte[32];
        b.get(ident);
        Unlock unlock = parseUnlock(Arrays.copyOfRange(start, FIXED, headerLength - 8));
        long payloadLength = b.getLong(headerLength - 8);
        if (payloadLength != fileSize - headerLength - TAG || payloadLength > MAX_PAYLOAD) {
            throw new Refused("payload-length");
        }
        if (!Arrays.equals(epoch, Arrays.copyOf(SyncHashes.sha256(unlock.tokenSalt()), 8))) {
            throw new Refused("epoch");
        }
        return new Header(epoch, dev, seq, ident, unlock, headerLength, payloadLength);
    }

    /** {@link #parse}, then the tag under {@code K_snap} in constant time ({@code tag}). */
    public static Header verify(byte[] file, byte[] snapshotKey) throws Refused {
        Header h = parse(file);
        byte[] header = Arrays.copyOf(file, h.headerLength());
        byte[] payload = Arrays.copyOfRange(file, h.headerLength() + TAG, file.length);
        byte[] tag = Arrays.copyOfRange(file, h.headerLength(), h.headerLength() + TAG);
        if (!MessageDigest.isEqual(tag, tag(snapshotKey, header, payload))) {
            throw new Refused("tag");
        }
        return h;
    }

    /** The grammar of the {@code unlock} block (section 14.2); the first rule broken names the refusal. */
    static Unlock parseUnlock(byte[] block) throws Refused {
        ByteBuffer b = ByteBuffer.wrap(block);
        if (b.remaining() < 32 + 4 + 1 + 1 + 1) {
            throw new Refused("unlock-grammar");
        }
        byte[] salt = new byte[32];
        b.get(salt);
        long m = b.getInt() & 0xffffffffL;
        int t = b.get() & 0xff;
        int p = b.get() & 0xff;
        if (!argon2Valid(m, t, p)) {
            throw new Refused("unlock-params");
        }
        int count = b.get() & 0xff;
        if (count > 17) {
            throw new Refused("slot-count");
        }
        List<UnlockSlot> slots = new ArrayList<>();
        int masters = 0;
        int passkeys = 0;
        byte[] previous = null;
        for (int i = 0; i < count; i++) {
            if (b.remaining() < 16 + 1 + 2) {
                throw new Refused("unlock-grammar");
            }
            byte[] id = new byte[16];
            b.get(id);
            int kind = b.get() & 0xff;
            if (kind != 1 && kind != 2) {
                throw new Refused("slot-kind");
            }
            if (previous != null && Arrays.compareUnsigned(previous, id) >= 0) {
                throw new Refused("slot-order");
            }
            previous = id;
            if (kind == 1 && ++masters > 1) {
                throw new Refused("two-masters");
            }
            if (kind == 2 && ++passkeys > 16) {
                throw new Refused("too-many-passkeys");
            }
            int paramsLength = b.getShort() & 0xffff;
            if (paramsLength > (kind == 1 ? 48 : 35 + 1023)) {
                throw new Refused("slot-params");
            }
            if (b.remaining() < paramsLength + 2) {
                throw new Refused("unlock-grammar");
            }
            byte[] params = new byte[paramsLength];
            b.get(params);
            if (!(kind == 1 ? masterParamsValid(params) : passkeyParamsValid(params))) {
                throw new Refused("slot-params");
            }
            int wrappedLength = b.getShort() & 0xffff;
            if (wrappedLength != WRAPPED) {
                throw new Refused("wrapped-length");
            }
            if (b.remaining() < WRAPPED) {
                throw new Refused("unlock-grammar");
            }
            byte[] wrapped = new byte[WRAPPED];
            b.get(wrapped);
            slots.add(new UnlockSlot(id, kind, params, wrapped));
        }
        if (b.hasRemaining()) {
            throw new Refused("unlock-grammar");
        }
        return new Unlock(salt, m, t, p, slots);
    }

    /** Argon2id bounds of format 7, section 2. */
    static boolean argon2Valid(long m, int t, int p) {
        return m >= 65_536 && m <= 2_097_152 && t >= 1 && t <= 16 && p >= 1 && p <= 16 && m * t >= 196_608
                && m * t <= 8_388_608;
    }

    /** Master {@code params} of format 7, 4.2, version 1: 40 bytes, or 48 with a key file. */
    static boolean masterParamsValid(byte[] params) {
        if ((params.length != 40 && params.length != 48) || params[0] != 1) {
            return false;
        }
        ByteBuffer b = ByteBuffer.wrap(params, 33, 7);
        long m = b.getInt() & 0xffffffffL;
        int t = b.get() & 0xff;
        int p = b.get() & 0xff;
        int flag = b.get() & 0xff;
        return argon2Valid(m, t, p) && (flag == 0 && params.length == 40 || flag == 1 && params.length == 48);
    }

    /** Passkey {@code params} of format 7, 4.2, version 1: credential id of 1 to 1023 bytes, PRF salt. */
    static boolean passkeyParamsValid(byte[] params) {
        if (params.length < 35 || params[0] != 1) {
            return false;
        }
        int n = ((params[1] & 0xff) << 8) | (params[2] & 0xff);
        return n >= 1 && n <= 1023 && params.length == 35 + n;
    }
}
