package app.hatchlock.vault;

import app.hatchlock.crypto.Secret;
import app.hatchlock.vault.RecordCipher.InvalidRecordException;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.SortedMap;
import java.util.TreeMap;
import java.util.UUID;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * The sync index of one vault, {@code sync/<sha256>.idx} (concept folder-sync 5.5, 5.8): what this device knows of the
 * vectors of the vault's entries as of its last merge or publish, for entries that a version without sync purges, and the
 * unlock methods that other devices added, which no later merge brings again. An application file: without it those
 * purges are compared by the fallback of docs/sync-1.md 7.3.
 * <pre>
 *   file   = MAGIC || file id (16 random bytes) || pieces
 *   piece  = seal(RK, "sync-index/" sync id "/" file id "/" n "/" count, the next 16 320 bytes of the content)
 * </pre>
 * So pieces of two files, or of the index of another vault or epoch, never pass for one index. Anything else than a
 * whole index of this vault reads as none.
 */
final class SyncIndexFile {

    private static final byte[] MAGIC = "hatchlock sync index 1\n".getBytes(US_ASCII);
    private static final int ID_LENGTH = 16;
    private static final int PIECE = RecordCipher.MAX_PLAINTEXT_LENGTH;
    /** A vault needs about 100 bytes per entry. */
    static final int MAX_FILE = 32 * 1024 * 1024;
    /** What an index without vectors names instead of a state record. */
    private static final byte[] NO_STATE = new byte[32];

    private final Path file;
    private final String syncId;

    SyncIndexFile(Path file, String syncId) {
        this.file = file;
        this.syncId = syncId;
    }

    /**
     * What one device brought and the user has not confirmed yet.
     *
     * @param at      when it made the snapshot; null if that says nothing
     * @param added   unlock methods that this vault does not have, as they are stored
     * @param removed ids of unlock methods of this vault that it recorded as removed
     */
    record Held(String at, List<Slot> added, List<String> removed) {
        Held {
            added = List.copyOf(added);
            removed = List.copyOf(removed);
        }

        boolean isEmpty() {
            return added.isEmpty() && removed.isEmpty();
        }
    }

    /**
     * @param device  the id under which {@code vectors} were written
     * @param state   SHA-256 of the sealed state record that the vault got in the same commit. Its nonce is random, and
     *                edits and purges leave it alone: a vault that holds it comes from that commit
     * @param vectors {@link Vectors}
     * @param held    device id → what is held of it; valid whatever {@code device} and {@code state} say
     * @param raw     the file; null for an index that was not read from one
     */
    record Index(String device, byte[] state, byte[] vectors, SortedMap<String, Held> held, byte[] raw) {

        static Index of(String device, byte[] state, byte[] vectors, SortedMap<String, Held> held) {
            return new Index(device, state, vectors, Collections.unmodifiableSortedMap(new TreeMap<>(held)), null);
        }

        /** An index that only holds unlock methods. */
        static Index withoutVectors(String device, SortedMap<String, Held> held) {
            return of(device, NO_STATE, new byte[0], held);
        }

        /** Never with vectors of a later moment: they would describe edits that {@code state} does not know. */
        Index with(SortedMap<String, Held> next) {
            return of(device, state, vectors, next);
        }

        /** The vectors of these entries, as they were added, as far as the index knows them. */
        Map<String, byte[]> vectorsOf(Set<String> ids) {
            Map<String, byte[]> found = new HashMap<>();
            ByteBuffer in = ByteBuffer.wrap(vectors);
            while (in.hasRemaining()) {
                String id = new UUID(in.getLong(), in.getLong()).toString();
                int length = in.getInt();
                if (ids.contains(id)) {
                    byte[] vector = new byte[length];
                    in.get(vector);
                    found.put(id, vector);
                } else {
                    in.position(in.position() + length);
                }
            }
            return found;
        }
    }

    /** Collects the vectors of a vault's entries, each as the JSON that {@code ext.sync} is stored as. */
    static final class Vectors {
        private final ByteArrayOutputStream bytes = new ByteArrayOutputStream(1 << 14);

        void add(UUID id, byte[] json) {
            bytes.writeBytes(ByteBuffer.allocate(20).putLong(id.getMostSignificantBits())
                    .putLong(id.getLeastSignificantBits()).putInt(json.length).array());
            bytes.writeBytes(json);
        }

        byte[] encoded() {
            return bytes.toByteArray();
        }
    }

    // ------------------------------------------------------------------ the file

    private static void writeText(DataOutputStream out, String text) throws IOException {
        out.writeUTF(text == null ? "" : text);
    }

    private static String readText(DataInputStream in) throws IOException {
        String text = in.readUTF();
        return text.isEmpty() ? null : text;
    }

    /**
     * @return the index; null if there is none, or a file that is not a whole index of this vault under this key
     * @throws VaultStorageException if the file cannot be read, now or ever
     * @throws HeapCheck.Refused     if the app has too little memory for it
     */
    Index read(Secret recordKey) {
        byte[] raw;
        try {
            if (!Files.isDirectory(file.getParent())) {
                return null;
            }
            BasicFileAttributes found = Files.readAttributes(file, BasicFileAttributes.class);
            if (!found.isRegularFile() || found.size() > MAX_FILE) {
                return null;
            }
            HeapCheck.require(found.size()); // the file, its content, and the vectors in it once more
            raw = Files.readAllBytes(file);
        } catch (NoSuchFileException e) {
            return null;
        } catch (IOException | SecurityException e) {
            throw new VaultStorageException("Cannot read " + file + ": " + e.getMessage(), e);
        }
        int start = MAGIC.length + ID_LENGTH;
        int sealed = raw.length - start;
        int count = Math.ceilDiv(Math.max(sealed, 0), RecordCipher.OVERHEAD + PIECE);
        long length = sealed - (long) count * RecordCipher.OVERHEAD;
        if (count == 0 || length < (count - 1L) * PIECE || !Arrays.equals(raw, 0, MAGIC.length, MAGIC, 0, MAGIC.length)) {
            return null;
        }
        byte[] id = Arrays.copyOfRange(raw, MAGIC.length, start);
        byte[] content = null;
        try {
            for (int n = 0; n < count; n++) {
                int from = start + n * (RecordCipher.OVERHEAD + PIECE);
                byte[] piece = Arrays.copyOfRange(raw, from, Math.min(from + RecordCipher.OVERHEAD + PIECE, raw.length));
                if (n == 0) { // nothing that is not of this app takes more memory than its file
                    byte[] first = RecordCipher.open(recordKey, aad(id, n, count), piece);
                    content = Arrays.copyOf(first, (int) length);
                } else {
                    RecordCipher.openInto(recordKey, aad(id, n, count), piece, content, n * PIECE);
                }
            }
            return decode(content, raw);
        } catch (InvalidRecordException | IOException | IllegalArgumentException e) {
            return null;
        }
    }

    /** @throws VaultStorageException if it cannot be written; the old file is still there */
    void write(Index index, Secret recordKey, SecureRandom random) {
        SqliteVault.deleteLeftovers(file.getParent(), "." + file.getFileName() + "-"); // of a killed run
        byte[] content = encode(index);
        if (content.length > MAX_FILE - (1 << 20)) { // no vault that is still usable; its purges then use the fallback
            content = encode(Index.withoutVectors(index.device(), index.held()));
        }
        byte[] id = new byte[ID_LENGTH];
        random.nextBytes(id);
        int count = Math.ceilDiv(content.length, PIECE);
        byte[] raw = new byte[MAGIC.length + ID_LENGTH + content.length + count * RecordCipher.OVERHEAD];
        System.arraycopy(MAGIC, 0, raw, 0, MAGIC.length);
        System.arraycopy(id, 0, raw, MAGIC.length, ID_LENGTH);
        int at = MAGIC.length + ID_LENGTH;
        for (int n = 0; n < count; n++) {
            byte[] piece = RecordCipher.seal(recordKey, aad(id, n, count), content, n * PIECE,
                    Math.min(PIECE, content.length - n * PIECE), random);
            System.arraycopy(piece, 0, raw, at, piece.length);
            at += piece.length;
        }
        put(raw);
    }

    private void put(byte[] raw) {
        try {
            DeviceIdentity.write(file, raw, false);
        } catch (IOException | SecurityException | java.io.UncheckedIOException e) {
            throw new VaultStorageException("Cannot write " + file + ": " + e.getMessage() + ". Nothing was changed.", e);
        }
    }

    /**
     * Puts the index back that stood here before a write whose transaction certainly did not commit. If that fails, the
     * new one stays: it names a state record that no vault holds, so its vectors are never used.
     */
    void putBack(Index before) {
        try {
            if (before == null) {
                Files.deleteIfExists(file);
            } else {
                put(before.raw());
            }
        } catch (IOException | SecurityException | VaultStorageException e) {
            // see above
        }
    }

    private byte[] aad(byte[] id, int n, int count) {
        return ("sync-index/" + syncId + "/" + HexFormat.of().formatHex(id) + "/" + n + "/" + count).getBytes(US_ASCII);
    }

    private static byte[] encode(Index index) {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream(1024 + index.vectors().length);
        try (DataOutputStream out = new DataOutputStream(bytes)) {
            out.writeUTF(index.device());
            out.write(index.state());
            out.writeInt(index.held().size());
            for (Map.Entry<String, Held> device : index.held().entrySet()) {
                out.writeUTF(device.getKey());
                writeText(out, device.getValue().at());
                out.writeInt(device.getValue().added().size());
                for (Slot slot : device.getValue().added()) {
                    out.write(slot.id());
                    out.writeByte(slot.kind());
                    writeBytes(out, slot.params());
                    writeBytes(out, slot.wrapped());
                    writeBytes(out, slot.meta());
                }
                out.writeInt(device.getValue().removed().size());
                for (String id : device.getValue().removed()) {
                    out.writeUTF(id);
                }
            }
            out.write(index.vectors());
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        return bytes.toByteArray();
    }

    private static Index decode(byte[] content, byte[] raw) throws IOException {
        DataInputStream in = new DataInputStream(new ByteArrayInputStream(content));
        String device = in.readUTF();
        byte[] state = in.readNBytes(NO_STATE.length);
        TreeMap<String, Held> held = new TreeMap<>();
        for (int devices = in.readInt(); devices > 0; devices--) {
            String from = in.readUTF();
            String at = readText(in);
            List<Slot> added = new ArrayList<>();
            for (int n = in.readInt(); n > 0; n--) {
                added.add(new Slot(in.readNBytes(Slot.ID_LENGTH), in.readUnsignedByte(), readBytes(in), readBytes(in),
                        readBytes(in)));
            }
            List<String> removed = new ArrayList<>();
            for (int n = in.readInt(); n > 0; n--) {
                removed.add(in.readUTF());
            }
            held.put(from, new Held(at, added, removed));
        }
        return new Index(device, state, in.readAllBytes(), Collections.unmodifiableSortedMap(held), raw);
    }

    private static void writeBytes(DataOutputStream out, byte[] bytes) throws IOException {
        out.writeInt(bytes.length);
        out.write(bytes);
    }

    private static byte[] readBytes(DataInputStream in) throws IOException {
        return in.readNBytes(in.readInt());
    }
}
