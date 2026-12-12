package app.hatchlock.importer;

import app.hatchlock.importer.NotImported.What;
import app.hatchlock.message.Code;
import app.hatchlock.message.Notice;
import app.hatchlock.vault.HeapCheck;
import app.hatchlock.vault.ImportDuplicates;
import app.hatchlock.vault.ImportItem;

import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Reads the attachments of this app's complete export, the member {@value BitwardenJsonExport#ATTACHMENTS_KEY} (see
 * {@link BitwardenJsonExport}), after {@link BitwardenJson} has read the items, and gives each to the item of its
 * {@code item} id.
 * <p>
 * <b>Memory.</b> The member never enters the tree of the import ({@link SecretJson} skips it, or pass 1 of an
 * encrypted file replaced it by {@code []}): it is read from a stream ({@link ExportJsonStream}: the plain bytes, or
 * the age file decrypted a second time), and only an attachment that will be imported is decoded, straight from the
 * stream into one array of its size, after the heap check for it. A preview keeps none: it decodes each into one
 * reused buffer, checks it and wipes it.
 * <p>
 * <b>Checks, in this order, before anything is kept:</b> the attachment is an object with a string {@code item}, a
 * {@code name} of at most 1 KiB as written, a {@code size} and a {@code sha512} of 128 hex digits, then its {@code
 * data}; at most 10 per entry; at most 1 MiB; within the room left in the vault (the attachments of the duplicates
 * the import skips are not read and take none); a name the entry does not have yet; then the base64 is decoded
 * strictly (canonical, with padding, exactly {@code size} bytes, no escape but {@code \/}) and the SHA-512 of the
 * content compared with {@code sha512} in constant time. An attachment that fails is left out and named in the
 * warnings ({@code ITEM_ATTACHMENT_LEFT_OUT}) and in what is not taken over; its item is imported without it.
 * Attachments of an item that is not in the file are named once ({@code ATTACHMENTS_WITHOUT_ITEM}).
 */
final class ExportAttachments {

    static final What DAMAGED = What.of(Code.LOST_ATTACHMENT_FILES,
            "Attachments whose content does not match its size or SHA-512", Map.of("problem", "damaged"));

    /** Where the file can be read again from its start, as often as needed (the plain bytes, or the age file). */
    @FunctionalInterface
    public interface Source {
        InputStream open() throws IOException;
    }

    private final Source source;
    private final long room;
    private final ImportDuplicates duplicates;
    private final boolean keep;
    /** id → index in the items of the import (the first item with that id) */
    private final Map<String, Integer> itemById = new HashMap<>();
    /** index in the items → position of the item in the file */
    private final Map<Integer, Integer> positions = new HashMap<>();
    /** the ids of every item of the file, imported or not */
    private final Set<String> seen = new HashSet<>();

    /**
     * @param source     the file, from its start
     * @param room       bytes of attachments the vault can still take
     * @param duplicates the entries the import skips as duplicates, or null if it skips none
     * @param keep       whether the items get the attachments (an import), or they are only checked (a preview)
     */
    ExportAttachments(Source source, long room, ImportDuplicates duplicates, boolean keep) {
        this.source = source;
        this.room = Math.max(0, room);
        this.duplicates = duplicates;
        this.keep = keep;
    }

    /** An item of the file, by its {@code id} (null if it has none). */
    void seen(String id) {
        if (id != null) {
            seen.add(id);
        }
    }

    /** An item that is imported: its {@code id}, its index among the imported items and its position in the file. */
    void item(String id, int index, int position) {
        if (id != null) {
            itemById.putIfAbsent(id, index);
        }
        positions.put(index, position);
    }

    /**
     * Reads the attachments and replaces each item that gets some by the same item with them
     * ({@link ImportItem#withAttachments}); adds to {@code warnings} and {@code lost} what is left out.
     *
     * @param items the imported items, in file order; changed in place
     * @throws HeapCheck.Refused        if the app has too little memory for an attachment; nothing decoded is left
     *                                  unwiped
     * @throws IllegalArgumentException if the file cannot be read again or its list of attachments is cut off
     */
    void read(List<ImportItem> items, List<Notice> warnings, NotImported.Counter lost) {
        Reading reading = new Reading(items, warnings);
        boolean done = false;
        try (InputStream in = source.open()) {
            ExportJsonStream.attachments(in, reading);
            for (Map.Entry<Integer, List<ImportItem.Attachment>> entry : reading.found.entrySet()) {
                if (entry.getValue().isEmpty()) {
                    continue;
                }
                int index = entry.getKey();
                ImportItem with = items.get(index).withAttachments(entry.getValue());
                try {
                    with.check();
                    items.set(index, with); // the new item owns everything now
                } catch (IllegalArgumentException e) {
                    // only the byte limit of an entry is left to break: its references do not fit
                    entry.getValue().forEach(a -> Arrays.fill(a.content(), (byte) 0));
                    for (int i = 0; i < entry.getValue().size(); i++) {
                        reading.leftOut(index, "beyond");
                    }
                }
            }
            reading.lostOf.values().forEach(lost::addAll);
            if (reading.orphans > 0) {
                warnings.add(Notice.of(Code.ATTACHMENTS_WITHOUT_ITEM, reading.orphans + " attachment(s) of no item in"
                        + " the file not imported", Map.of("count", reading.orphans)));
            }
            done = true;
        } catch (IOException e) {
            throw unreadable(e);
        } finally {
            if (reading.scratch != null) {
                Arrays.fill(reading.scratch, (byte) 0);
            }
            if (!done) {
                reading.found.values().forEach(list -> list.forEach(a -> Arrays.fill(a.content(), (byte) 0)));
            }
        }
    }

    /** The age stream failed (damaged, truncated) or the list ends early: the import stops, nothing is written. */
    static IllegalArgumentException unreadable(IOException e) {
        if (e.getCause() instanceof app.hatchlock.age.AgeException age) {
            return new app.hatchlock.message.InvalidInputException(Code.AGE_DAMAGED, age.getMessage(), Map.of(), e);
        }
        return new app.hatchlock.message.InvalidInputException(Code.JSON_INVALID, "The attachments of the file cannot"
                + " be read", Map.of("problem", "unreadable"), e);
    }

    /** The decisions of one pass over the attachments. */
    private final class Reading implements ExportJsonStream.Visitor {
        private final List<ImportItem> items;
        private final List<Notice> warnings;
        final Map<Integer, List<ImportItem.Attachment>> found = new LinkedHashMap<>();
        final Map<Integer, Set<What>> lostOf = new LinkedHashMap<>();
        private final Map<Integer, Set<String>> names = new HashMap<>();
        /** Attachments of an item a preview checked (and did not keep). */
        private final Map<Integer, Integer> checked = new HashMap<>();
        private long bytes;
        int orphans;
        private int count;
        /** The buffer a preview checks every attachment in. */
        byte[] scratch;
        /** The item and name of the attachment being decoded; or that it was decided (left out) already. */
        private Integer pending;
        private String pendingName;
        private boolean decided;

        Reading(List<ImportItem> items, List<Notice> warnings) {
            this.items = items;
            this.warnings = warnings;
        }

        /** The index of an imported item of this id; null if there is none. */
        private Integer importedIndex(String id) {
            return id == null ? null : itemById.get(id);
        }

        private boolean skippedDuplicate(int index) {
            return duplicates != null && duplicates.matches(items.get(index).draft());
        }

        @Override
        public byte[] target(ExportJsonStream.Meta meta) {
            Integer index = importedIndex(meta.item);
            if (index == null || skippedDuplicate(index)) {
                return null; // attachment() decides
            }
            List<ImportItem.Attachment> list = found.computeIfAbsent(index, k -> new ArrayList<>());
            String problem;
            if (list.size() + checked.getOrDefault(index, 0) >= ImportItem.MAX_ATTACHMENTS) {
                problem = "beyond";
            } else if (meta.size > ImportItem.MAX_ATTACHMENT_BYTES) {
                problem = "tooLarge";
            } else if (bytes + meta.size > room) {
                problem = "vaultFull";
            } else {
                String name = ImportItem.attachmentName(meta.name);
                if (names.computeIfAbsent(index, k -> new HashSet<>()).add(name)) {
                    pending = index;
                    pendingName = name;
                    if (keep) {
                        HeapCheck.require(meta.size);
                        return new byte[(int) meta.size];
                    }
                    if (scratch == null) {
                        scratch = new byte[(int) ImportItem.MAX_ATTACHMENT_BYTES];
                    }
                    return scratch;
                }
                problem = "damaged"; // the vault never has two of one name in an entry
            }
            leftOut(index, problem);
            decided = true;
            return null;
        }

        @Override
        public void attachment(ExportJsonStream.Meta meta, byte[] target, boolean decoded) {
            if (++count % BitwardenJson.BUDGET_INTERVAL == 0) {
                HeapCheck.require(0);
            }
            Integer index = pending;
            String name = pendingName;
            boolean wasDecided = decided;
            pending = null;
            pendingName = null;
            decided = false;
            if (wasDecided) {
                return;
            }
            if (index == null) {
                Integer known = importedIndex(meta.item);
                if (known == null) {
                    if (meta.item == null || !seen.contains(meta.item)) {
                        orphans++;
                    } // else: the item itself is left out and named
                } else if (!skippedDuplicate(known)) {
                    leftOut(known, "damaged"); // not readable as an attachment (a field missing, data first, …)
                }
                return;
            }
            int length = (int) meta.size;
            boolean ok = decoded && target != null
                    && MessageDigest.isEqual(BitwardenJsonExport.sha512(target, length), meta.sha512);
            if (!ok) {
                if (target != null) {
                    Arrays.fill(target, 0, Math.min(length, target.length), (byte) 0);
                }
                names.get(index).remove(name);
                leftOut(index, "damaged");
                return;
            }
            bytes += length;
            if (keep) {
                found.get(index).add(new ImportItem.Attachment(name, target));
            } else {
                Arrays.fill(target, 0, length, (byte) 0);
                checked.merge(index, 1, Integer::sum);
            }
        }

        void leftOut(int index, String problem) {
            String text = switch (problem) {
                case "beyond" -> "an attachment beyond the " + ImportItem.MAX_ATTACHMENTS + " an entry may have not imported";
                case "tooLarge" -> "an attachment larger than 1 MiB not imported";
                case "vaultFull" -> "an attachment beyond the 32 MiB a vault may hold not imported";
                default -> "an attachment whose content does not match its size or SHA-512 not imported";
            };
            String title = items.get(index).draft().site();
            int position = positions.getOrDefault(index, index + 1);
            Map<String, Object> data = new LinkedHashMap<>(BitwardenJson.whereData(position, title));
            data.put("problem", problem);
            warnings.add(Notice.of(Code.ITEM_ATTACHMENT_LEFT_OUT, BitwardenJson.where(position, title) + ": " + text, data));
            lostOf.computeIfAbsent(index, k -> new LinkedHashSet<>()).add(what(problem));
        }
    }

    private static What what(String problem) {
        return switch (problem) {
            case "beyond" -> OnePasswordJson.ATTACHMENT_BEYOND;
            case "tooLarge" -> OnePasswordJson.ATTACHMENT_TOO_LARGE;
            case "vaultFull" -> OnePasswordJson.ATTACHMENT_VAULT_FULL;
            default -> DAMAGED;
        };
    }
}
