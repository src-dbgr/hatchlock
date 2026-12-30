package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.sync.Envelope;
import app.hatchlock.sync.ExchangeFolder;
import app.hatchlock.sync.HighWater;
import app.hatchlock.sync.LocalMerge;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;
import java.util.List;
import java.util.UUID;
import java.util.stream.Stream;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * This device's snapshot (concept folder-sync 3.4 step 4, 3.5): what is made is what the others accept, no number is
 * handed out twice, and a vault file that is not what this instance wrote is not passed on.
 */
class SnapshotTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final SqliteVault.SnapshotSteps NOTHING = new SqliteVault.SnapshotSteps() {
    };

    @TempDir
    Path dir;
    private Path file;
    private Path config;
    private Path exchange;

    private static Secret master() {
        return Secret.fromPassphrase("a long master passphrase".toCharArray());
    }

    private static EntryDraft draft(String site, String notes) {
        return new EntryDraft(site, "", "user", notes);
    }

    private static SqliteVault open(Path file) throws Exception {
        SqliteVault vault = SqliteVault.open(file, new FastTestKdf(), RANDOM);
        vault.unlockVault(master());
        return vault;
    }

    /** A vault with two entries and a sync id that syncs through a folder. */
    @BeforeEach
    void syncedVault() throws Exception {
        exchange = Files.createDirectories(dir.resolve("cloud").resolve("exchange"));
        file = dir.resolve("vault.db");
        try (SqliteVault vault = SqliteVault.open(file, new FastTestKdf(), RANDOM)) {
            TestVaults.create(vault, master());
            vault.add(draft("a.example", "one"), PasswordPolicy.DEFAULT);
        }
        Path copy = dir.resolve("vault (conflicted copy 2026-12-24).db");
        Files.copy(file, copy);
        try (SqliteVault vault = open(copy)) {
            vault.add(draft("b.example", "there"), PasswordPolicy.DEFAULT);
        }
        try (SqliteVault vault = open(file)) {
            vault.mergeCopy(copy);
            vault.setUpSync(dir.resolve("cloud"), "exchange", "Mac");
        }
        try (VaultLock lock = VaultLock.acquire(file)) {
            config = lock.syncConfig();
        }
    }

    /** After every test: no copy of the vault is left on this computer. */
    @AfterEach
    void nothingTemporaryIsLeft() throws Exception {
        assertEquals(List.of(), temporaries());
    }

    private List<String> temporaries() throws Exception {
        String key = config.getFileName().toString().replace(".json", "");
        try (Stream<Path> files = Files.list(config.resolveSibling("tmp"))) {
            return files.map(f -> f.getFileName().toString()).filter(name -> name.contains(key)).toList();
        }
    }

    /** Publishes it and reads it back as another device of the epoch does; the payload is the caller's to delete. */
    private ExchangeFolder.Pulled publish(SqliteVault vault, SqliteVault.SnapshotFile snapshot) throws Exception {
        try (ExchangeFolder folder = ExchangeFolder.open(exchange)) {
            folder.publish(snapshot.device(), snapshot.file());
            Path local = Files.createDirectories(dir.resolve("other device"));
            return folder.read(snapshot.device() + ".hlsync", snapshot.epoch(), vault.snapshotKeyForTest(), local, h -> false);
        }
    }

    private static HighWater highWater(Path config) throws Exception {
        return HighWater.parse(Files.readString(
                config.resolveSibling(config.getFileName().toString().replace(".json", ".hw"))));
    }

    private void change(String sql) throws Exception {
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:" + file);
             Statement statement = connection.createStatement()) {
            assertEquals(1, statement.executeUpdate(sql));
        }
    }

    @Test
    void theOthersAcceptItAndItHoldsTheWholeVault() throws Exception {
        try (SqliteVault vault = open(file)) {
            SqliteVault.SnapshotFile snapshot = vault.makeSnapshot();
            ExchangeFolder.Pulled pulled = publish(vault, snapshot);
            assertEquals(ExchangeFolder.Status.VERIFIED, pulled.status(), pulled.reason());
            assertEquals(1, pulled.header().seq());
            assertEquals(snapshot.device(), pulled.header().devHex());

            VaultRepository payload = new VaultRepository(pulled.payload(), true);
            assertArrayEquals(java.security.MessageDigest.getInstance("SHA-256").digest(payload.manifestRecord().orElseThrow()),
                    pulled.header().ident());
            VaultRepository.Metadata metadata = payload.loadMetadata().orElseThrow();
            assertTrue(pulled.header().unlock().matches(metadata.tokenSalt(), metadata.kdf().memoryKiB(),
                    metadata.kdf().iterations(), metadata.kdf().parallelism(), metadata.slots().stream()
                            .map(s -> new Envelope.UnlockSlot(s.id(), s.kind(), s.params(), s.wrapped())).toList()));
            assertEquals(1, pulled.header().unlock().slots().size(), "the master, not the recovery code");
            try (SqliteVault other = open(pulled.payload())) {
                assertEquals(2, other.entries().size());
                assertEquals(snapshot.device(), other.liveStateForTest().publisher());
                assertEquals(1, other.liveStateForTest().sequence());
            }
        }
    }

    @Test
    void theNumbersRiseAlsoAfterAFailureAndAnUnlock() throws Exception {
        try (SqliteVault vault = open(file)) {
            assertEquals(1, deleted(vault.makeSnapshot()).sequence());
            assertEquals(1, highWater(config).sequence());
            for (SqliteVault.SnapshotSteps failure : List.of(new SqliteVault.SnapshotSteps() {
                @Override
                public void beforeCopy(Path payload) throws Exception {
                    Files.createFile(payload);
                }
            }, new SqliteVault.SnapshotSteps() {
                @Override
                public void beforeEnvelope(Path file) throws Exception {
                    Files.createFile(file);
                }
            })) {
                assertThrows(RuntimeException.class, () -> vault.makeSnapshot(Envelope.MAX_PAYLOAD, failure));
                assertEquals(List.of(), temporaries());
                assertEquals(1, highWater(config).sequence(), "not recorded as published");
            }
            assertEquals(4, deleted(vault.makeSnapshot()).sequence());
        }
        try (SqliteVault vault = open(file)) {
            assertEquals(5, deleted(vault.makeSnapshot()).sequence());
        }
    }

    private static SqliteVault.SnapshotFile deleted(SqliteVault.SnapshotFile snapshot) throws Exception {
        Files.delete(snapshot.file());
        return snapshot;
    }

    @Test
    void aSnapshotThatCannotBeRecordedIsNotHandedOut() throws Exception {
        Path high = config.resolveSibling(config.getFileName().toString().replace(".json", ".hw"));
        try (SqliteVault vault = open(file)) {
            assertThrows(VaultStorageException.class, () -> vault.makeSnapshot(Envelope.MAX_PAYLOAD,
                    new SqliteVault.SnapshotSteps() {
                        @Override
                        public void beforeEnvelope(Path file) throws Exception {
                            Files.delete(high);
                            Files.createDirectories(high.resolve("in the way"));
                        }
                    }));
            assertEquals(List.of(), temporaries());
            Files.delete(high.resolve("in the way"));
            Files.delete(high);
            assertEquals(2, deleted(vault.makeSnapshot()).sequence());
        }
    }

    @Test
    void aRenewedDeviceStartsItsOwnNumbers() throws Exception {
        String first;
        try (SqliteVault vault = open(file)) {
            first = deleted(vault.makeSnapshot()).device();
        }
        Files.delete(config.resolveSibling(config.getFileName().toString().replace(".json", ".hw")));
        try (SqliteVault vault = open(file)) {
            assertThrows(IllegalStateException.class, vault::makeSnapshot, "not in the registry");
            vault.registerDevice(java.util.Set.of());
            SqliteVault.SnapshotFile renewed = vault.makeSnapshot();
            assertNotEquals(first, renewed.device());
            assertEquals(1, renewed.sequence());
            assertEquals(ExchangeFolder.Status.VERIFIED, publish(vault, renewed).status());
        }
    }

    /** The block lists the slots by id, whatever the order in the vault: the others refuse any other order. */
    @Test
    void theSlotsOfTheUnlockBlockAreSorted() throws Exception {
        try (SqliteVault vault = open(file)) {
            List<Slot> passkeys = new java.util.ArrayList<>();
            for (int i = 0; i < 5; i++) {
                passkeys.add(vault.slotForTest(SlotKind.PASSKEY, new SlotParams.Passkey(new byte[] {(byte) i}, new byte[32]).encode()));
            }
            passkeys.sort((a, b) -> b.idHex().compareTo(a.idHex()));
            vault.changeSlotsForTest(List.of(), passkeys);
            ExchangeFolder.Pulled pulled = publish(vault, vault.makeSnapshot());
            assertEquals(ExchangeFolder.Status.VERIFIED, pulled.status(), pulled.reason());
            assertEquals(6, pulled.header().unlock().slots().size());
        }
    }

    /** Two computers take turns on one vault file: each goes on from its own last number. */
    @Test
    void anotherDevicesTurnRepeatsNoNumber() throws Exception {
        String first;
        try (SqliteVault vault = open(file)) {
            first = deleted(vault.makeSnapshot()).device();
        }
        Path there = Files.createDirectory(dir.resolve("there")).resolve("vault.db");
        Files.copy(file, there);
        try (SqliteVault vault = open(there)) {
            vault.setUpSync(dir.resolve("cloud"), "exchange", "Mac");
            SqliteVault.SnapshotFile other = deleted(vault.makeSnapshot());
            assertNotEquals(first, other.device());
            assertEquals(1, other.sequence());
        }
        Files.copy(there, file, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        try (SqliteVault vault = open(file)) {
            SqliteVault.SnapshotFile again = deleted(vault.makeSnapshot());
            assertEquals(first, again.device());
            assertEquals(2, again.sequence());
        }
    }

    @Test
    void aVaultFileThatIsNotWhatWasWrittenIsNotPassedOn() throws Exception {
        for (String sql : List.of(
                "UPDATE entries SET record = zeroblob(length(record)) WHERE id = (SELECT min(id) FROM entries)",
                "UPDATE slots SET wrapped = zeroblob(161) WHERE kind = 1",
                "UPDATE vault SET kdf_iterations = kdf_iterations + 1",
                "DELETE FROM entries WHERE id = (SELECT min(id) FROM entries)",
                "UPDATE vault SET manifest_record = zeroblob(length(manifest_record))",
                "an older file of the same vault")) {
            byte[] good = Files.readAllBytes(file);
            byte[] goodConfig = Files.readAllBytes(config);
            Path high = config.resolveSibling(config.getFileName().toString().replace(".json", ".hw"));
            byte[] goodHigh = Files.readAllBytes(high);
            try (SqliteVault vault = open(file)) {
                assertThrows(VaultCorruptedException.class, () -> vault.makeSnapshot(Envelope.MAX_PAYLOAD,
                        new SqliteVault.SnapshotSteps() {
                            @Override
                            public void beforeCopy(Path payload) throws Exception {
                                if (sql.startsWith("an older")) {
                                    Files.write(file, good); // valid in itself, but not what this instance wrote
                                } else {
                                    change(sql);
                                }
                            }
                        }), sql);
                assertEquals(List.of(), temporaries());
            }
            assertEquals(0, highWater(config).sequence());
            Files.write(file, good);
            Files.write(config, goodConfig);
            Files.write(high, goodHigh);
        }
    }

    /** What the heap check asks for covers what is allocated: the app never frees any of it. */
    @Test
    void itAllocatesLessThanItAsksFor() throws Exception {
        try (SqliteVault vault = open(file)) {
            for (int i = 0; i < 300; i++) {
                vault.add(draft("site-" + i + ".example", "n".repeat(i * 10)), PasswordPolicy.DEFAULT);
            }
            deleted(vault.makeSnapshot()); // classes and native libraries are loaded
            requireAllocationAsAskedFor(vault);
            for (Entry entry : vault.entries()) {
                vault.rewriteEntryForTest(entry.id(), v2 -> v2.withExt(longVector(v2.rev())));
            }
            requireAllocationAsAskedFor(vault);
            List<ImportItem> many = new java.util.ArrayList<>();
            for (int i = 0; i < 2_000; i++) {
                many.add(new ImportItem(draft("import-" + i + ".example", ""), ("stored " + i).toCharArray()));
            }
            vault.importAll(many);
            requireAllocationAsAskedFor(vault);
            vault.mergeSnapshots(List.of()); // now every entry has a vector
            requireAllocationAsAskedFor(vault);
        }
    }

    /** An {@code ext} with the longest vector, of 32 devices. */
    static JsonValue.Obj longVector(long rev) {
        String vv = java.util.stream.IntStream.range(0, 32).mapToObj(n -> String.format("\"%08x\":%d", n, 1_000_000 + n))
                .collect(java.util.stream.Collectors.joining(","));
        return JsonValue.parse(("{\"sync\":{\"vv\":{" + vv + "},\"base\":[\"0123456789abcdef\"],\"rev\":" + rev + "}}")
                .getBytes(java.nio.charset.StandardCharsets.UTF_8), 8);
    }

    private void requireAllocationAsAskedFor(SqliteVault vault) throws Exception {
        VaultRepository.Records records = new VaultRepository(file, true).records();
        long before = HostIndexMemoryTest.allocated();
        SqliteVault.SnapshotFile snapshot = vault.makeSnapshot();
        long allocated = HostIndexMemoryTest.allocated() - before;
        deleted(snapshot);
        long asked = SqliteVault.snapshotCost(records.count(), records.bytes());
        System.out.printf("snapshot of %d records, %d KiB: %d KiB allocated, %d KiB asked for%n", records.count(),
                records.bytes() / 1024, allocated / 1024, asked / 1024);
        assertTrue(allocated < asked, allocated + " of " + asked);
    }

    @Test
    void aSnapshotAboveTheCapIsToldApart() throws Exception {
        try (SqliteVault vault = open(file)) {
            assertThrows(ExchangeFolder.TooLargeException.class, () -> vault.makeSnapshot(1000, NOTHING));
        }
    }

    @Test
    void whatIsRefusedWritesNothing() throws Exception {
        try (SqliteVault vault = open(file)) {
            HeapCheck.setForTest(() -> 90, () -> 100);
            try {
                String before = NewerFormats.sha256(file);
                assertThrows(HeapCheck.Refused.class, vault::makeSnapshot);
                assertEquals(before, NewerFormats.sha256(file));
            } finally {
                HeapCheck.resetForTest();
            }
            // a re-key that no merge has recorded in the epoch chain
            vault.allowRekeyWhileSyncingForTest();
            RekeyTest.rekey(vault, "a long master passphrase", RekeyTest.NEW, null, null, false);
        }
        try (SqliteVault vault = SqliteVault.open(file, new FastTestKdf(), RANDOM)) {
            assertThrows(RuntimeException.class, vault::makeSnapshot, "locked");
            vault.unlockVault(RekeyTest.master(RekeyTest.NEW));
            String before = NewerFormats.sha256(file);
            assertThrows(IllegalStateException.class, vault::makeSnapshot);
            assertEquals(before, NewerFormats.sha256(file));
        }
        Path alone = dir.resolve("alone.db");
        try (SqliteVault vault = SqliteVault.open(alone, new FastTestKdf(), RANDOM)) {
            TestVaults.create(vault, master());
            String before = NewerFormats.sha256(alone);
            assertThrows(IllegalStateException.class, vault::makeSnapshot);
            assertEquals(before, NewerFormats.sha256(alone));
        }
    }

    @Test
    void leftoversOfAKilledRunGoAndAMergeLeavesASnapshotAlone() throws Exception {
        String key = config.getFileName().toString().replace(".json", "");
        Path folder = config.resolveSibling("tmp");
        for (String suffix : List.of(".tmp", ".tmp-journal", ".hlsync")) {
            Files.createFile(folder.resolve(".snapshot-" + key + "-" + UUID.randomUUID() + suffix));
        }
        try (SqliteVault vault = open(file)) {
            SqliteVault.SnapshotFile snapshot = vault.makeSnapshot();
            assertEquals(List.of(snapshot.file().getFileName().toString()), temporaries());
            vault.mergeCopy(dir.resolve("vault (conflicted copy 2026-12-24).db"));
            assertTrue(Files.exists(snapshot.file()));
            Files.delete(snapshot.file());
        }
    }

    // ------------------------------------------------------------------ the publisher block

    private static final String SYNC = "{\"other\":1,\"sync\":{\"vault\":\"" + "ab".repeat(32)
            + "\",\"epoch\":{\"chain\":[\"00000000000000aa\",\"00000000000000bb\"]},\"devices\":{\"3f9c01ab\":"
            + "{\"removed\":\"2026-12-15T08:00:00Z\"},\"a07e55d2\":{\"label\":\"iMac\",\"labelAt\":\"2026-12-14T09:20:00Z\",\"added\":\"2026-12-14T09:20:00Z\"}},\"removedSlots\":[],\"lww\":{},\"merge\":{},\"forgot\":null,"
            + "\"pub\":{\"dev\":\"a07e55d2\",\"epoch\":\"EPOCH\",\"seq\":9,"
            + "\"seen\":{\"77c0de11\":{\"seq\":3,\"ident\":\"00000000000000cc\"}}}}}";

    private static String published(String pubEpoch, String epoch, String device) {
        return new String(LocalMerge.published(JsonValue.parse(SYNC.replace("EPOCH", pubEpoch).getBytes(UTF_8), 32),
                epoch, device, 1, "2026-12-29T20:00:00Z").canonical(), UTF_8);
    }

    @Test
    void whatWasSeenOfTheOthersStaysWithinAnEpoch() {
        String same = published("00000000000000bb", "00000000000000bb", "a07e55d2");
        assertTrue(same.startsWith("{\"other\":1,"), same);
        assertTrue(same.endsWith("\"pub\":{\"dev\":\"a07e55d2\",\"epoch\":\"00000000000000bb\",\"seq\":1,"
                + "\"at\":\"2026-12-29T20:00:00Z\",\"seen\":{\"77c0de11\":{\"seq\":3,\"ident\":\"00000000000000cc\"}}}}}"), same);
        String next = published("00000000000000aa", "00000000000000bb", "a07e55d2");
        assertTrue(next.endsWith("\"seen\":{}}}}"), next);
    }

    @Test
    void aRemovedDeviceAndAnUnrecordedEpochAreNotPublished() {
        assertThrows(IllegalStateException.class, () -> published("00000000000000bb", "00000000000000bb", "3f9c01ab"));
        assertThrows(IllegalStateException.class, () -> published("00000000000000bb", "00000000000000aa", "a07e55d2"));
        assertThrows(IllegalStateException.class, () -> published("00000000000000bb", "00000000000000bb", "77c0de11"));
    }
}
