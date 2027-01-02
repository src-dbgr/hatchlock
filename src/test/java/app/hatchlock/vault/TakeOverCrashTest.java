package app.hatchlock.vault;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.PasswordPolicy;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import static app.hatchlock.vault.SyncedDevices.RANDOM;
import static app.hatchlock.vault.SyncedDevices.draft;
import static app.hatchlock.vault.SyncedDevices.edit;
import static app.hatchlock.vault.SyncedDevices.id;
import static app.hatchlock.vault.SyncedDevices.notes;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * A take-over killed in another process at every step: before the commit the vault is the former one, byte for byte, and the
 * take-over can be repeated; after it, the new one. Nothing is lost either way, and both computers agree in the end.
 */
class TakeOverCrashTest extends HeldSlots {

    @ParameterizedTest
    @ValueSource(strings = {"renewed", "rows", "verified", "committed", "done"})
    void killed(String step) throws Exception {
        UUID big = mac.add(draft("big.example", ""), PasswordPolicy.DEFAULT).id();
        byte[] content = new byte[1 << 20];
        RANDOM.nextBytes(content);
        for (int i = 0; i < 4; i++) { // more than SQLite's default page cache
            mac.attach(big, i + ".bin", content);
        }
        everywhere();
        edit(pc, "a.example", "by pc");
        UUID added = pc.add(draft("new.example", ""), PasswordPolicy.DEFAULT).id();
        pc.attach(added, "new.bin", content);
        String password = password(added);
        String slots = pc.slotsForTest().toString();
        mac.allowRekeyWhileSyncingForTest();
        RekeyTest.rekey(mac, "a long master passphrase", RekeyTest.NEW, null, null, false);
        devices.publish(mac);
        if (step.equals("renewed")) { // a file of an unknown epoch under the pc's id
            Path own = devices.exchange().resolve(SyncedDevices.device(pc) + ".hlsync");
            Files.write(devices.exchange().resolve("zz.hlsync"), TestVaults.unknown(Files.readAllBytes(own), 1, 0));
        }
        pc.close();
        byte[] before = Files.readAllBytes(devices.file("pc"));

        kill(step);

        boolean committed = step.equals("committed") || step.equals("done");
        if (!committed) {
            assertArrayEquals(before, Files.readAllBytes(devices.file("pc")), "nothing reaches the file before the commit");
        }
        pc = SqliteVault.open(devices.file("pc"), new FastTestKdf(), RANDOM);
        try (Secret former = SyncedDevices.master(); Secret fresh = RekeyTest.master(RekeyTest.NEW)) {
            assertThrows(WrongMasterException.class, () -> pc.unlockVault(committed ? former : fresh));
            pc.unlockVault(committed ? fresh : former);
            if (!committed) {
                assertEquals(slots, pc.slotsForTest().toString());
                assertEquals("[by pc]", notes(pc, "a.example"));
                SyncCatchUp.take(pc, SyncCatchUp.preview(pc, null, fresh, null, null).shown(), fresh, null, null);
            }
        }
        assertEquals(mac.slotsForTest(), pc.slotsForTest());
        assertEquals("[by pc, one]", notes(pc, "a.example"));
        assertEquals(password, password(added));
        assertArrayEquals(content, pc.attachment(added, pc.attachments(added).getFirst().id()));
        pc.deleteTemporaryFiles(); // as the app does when it opens a vault
        Path config = pc.syncConfigForTest();
        try (var left = Files.list(config.resolveSibling("tmp").resolve("catch-up-" + config.getFileName().toString().replace(".json", "")))) {
            assertEquals(0, left.count());
        }
        edit(pc, "new.example", "later");
        Files.deleteIfExists(devices.exchange().resolve("zz.hlsync"));
        SyncTakeOverTest.sync(pc, mac, pc, mac, pc);
        assertEquals(mac.logicalEntriesForTest(), pc.logicalEntriesForTest());
        assertEquals("[later]", notes(mac, "new.example"));
        assertArrayEquals(content, mac.attachment(added, mac.attachments(added).getFirst().id()));
        assertEquals(id(mac, "big.example"), big);
    }

    private String password(UUID id) {
        try (var password = pc.password(id)) {
            return new String(password.characters());
        }
    }

    private void kill(String step) throws Exception {
        Process process = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-Duser.home=" + System.getProperty("user.home"), "-cp", System.getProperty("java.class.path"),
                TakeOverChild.class.getName(), devices.file("pc").toString(), step)
                .redirectError(ProcessBuilder.Redirect.INHERIT).start();
        try {
            assertEquals(step, new BufferedReader(new InputStreamReader(process.getInputStream(), UTF_8)).readLine());
        } finally {
            process.destroyForcibly();
            process.waitFor(30, TimeUnit.SECONDS);
        }
    }
}
