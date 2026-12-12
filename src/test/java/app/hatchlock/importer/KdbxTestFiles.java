package app.hatchlock.importer;

import static app.hatchlock.importer.KdbxFixtures.entry;
import static app.hatchlock.importer.KdbxFixtures.group;
import static app.hatchlock.importer.KdbxFixtures.xml;

/** KeePass databases of {@link KdbxFixtures} for the tests of other packages (the web API, the command line). */
public final class KdbxTestFiles {

    private KdbxTestFiles() {
    }

    /**
     * A database with two logins (one in the group "Work", one with an attachment) and one entry in the recycle bin,
     * opened with {@code password} and {@code keyFile} (either may be null).
     *
     * @param aesRounds the rounds of its AES-KDF; {@code skipKdf}: the file is written without running them (it then
     *                  never opens: for a test that cancels the key derivation)
     */
    public static byte[] database(String password, byte[] keyFile, long aesRounds, boolean skipKdf) {
        KdbxFixtures.Builder builder = KdbxFixtures.builder().kdf(KdbxFixtures.AES_KDF).password(password)
                .keyFile(keyFile).binary("kdbx attachment".getBytes(java.nio.charset.StandardCharsets.UTF_8))
                .xml(xml("<RecycleBinUUID>" + KdbxFixtures.uuid(9) + "</RecycleBinUUID>",
                        entry("<Binary><Key>a.txt</Key><Value Ref=\"0\"/></Binary>", "Title", "KeePass mail",
                                "UserName", "kp@example.com", "*Password", "kdbx-password", "URL",
                                "https://mail.example.com")
                                + group(2, "Work", entry("", "Title", "KeePass work", "*Password", "w"))
                                + group(9, "Recycle Bin", entry("", "Title", "Gone", "*Password", "x"))));
        builder.rounds = aesRounds;
        builder.skipTransform = skipKdf;
        return builder.build();
    }

    /**
     * A database whose Argon2d takes about {@code mib} MiB × {@code passes} of work in the reader; written without
     * running it (it never opens: for tests that cancel the key derivation).
     */
    public static byte[] slowArgon2(long mib, long passes) {
        KdbxFixtures.Builder builder = KdbxFixtures.builder().argon2(mib << 20, passes, 1);
        builder.skipTransform = true;
        return builder.build();
    }

    public static byte[] concat(byte[]... parts) {
        return KdbxFixtures.concat(parts);
    }
}
