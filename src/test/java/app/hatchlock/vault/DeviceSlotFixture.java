package app.hatchlock.vault;

import app.hatchlock.crypto.Secret;
import app.hatchlock.password.PasswordPolicy;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.HexFormat;

import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * The fixture of phase J of docs/concepts/device-slot.md (section 17): a vault with an entry, its master and
 * recovery slot and three device slots as native apps (or a buggy writer) could have written them, each wrapping the
 * vault's real data key under the slot key of a random device key:
 * <ol>
 *   <li>{@link #PASSCODE}: macOS, {@code protection: "passcode"}, {@code model: "Mac"}, {@code construction:
 *       "se-hybrid-1"};</li>
 *   <li>{@link #ODD}: iOS, {@code protection: "face-and-voice"} (a value this version does not know), an unknown meta
 *       key with a nested value;</li>
 *   <li>{@link #WRONG_TYPES}: iOS, {@code protection: 7}, {@code model} a string of 500 characters,
 *       {@code construction: ["se-hybrid-1"]}: values of the wrong type and a model longer than writers may write.</li>
 * </ol>
 * For tests outside this package too (the API and command line tests).
 */
public final class DeviceSlotFixture {

    public static final String MASTER = "a long master passphrase";
    public static final String PASSCODE = "0101010101010101" + "0101010101010101";
    public static final String ODD = "0202020202020202" + "0202020202020202";
    public static final String WRONG_TYPES = "0303030303030303" + "0303030303030303";
    /** The 500-character model of {@link #WRONG_TYPES}. */
    public static final String LONG_MODEL = "M".repeat(500);

    private DeviceSlotFixture() {
    }

    /** Creates the vault at {@code file} (it must not exist); it is closed afterwards. */
    public static void create(Path file, app.hatchlock.crypto.KeyDerivationFunction kdf) {
        SecureRandom random = new SecureRandom();
        try (SqliteVault vault = new SqliteVault(file, kdf, random); Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            TestVaults.create(vault, master);
            vault.add(new EntryDraft("a.example", "", "", ""), PasswordPolicy.DEFAULT);
            addDevice(vault, PASSCODE, SlotParams.Device.MACOS, """
                    {"label":"Work Mac","created":"2026-12-01T09:00:00Z","protection":"passcode","model":"Mac",\
                    "construction":"se-hybrid-1"}""", random);
            addDevice(vault, ODD, SlotParams.Device.IOS, """
                    {"label":"iPhone, 2 Dec 2026","created":"2026-12-02T09:00:00Z","protection":"face-and-voice",\
                    "model":"iPhone","construction":"se-hybrid-1","later":{"a":[1,2,{"b":null}]}}""", random);
            addDevice(vault, WRONG_TYPES, SlotParams.Device.IOS, "{\"label\":\"\",\"protection\":7,\"model\":\""
                    + LONG_MODEL + "\",\"construction\":[\"se-hybrid-1\"]}", random);
        }
    }

    private static void addDevice(SqliteVault vault, String idHex, int platform, String meta, SecureRandom random) {
        byte[] id = HexFormat.of().parseHex(idHex);
        byte[] params = new SlotParams.Device(platform).encode();
        byte[] deviceKey = new byte[SlotKeys.DEVICE_KEY_LENGTH];
        random.nextBytes(deviceKey);
        byte[] wrapped;
        try (Secret sk = SlotKeys.device(id, deviceKey); Secret dk = Secret.wrap(vault.dataKeyForTest())) {
            wrapped = RecordCipher.seal(sk, Slot.aad(SlotKind.DEVICE, id, params), dk.bytes(), random);
        }
        vault.addSlotWithMetaForTest(id, SlotKind.DEVICE, params, wrapped, meta.getBytes(UTF_8));
    }
}
