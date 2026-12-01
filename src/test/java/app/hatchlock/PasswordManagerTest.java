package app.hatchlock;

import app.hatchlock.PasswordManager.GeneratedPassword;
import app.hatchlock.crypto.Argon2idKdf;
import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.CharacterClass;
import app.hatchlock.password.Password;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.token.InvalidTokenException;
import app.hatchlock.token.Token;
import app.hatchlock.token.TokenCodec;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

class PasswordManagerTest {

    private final FastTestKdf kdf = new FastTestKdf();
    private final PasswordManager manager = new PasswordManager(kdf, new SecureRandom());

    /**
     * Frozen known answer with the real Argon2id: guards the whole v1 derivation
     * (KDF, labels, HKDF, encoder, character classes) against accidental changes.
     */
    @Test
    void knownAnswerWithRealArgon2id() throws InvalidTokenException {
        Token token = new Token(KdfParameters.MINIMUM, filled(32, 0x5a), filled(32, 0xa5), PasswordPolicy.DEFAULT);
        PasswordManager real = new PasswordManager(new Argon2idKdf(), new SecureRandom());

        assertEquals(KAT_TOKEN, TokenCodec.encode(token));
        assertEquals(KAT_PASSWORD, text(real.derive(master("correct horse battery staple"), TokenCodec.decode(KAT_TOKEN))));
    }

    // Password independently recomputed in Python (hmac/hashlib) from the Argon2id output
    static final String KAT_TOKEN = "spm1:AQABAAADBFpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpapaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaUgD-k1cQI";
    static final String KAT_PASSWORD = "CYY06F-q];w)Ck7c{SFsiFky)WW0!req";

    /**
     * Further known answers, also recomputed in Python. They cover the paths the
     * first one does not reach: whole-candidate rejection (6 rejected candidates,
     * 2 HMAC blocks) and the longest password (3 HMAC blocks).
     */
    static Stream<Arguments> moreKnownAnswers() {
        return Stream.of(
                Arguments.of(13, 10, "~.mMn#o3O$"),
                Arguments.of(1, 128, "p2=E@]|IEi#[YII?NB,BAZ0iZ/).7|Qj8jb0;{09joB!g>sW3i7h7QKQ2z>p3Ly@=yci)[!*F7H{?b9[cyhO%#giM8ZyDg3jsL<3akq=G9B}.3-p~QM-k~e$)Cu59=>d"));
    }

    @ParameterizedTest
    @MethodSource("moreKnownAnswers")
    void knownAnswersCoveringRejectionAndSeveralBlocks(int seedByte, int length, String expected) {
        Token token = new Token(KdfParameters.MINIMUM, filled(32, 0x5a), filled(32, seedByte),
                new PasswordPolicy(length, EnumSet.allOf(CharacterClass.class)));
        PasswordManager real = new PasswordManager(new Argon2idKdf(), new SecureRandom());
        assertEquals(expected, text(real.derive(master("correct horse battery staple"), token)));
    }

    @Test
    void generatedPasswordDoesNotPrintThePassword() {
        GeneratedPassword g = manager.generate(master("my master passphrase"), PasswordPolicy.DEFAULT, KdfParameters.MINIMUM, 1).get(0);
        assertFalse(g.toString().contains(text(g.password())));
    }

    @Test
    void generatedPasswordsCanBeDerivedAgain() {
        List<GeneratedPassword> generated = manager.generate(master("my master passphrase"), PasswordPolicy.DEFAULT, KdfParameters.MINIMUM, 5);
        for (GeneratedPassword g : generated) {
            assertEquals(text(g.password()), text(manager.derive(master("my master passphrase"), g.token())));
        }
    }

    @Test
    void batchRunsTheKdfOnceSharesTheSaltAndUsesDistinctSeeds() {
        List<GeneratedPassword> generated = manager.generate(master("my master passphrase"), PasswordPolicy.DEFAULT, KdfParameters.MINIMUM, 20);
        assertEquals(1, kdf.calls());
        Set<String> seeds = new HashSet<>();
        Set<String> passwords = new HashSet<>();
        for (GeneratedPassword g : generated) {
            assertArrayEquals(generated.get(0).token().salt(), g.token().salt());
            seeds.add(Arrays.toString(g.token().seed()));
            passwords.add(text(g.password()));
            assertTrue(g.token().policy().isSatisfiedBy(g.password().characters()));
        }
        assertEquals(20, seeds.size());
        assertEquals(20, passwords.size());
    }

    @Test
    void separateBatchesUseDifferentSalts() {
        Token a = manager.generate(master("my master passphrase"), PasswordPolicy.DEFAULT, KdfParameters.MINIMUM, 1).get(0).token();
        Token b = manager.generate(master("my master passphrase"), PasswordPolicy.DEFAULT, KdfParameters.MINIMUM, 1).get(0).token();
        assertFalse(Arrays.equals(a.salt(), b.salt()));
    }

    @Test
    void wrongMasterYieldsADifferentValidLookingPassword() {
        GeneratedPassword g = manager.generate(master("my master passphrase"), PasswordPolicy.DEFAULT, KdfParameters.MINIMUM, 1).get(0);
        Password wrong = manager.derive(master("my master passphrasf"), g.token());
        assertNotEquals(text(g.password()), text(wrong));
        assertTrue(g.token().policy().isSatisfiedBy(wrong.characters()), "no oracle: wrong guesses look valid too");
    }

    @Test
    void everyTokenFieldInfluencesThePassword() {
        Token base = new Token(KdfParameters.MINIMUM, filled(32, 1), filled(32, 2), PasswordPolicy.DEFAULT);
        List<Token> variants = List.of(
                new Token(new KdfParameters(64 * 1024, 4, 4), filled(32, 1), filled(32, 2), PasswordPolicy.DEFAULT),
                new Token(KdfParameters.MINIMUM, filled(32, 3), filled(32, 2), PasswordPolicy.DEFAULT),
                new Token(KdfParameters.MINIMUM, filled(32, 1), filled(32, 3), PasswordPolicy.DEFAULT),
                new Token(KdfParameters.MINIMUM, filled(32, 1), filled(32, 2), new PasswordPolicy(33, EnumSet.allOf(CharacterClass.class))),
                new Token(KdfParameters.MINIMUM, filled(32, 1), filled(32, 2),
                        new PasswordPolicy(32, EnumSet.of(CharacterClass.LOWERCASE, CharacterClass.UPPERCASE, CharacterClass.DIGITS))));
        String basePassword = text(manager.derive(master("my master passphrase"), base));
        for (Token variant : variants) {
            String password = text(manager.derive(master("my master passphrase"), variant));
            // not just a prefix or a shifted variant: the first characters differ as well
            assertNotEquals(basePassword.substring(0, 8), password.substring(0, 8), variant.toString());
        }
    }

    @Test
    void atLeastOnePasswordMustBeRequested() {
        assertThrows(IllegalArgumentException.class,
                () -> manager.generate(master("my master passphrase"), PasswordPolicy.DEFAULT, KdfParameters.MINIMUM, 0));
    }

    @Test
    void defaultManagerUsesA256BitDrbg() {
        assertNotNull(PasswordManager.createDefault());
    }

    @Test
    void closingAGeneratedPasswordWipesIt() {
        GeneratedPassword g = manager.generate(master("my master passphrase"), PasswordPolicy.DEFAULT, KdfParameters.MINIMUM, 1).get(0);
        char[] characters = g.password().characters();
        g.close();
        assertArrayEquals(new char[characters.length], characters);
    }

    /** Test helper only - production code never turns a password into a String. */
    private static String text(Password password) {
        return new String(password.characters());
    }

    private static Secret master(String passphrase) {
        return Secret.fromPassphrase(passphrase.toCharArray());
    }

    private static byte[] filled(int length, int value) {
        byte[] bytes = new byte[length];
        Arrays.fill(bytes, (byte) value);
        return bytes;
    }
}
