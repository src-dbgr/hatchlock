package com.sam.key.manager;

import com.sam.key.manager.Generator.ConsoleReader;
import org.apache.commons.lang3.RandomStringUtils;
import org.apache.commons.math3.random.MersenneTwister;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.io.IOException;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static com.sam.key.manager.Generator.OBFUSCATION_ARRAY_SIZE;
import static org.junit.jupiter.api.Assertions.*;

public class GeneratorTest {

    public static final char[] UTILIZED_REFERENCE_ALPHABET = {'i', 'g', 'r', '.', 'u', '$', '&', 'G', '+', 'W', '9', 'C', 'Q', ':', 'w', 'o', 'j', 'L', 'y', 'A', 'O', 'v', 'U', 'Y', 'S', 'z', 'E', 'f', '*', '2', '=', '4', '%', 'B', 'K', 'T', 'm', '@', '!', 'h', 'V', '/', '1', 'l', 'X', '(', '_', 'J', ')', '5', 'a', 'q', 'k', '[', '?', '=', '-', 'n', 'P', 's', '3', 'Z', 'N', 'M', '#', 'R', 'p', ']', '0', '7', 'D', 'x', '8', 't', '6', 'e', 'H', ';', 'I', 'F', 'd', 'b', 'c'};
    static final int PERMUTATION_SEED = 1; // this is also the password
    static final int PIN = 12345;
    static final int NO_PWS = 10;
    static final int MIN_PW_LENGTH = 20;
    static final int MAX_PW_LENGTH = 30;
    // created with password "1" and PIN 12345 by an earlier version
    static final String KNOWN_TOKEN = "qBGMZI4xpnq7SOD+mAemA2/4syKwN8g7yiWgWk5zJRQEzaP5zKuVqHB2mCCo5diEsHzG0Z6IMYOOVQV4Gm86q0Luo/bPqD9vy1bG6g67ltWls6kJijC87RyXl7WJsZp7MCNv53UZRkOINBAAPNxNdYDvB2rAqIL61FDooLLMNiNZPGbydGmlE8xvFfa+XbisT9O/NDLLYt3sO06PNsqNwuLApcSOjQYOwYyt2sSHoLcm9q5Rodfsah0Fp7Jm5CAIUAUyS7ifE6NT6Sbpz2qFjFuUmA3ZHiu1Hb2ykiofvYsplgWgirJ6MnSwlB846/DFOS5rHgXpE971hOWwMiBm6Ay4wRjEE9tJNhOLkAlfTvLBCDmCOiShUbMbowIPVw9SSZGBEl4cJh0OyHhhTzBHPBGozEhElVDT/4pLDciPaEhu0Y2ms2zADbQz17bSwu0v+0JZjwFP3mTtfITonAgpj+aW0lgRC4AdBgndky0EFuI+JfwuM5bw4Uhzb7K3d2bT7/YZztd40z5kwQVMNrAUHyXkCG+/tkIrY+U543oH5GJ01W/N6BHqHZ+GJLJJVvjzK2cdaMZLaxlZVPyJ1Bklq3twg94RQAPZBzooJdN/tUdDaNsurAX+55eLYixwS2jsanufVc1PR6RYTsJHX9JKWOWvDZz1HnvEnvNklO0lXd6NeXh2S36ZuxaK8LJFLMk+0qK7oj2GajbVfvlVJm2XwWkasnu7/+Y1RjPeNjPsrsIXpEIJFCPZNIETzjDvG8GNIiKa3s9+zcbIc9Z1m/pcmVOpvEdI7JL3IBO+LnoNQjWKVTDNswj/gqeM6nuNOK/pD8TNIZHZCQhI9R1C9OztbSrjE4xooZ7u";
    static final String KNOWN_PW = ")sc8l[vD$jGIRZUY5(;[";
    Generator g;

    @BeforeEach
    public void reassign() {
        g = new Generator();
    }

    @Test
    void callToActionTest() {
        Generator generatorSpy = Mockito.spy(g);
        try {
            generatorSpy.callToAction(null, null, 0);
        } catch (Exception e) {
        }
        Mockito.verify(generatorSpy, Mockito.times(1)).callToAction(null, null, 0);
        Mockito.verify(generatorSpy, Mockito.times(1)).interactiveTokenGenerationHidden(null, null);

        try {
            generatorSpy.callToAction(null, null, 1);
        } catch (Exception e) {
        }
        Mockito.verify(generatorSpy, Mockito.times(1)).callToAction(null, null, 1);
        Mockito.verify(generatorSpy, Mockito.times(1)).interactiveTokenGenerationVisible(null, null);

        try {
            generatorSpy.callToAction(null, null, 2);
        } catch (Exception e) {
        }
        Mockito.verify(generatorSpy, Mockito.times(1)).callToAction(null, null, 2);
        Mockito.verify(generatorSpy, Mockito.times(1)).interactivePWGenerationHidden(null, null);

        try {
            generatorSpy.callToAction(null, null, 3);
        } catch (Exception e) {
        }
        Mockito.verify(generatorSpy, Mockito.times(1)).callToAction(null, null, 3);
        Mockito.verify(generatorSpy, Mockito.times(1)).interactivePWGenerationVisible(null, null);

        try {
            generatorSpy.callToAction(null, null, 4);
        } catch (Exception e) {
        }
        Mockito.verify(generatorSpy, Mockito.times(1)).callToAction(null, null, 4);
        Mockito.verify(generatorSpy, Mockito.times(1)).interactivePWRetrieve(true, null, null);

        try {
            generatorSpy.callToAction(null, null, 5);
        } catch (Exception e) {
        }
        Mockito.verify(generatorSpy, Mockito.times(1)).callToAction(null, null, 5);
        Mockito.verify(generatorSpy, Mockito.times(1)).interactivePWRetrieve(false, null, null);

        try {
            generatorSpy.callToAction(null, null, 6);
        } catch (Exception e) {
        }
        Mockito.verify(generatorSpy, Mockito.times(1)).callToAction(null, null, 6);
    }

    @Test
    void readOptionExceptionTest() throws IOException {
        BufferedReader br = provideBufferedReaderMock();
        assertEquals(g.readOption(br), 1);
        assertEquals(g.readOption(br), 20);
        assertEquals(g.readOption(br), 30);
        assertEquals(g.readOption(br), 10);
        Exception exception = assertThrows(RuntimeException.class, () -> g.readOption(br));
        String expectedMessage = "Input is not a valid integer:";
        String actualMessage = exception.getMessage();
        assertTrue(actualMessage.contains(expectedMessage));
    }

    @Test
    void runWithUnknownOptionTest() {
        assertDoesNotThrow(() -> g.run(new ByteArrayInputStream("6\n".getBytes()), null));
    }

    @Test
    void runWithInvalidOptionTest() {
        assertDoesNotThrow(() -> g.run(new ByteArrayInputStream("abc\n".getBytes()), null));
    }

    @Test
    void runWithoutInputTest() {
        assertDoesNotThrow(() -> g.run(new ByteArrayInputStream(new byte[0]), null));
    }

    @Test
    void runRetrieveWithoutConsoleTest() {
        // option 5 (retrieve visible) - password, token and pin are read from stdin when no console is attached
        String input = "5\n1\n" + KNOWN_TOKEN + "\n" + PIN + "\n";
        PrintStream original = System.out;
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try {
            System.setOut(new PrintStream(out));
            g.run(new ByteArrayInputStream(input.getBytes()), null);
        } finally {
            System.setOut(original);
        }
        assertTrue(out.toString().contains(KNOWN_PW));
    }

    @Test
    void filterCharactersTest() {
        int referenceAlphabetLength = g.getReferenceAlphabet().length;
        String filterChars = "abc!%";
        int filterCharLength = filterChars.length();
        Generator generator = new Generator(filterChars);
        assertEquals(referenceAlphabetLength, generator.getReferenceAlphabet().length + filterCharLength);
    }

    @Test
    void parseStringToIntArrTest() {
        String indexes = "{21,79,57,0,6,5,39,32,29,69,29,65,72,39,28,44,0,71,10,14,21,53,16,7,3,28}";
        int[] parseStringToIntArr = g.parseStringToIntArr(indexes);
        assertEquals(26, parseStringToIntArr.length);

        indexes = "{21,79,57,0,6}";
        parseStringToIntArr = g.parseStringToIntArr(indexes);
        assertEquals(5, parseStringToIntArr.length);
        assertEquals(57, parseStringToIntArr[2]);

        indexes = "21,79, 57,2,6";
        parseStringToIntArr = g.parseStringToIntArr(indexes);
        assertEquals(5, parseStringToIntArr.length);
        assertEquals(2, parseStringToIntArr[3]);
        assertEquals(6, parseStringToIntArr[4]);
    }

    @Test
    void parseStringToIntArrExceptionTest() {
        String indexes = "{21,79,57, abc,0,6}";
        Exception exception = assertThrows(NumberFormatException.class, () -> g.parseStringToIntArr(indexes));

        String expectedMessage = "For input string: \"abc\"";
        assertEquals(expectedMessage, exception.getMessage());
    }

    @Test
    void randomizeAlphabetTest() {
        char[] testAlphabet = g.referenceAlphabet;
        assertNotEquals(g.alphabet, g.referenceAlphabet);
        long seed = PERMUTATION_SEED;
        char[] randomizedAlphabet = g.randomizeAlphabet(seed, g.referenceAlphabet);
        assertNotNull(randomizedAlphabet);
        assertNotEquals(randomizedAlphabet, testAlphabet);
        List<Character> testList = new ArrayList<>();
        for (char c : testAlphabet) {
            testList.add(c);
        }
        g.shuffle(testList, new MersenneTwister(seed));
        String str = testList.toString().replaceAll(",", "");
        testAlphabet = str.substring(1, str.length() - 1).replaceAll(" ", "").toCharArray();
        assertEquals(testAlphabet.length, randomizedAlphabet.length);
        for (int i = 0; i < randomizedAlphabet.length; i++) {
            assertEquals(testAlphabet[i], randomizedAlphabet[i]);
        }
    }

    @Test
    void generateRandomNumberTest() {
        for (int i = 0; i < 100; i++) {
            int rand = g.generateRandomNumber(i, (i + 1) * 10);
            assertTrue(rand <= ((i + 1) * 10) && rand >= i);
        }
        int rand = (int) (Math.random() * 1000);
        Exception exception = assertThrows(IllegalArgumentException.class, () -> g.generateRandomNumber(rand, rand));
        String expectedMessage = "bound must be positive";
        assertEquals(expectedMessage, exception.getMessage());

    }

    @Test
    void generateIndexesTest() {
        int length = (int) (Math.random() * 100);
        long pin = (long) (Math.random() * 1_000_000);
        int[] generateIndexes = g.generateIndexes(length, pin);
        assertEquals(generateIndexes.length, length);
        g.randomizeAlphabet(pin, g.referenceAlphabet);
        generateIndexes = g.generateIndexes(length, pin);
        assertEquals(generateIndexes.length, length);
    }

    @Test
    void generatePwTest() {
        int length = (int) (Math.random() * 60);
        long pin = (long) (Math.random() * 1_000_000);
        String pwd = "test";
        String generatedPw = g.generatePw(length, pin, true, false, pwd);
        assertNotEquals(generatedPw.length(), length);
        assertTrue(generatedPw.length() >= length + Generator.MIN_PADDING_LENGTH);
        assertTrue(generatedPw.length() <= length + Generator.MAX_PADDING_LENGTH);
        char[] generatedPwCharArray = generatedPw.toCharArray();
        // check that only reference alphabet chars are considered
        pwContainsCheck(generatedPwCharArray);

        generatedPw = g.generatePw(length, pin, false, false, pwd);
        assertNotEquals(generatedPw.length(), length);
        assertTrue(generatedPw.length() >= length + Generator.MIN_PADDING_LENGTH);
        assertTrue(generatedPw.length() <= length + Generator.MAX_PADDING_LENGTH);
        char[] generatedPwCharArray2 = generatedPw.toCharArray();
        pwContainsCheck(generatedPwCharArray2);
    }

    private void pwContainsCheck(char[] generatedPw) {
        boolean contained;
        for (char c : generatedPw) {
            if (c == ' ') {
                continue;
            }
            contained = false;
            for (int j = 0; j < g.referenceAlphabet.length; j++) {
                contained = c == g.referenceAlphabet[j];
                if (contained) {
                    break;
                }
            }
            assertTrue(contained);
        }
    }

    @Test
    void padWithEmptyStringTest() {
        String emptyString = g.padWithEmtpyString();
        assertTrue(emptyString.length() >= Generator.MIN_PADDING_LENGTH);
        assertTrue(emptyString.length() <= Generator.MAX_PADDING_LENGTH);
    }

    @Test
    void generateByIndexesTest() {
        int[] indexes = {47, 41, 12, 1, 28, 57, 7, 44, 67, 43, 46, 73, 67, 51, 82, 10, 43, 53, 42, 53, 20, 73, 65, 48, 35, 65, 9, 14, 61, 38, 43, 57, 56, 30, 80, 76, 22, 56, 18, 11, 35, 16, 14, 9, 37, 16, 49, 51, 43, 30, 80, 77, 61, 40, 79, 30, 6, 37, 22, 10, 30, 3, 41, 21, 15, 69, 57, 51, 32, 45, 36, 75, 54, 68, 45, 53, 9, 59, 56, 16, 47, 3};
        String expectedPw = "S=KGe1:aC$_fC[yV$rMrYfR&gR*lmd$1xEB@(xL0g-l*P-5[$EBumJ.EWP(VEo=ZHI1[QAwNp;Ar*Tx-So";
        char[] referenceAlphabetInitial = g.getReferenceAlphabet();
        String generatePwByIndexes = g.setReferenceAlphabet(UTILIZED_REFERENCE_ALPHABET).generateByIndexes(indexes, PIN);
        assertEquals(expectedPw, generatePwByIndexes);

        generatePwByIndexes = g.generateByIndexes(indexes, PIN);
        assertEquals(expectedPw, generatePwByIndexes);

        int[] indexes2 = {4, 10, 50, 22, 5, 45, 19, 81, 73, 35, 23, 62, 2, 53, 0, 39, 11, 2, 75, 13, 73, 36, 72, 35, 70, 49, 6, 29, 52, 42, 24, 62, 57, 71, 0, 73, 26, 77, 17, 42, 29, 22, 5, 0, 70, 32, 38, 17, 15, 45, 59, 67, 20, 49, 82, 79, 82, 31, 30, 77, 28, 37, 49, 60, 73, 1, 16, 27, 73, 73, 61, 21, 74, 19, 35, 40, 13, 33, 78, 6, 42, 81};

        expectedPw = "UV](sA9#fgv6brnj0bNDfwOgt5Wz)M?614nf2u/Mz(sntQd/HATCY5y.y8EueP5hfG-qffmZk9gJDX3WM#";
        generatePwByIndexes = g.generateByIndexes(indexes2, PIN);
        assertEquals(expectedPw, generatePwByIndexes);
        g.setReferenceAlphabet(referenceAlphabetInitial);
    }

    @Test
    void interactiveIndexesGenerationHiddenTest() throws IOException {
        char[] initialAlphabetState = g.referenceAlphabet;
        assertEquals(initialAlphabetState, g.referenceAlphabet);
        BufferedReader br = provideBufferedReaderMock();
        ConsoleReader cr = provideConsoleReaderMock();
        g.interactiveTokenGenerationHidden(br, cr);
        assertNotEquals(initialAlphabetState, g.referenceAlphabet);
    }

    @Test
    void interactivePWGenerationHiddenTest() throws IOException {
        char[] initialAlphabetState = g.referenceAlphabet;
        assertEquals(initialAlphabetState, g.referenceAlphabet);
        BufferedReader br = provideBufferedReaderMock();
        ConsoleReader cr = provideConsoleReaderMock();
        g.interactivePWGenerationHidden(br, cr);
        assertNotEquals(initialAlphabetState, g.referenceAlphabet);
    }

    @Test
    void interactivePWGenerationVisibleTest() throws IOException {
        char[] initialAlphabetState = g.referenceAlphabet;
        assertEquals(initialAlphabetState, g.referenceAlphabet);
        BufferedReader br = provideBufferedReaderMock();
        ConsoleReader cr = provideConsoleReaderMock();
        g.interactivePWGenerationVisible(br, cr);
        assertNotEquals(initialAlphabetState, g.referenceAlphabet);
    }

    @Test
    void shuffleAlphabetByPinTest() {
        char[] initialAlphabetState = g.referenceAlphabet;
        g.shuffleAlphabetByPin("1234".toCharArray());
        assertNotEquals(initialAlphabetState, g.referenceAlphabet);
    }

    @Test
    void shuffleAlphabetByPinIsIdempotentTest() {
        g.shuffleAlphabetByPin("1234".toCharArray());
        char[] first = g.referenceAlphabet;
        g.shuffleAlphabetByPin("9999".toCharArray());
        g.shuffleAlphabetByPin("1234".toCharArray());
        assertArrayEquals(first, g.referenceAlphabet);
    }

    @Test
    void shuffleAlphabetByNullPinTest() {
        assertThrows(IllegalArgumentException.class, () -> g.shuffleAlphabetByPin(null));
    }

    @Test
    void interactiveGeneratorNullTest() throws IOException {
        char[] initialAlphabetState = g.referenceAlphabet;
        assertEquals(initialAlphabetState, g.referenceAlphabet);
        BufferedReader br = provideBufferedReaderLongMock();
        ConsoleReader cr = provideConsoleReaderNullMock();
        g.interactiveGenerator(false, false, br, cr);
        assertNotEquals(initialAlphabetState, g.referenceAlphabet);
    }

    @Test
    void interactiveIndexesGenerationVisibleTest() throws IOException {
        char[] initialAlphabetState = g.referenceAlphabet;
        assertEquals(initialAlphabetState, g.referenceAlphabet);
        g.printCLICommands();
        BufferedReader br = provideBufferedReaderMock();
        ConsoleReader cr = provideConsoleReaderMock();
        g.interactiveTokenGenerationVisible(br, cr);
        assertNotEquals(initialAlphabetState, g.referenceAlphabet);
    }

    @Test
    void interactivePWRetrieveHiddenTest() throws IOException {
        char[] referenceAlphabetBackup = g.referenceAlphabet;
        g.setReferenceAlphabet(UTILIZED_REFERENCE_ALPHABET);

        char[] initialAlphabetState = g.referenceAlphabet;
        assertEquals(initialAlphabetState, g.referenceAlphabet);
        BufferedReader br = provideBufferedReaderTokenMock();
        ConsoleReader cr = provideConsoleReaderMock();
        g.interactivePWRetrieve(true, cr, br);
        assertNotEquals(initialAlphabetState, g.referenceAlphabet);

        g.referenceAlphabet = referenceAlphabetBackup;
    }

    @Test
    void interactivePWRetrieveVisibleTest() throws IOException {
        char[] referenceAlphabetBackup = g.referenceAlphabet;
        g.setReferenceAlphabet(UTILIZED_REFERENCE_ALPHABET);

        char[] initialAlphabetState = g.referenceAlphabet;
        assertEquals(initialAlphabetState, g.referenceAlphabet);
        BufferedReader br = provideBufferedReaderTokenMock();
        ConsoleReader cr = provideConsoleReaderMock();
        g.interactivePWRetrieve(false, cr, br);
        assertNotEquals(initialAlphabetState, g.referenceAlphabet);

        g.referenceAlphabet = referenceAlphabetBackup;
    }

    @Test
    void interactivePWRetrieveExceptionTest() throws Exception {
        char[] referenceAlphabetBackup = g.referenceAlphabet;
        g.setReferenceAlphabet(UTILIZED_REFERENCE_ALPHABET);

        char[] initialAlphabetState = g.referenceAlphabet;
        assertEquals(initialAlphabetState, g.referenceAlphabet);
        BufferedReader br = provideBufferedReaderInvalidTokenMock();
        ConsoleReader cr = provideConsoleReaderNullMock();
        g.interactivePWRetrieve(false, cr, br);
        assertNotEquals(initialAlphabetState, g.referenceAlphabet);
        g.referenceAlphabet = referenceAlphabetBackup;
    }

    @Test
    void printCharArrayNullTest() {
        Exception exception = assertThrows(Exception.class, () -> g.printCharArrayToString(null));
        String expectedMessage = "Passed Array is null.";
        assertEquals(expectedMessage, exception.getMessage());
        g.printCharArrayToString("{48,13,73,7,64,78,11,77,27,54,38,56,71,72,43,67,28,30,67,19,46,28,5,37,2,65,79,43,32,12,17,4}".toCharArray());
    }

    @Test
    void testPwGenerationAndRetieval() throws NoSuchAlgorithmException {
        for (int j = 0; j < 100; j++) {
            long tempPin = SecureRandom.getInstanceStrong().nextLong();
            int tempPWLength = (int) Math.ceil((OBFUSCATION_ARRAY_SIZE - 22) * Math.random());
            g.alphabet = g.randomizeAlphabet(tempPin, g.referenceAlphabet);
            int[] indexes = g.generateIndexes(tempPWLength, tempPin);
            String encryptionPW = provideMockPassword();
            String token = g.provideObfuscatedEncodedIndexes(g.encoder, indexes, tempPin, encryptionPW);
            StringBuilder encodedPW = new StringBuilder();
            for (int index : indexes) {
                encodedPW.append(g.alphabet[index]);
            }
            int[] resultIndexes = g.provideClearDecodedIndexes(g.decoder, token, tempPin, encryptionPW);
            String decodedPW = g.generateByIndexes(resultIndexes, tempPin);
            assertEquals(encodedPW.toString(), decodedPW);
        }
    }

    @Test
    void provideTokenAndPwTest() {
        long pin = (long) (Long.MAX_VALUE * Math.random());
        String encryptionPw = provideMockPassword();
        Map<String, String> stringStringMap = g.provideTokenAndPw(78, pin, encryptionPw);
        assertTrue(stringStringMap.containsKey("token"));
        assertTrue(stringStringMap.containsKey("pw"));
        String token = stringStringMap.get("token");
        String pw = stringStringMap.get("pw");
        String decryptedPw = g.providePwFromToken(encryptionPw, pin, token);
        assertEquals(pw, decryptedPw);
    }

    @Test
    void knownTokenStillDecodesTest() {
        // guards backwards compatibility: tokens created with earlier versions must yield the same PW
        assertEquals(KNOWN_PW, new Generator().getPWfromToken("1", PIN, KNOWN_TOKEN));
    }

    @Test
    void reusedInstanceYieldsSamePwAsFreshInstanceTest() {
        String encryptionPw = "master";
        Map<String, String> a = new Generator().provideTokenAndPw(20, 1234, encryptionPw);
        Map<String, String> b = new Generator().provideTokenAndPw(20, 9999, encryptionPw);

        Generator reused = new Generator();
        assertEquals(b.get("pw"), reused.getPWfromToken(encryptionPw, 9999, b.get("token")));
        assertEquals(a.get("pw"), reused.getPWfromToken(encryptionPw, 1234, a.get("token")));

        Generator generatorReused = new Generator();
        Map<String, String> c = generatorReused.provideTokenAndPw(20, 1234, encryptionPw);
        Map<String, String> d = generatorReused.provideTokenAndPw(20, 9999, encryptionPw);
        assertEquals(c.get("pw"), new Generator().getPWfromToken(encryptionPw, 1234, c.get("token")));
        assertEquals(d.get("pw"), new Generator().getPWfromToken(encryptionPw, 9999, d.get("token")));
    }

    @Test
    void wrongEncryptionPwThrowsTest() {
        assertThrows(IllegalArgumentException.class, () -> g.getPWfromToken("wrong", PIN, KNOWN_TOKEN));
    }

    @Test
    void corruptedTokenThrowsTest() {
        assertThrows(IllegalArgumentException.class, () -> g.getPWfromToken("1", PIN, "not-a-token"));
    }

    @Test
    void wrongPinNeverReturnsEmptyPwTest() {
        // a wrong PIN either yields a (wrong) PW or a clear error - never a silent empty string
        for (long pin = 0; pin < 200; pin++) {
            long p = pin;
            try {
                assertFalse(new Generator().getPWfromToken("1", p, KNOWN_TOKEN).isEmpty());
            } catch (IllegalArgumentException expected) {
                // ok
            }
        }
    }

    @Test
    void consoleReaderFallbackTest() throws IOException {
        BufferedReader br = new BufferedReader(new java.io.StringReader("secret\n"));
        ConsoleReader cr = new ConsoleReader(null, br);
        assertArrayEquals("secret".toCharArray(), cr.readPassword());
        assertThrows(IllegalStateException.class, cr::readPassword);
    }

    private BufferedReader provideBufferedReaderMock() throws IOException {
        BufferedReader brMock = Mockito.mock(BufferedReader.class);
        Mockito.when(brMock.readLine()).thenReturn(Integer.toString(PERMUTATION_SEED), Integer.toString(MIN_PW_LENGTH), Integer.toString(MAX_PW_LENGTH), Integer.toString(NO_PWS), String.valueOf("Test"));
        return brMock;
    }

    private BufferedReader provideBufferedReaderTokenMock() throws IOException {
        BufferedReader brMock = Mockito.mock(BufferedReader.class);
        // The tocken encrypts the PW:
        // )sc8l[vD$jGIRZUY5(;[
        // Commands:
        // Enter PW: 1
        // min PW Char Length: 20
        // max PW Char Length: 30
        // Pin: 12345
        String mockToken = KNOWN_TOKEN;
        Mockito.when(brMock.readLine()).thenReturn(mockToken, Integer.toString(PERMUTATION_SEED), Integer.toString(MIN_PW_LENGTH), Integer.toString(MAX_PW_LENGTH), Integer.toString(NO_PWS));
        return brMock;
    }

    private BufferedReader provideBufferedReaderInvalidTokenMock() throws IOException {
        BufferedReader brMock = Mockito.mock(BufferedReader.class);
        String mockToken = "SkZlAQLxqELWuJxMrojtHYagiomXsKsKMVZRtYscjtCdaRWt0zvZPZa8yIN3KEZhQblVdyHzJYHhlr9hRtAYMSpBG48n6v809dLdTq75Vxo3sWQqqIHUIllkdbyK6z5t6VSUM6LtBV1E3Wa2BAcMjHJnfTHPKoTskP6msxeWZvy2ZUKwV2zJEIfGvDPm32UQDZW6fqeW7miZQdwzVsosNVvMq0AsKhHAe1EQ8ti+thqK4MC1rr4ppJoIGVudcfAl4vsXD/X4rmvypQdw+nXYqi2MnsGN+CL79vo5qzFgbDX72r9tHolGlWRgr6l3KcdAn8ivkQDRN1NQsOSvQmQDvYaaUWoegNMpE95GMZ691alMJhmC1AQb6P8zbYyn0b/LNMgMzslakyl/nJNimzvuofvgkc3jEWQTnQnBNLdtU5Ctzxt1k89qSryloi6T00gxerULdDO37sh8dcDoQgN5ITFD2cDLuzd6zyw4yGWcuzphX/drrxa95y2QIAzibJTIKMiBo77a9FvYXfuFzvXmMdluDYmJAEi6f9W3uYmtRmOFEUVEcqOg+3JilmDSoDFnW1RCoaUcYTLFMM2U2PPuifRCx2462UN9W9g11jnOPNrCJSVdRdQ1QD6kehJOMCm4IPx7wE0Yxl3/Niy4G/UcEwiv1SaJOMYckeHNaUfjOA33YijxXqO4Kw0rbi0p9HdOCu6a21EJ7fShWHlnFIo6NKI7CRyFm+XToOBZ9XyU9kMVW9e8q/Rft49dIJUu2yxsA1LnaFQolp0Pav+vttJjCRzlKXeUn0aCh97HC+Y0/oFcUKc/F9uqws7RijGK5XDOSJqKvzgbZGXKygzCwQGbKFTbjnc=";
        Mockito.when(brMock.readLine()).thenReturn(mockToken, Integer.toString(PERMUTATION_SEED), Integer.toString(PERMUTATION_SEED), Integer.toString(MIN_PW_LENGTH), Integer.toString(MAX_PW_LENGTH), Integer.toString(NO_PWS));
        return brMock;
    }

    private BufferedReader provideBufferedReaderLongMock() throws IOException {
        BufferedReader brMock = Mockito.mock(BufferedReader.class);
        Mockito.when(brMock.readLine()).thenReturn("10", "15", "20", "25", "30", "35", "40", "45", "50", "55", "60");
        return brMock;
    }

    private ConsoleReader provideConsoleReaderMock() {
        ConsoleReader consoleReaderMock = Mockito.mock(ConsoleReader.class);
        Mockito.when(consoleReaderMock.readPassword()).thenReturn(Integer.toString(PERMUTATION_SEED).toCharArray(), Integer.toString(PIN).toCharArray());
        Mockito.when(consoleReaderMock.readPassword(Mockito.anyString())).thenReturn(Integer.toString(PERMUTATION_SEED).toCharArray(), Integer.toString(PIN).toCharArray());
        return consoleReaderMock;
    }

    private ConsoleReader provideConsoleReaderNullMock() {
        ConsoleReader consoleReaderMock = Mockito.mock(ConsoleReader.class);
        Mockito.when(consoleReaderMock.readPassword()).thenReturn(Integer.toString(PERMUTATION_SEED).toCharArray(), Integer.toString(PIN).toCharArray());
        Mockito.when(consoleReaderMock.readPassword(Mockito.anyString())).thenReturn(null);
        return consoleReaderMock;
    }

    private String provideMockPassword() {
        return RandomStringUtils.randomAlphanumeric((int) (Math.random() * 100));
    }

}
