package com.sam.key.crypto;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;

/**
 * HKDF (RFC 5869): HMAC-based extract-and-expand key derivation.
 * <p>
 * {@link #expandStream} exposes HKDF-Expand as a lazy byte stream:
 * <pre>
 *   T(0) = empty
 *   T(i) = HMAC(PRK, T(i-1) || info || i)      for i = 1..255
 *   OKM  = T(1) || T(2) || ...
 * </pre>
 * The stream is byte-for-byte identical to {@link #expand} with the same
 * arguments, so its output is exactly as strong as HKDF itself: a PRF whose
 * output is indistinguishable from random to anyone without the PRK.
 */
public final class Hkdf {

    /** RFC 5869 limits the output to 255 blocks. */
    static final int MAX_BLOCKS = 255;

    private final String macAlgorithm;

    Hkdf(String macAlgorithm) {
        this.macAlgorithm = macAlgorithm;
    }

    /** HKDF with HMAC-SHA-512: 512-bit blocks, 256-bit security even against Grover's algorithm. */
    public static Hkdf sha512() {
        return new Hkdf("HmacSHA512");
    }

    /** HKDF-Extract: PRK = HMAC(salt, IKM). */
    public byte[] extract(byte[] salt, byte[] inputKeyMaterial) {
        Mac mac = newMac(salt.length == 0 ? new byte[macLength()] : salt);
        return mac.doFinal(inputKeyMaterial);
    }

    /** HKDF-Expand with a fixed output length. */
    public byte[] expand(byte[] prk, byte[] info, int length) {
        if (length > MAX_BLOCKS * macLength()) {
            throw new IllegalArgumentException("HKDF output too long: " + length);
        }
        ByteSource stream = expandStream(prk, info);
        byte[] output = new byte[length];
        for (int i = 0; i < length; i++) {
            output[i] = (byte) stream.nextByte();
        }
        return output;
    }

    /** HKDF-Expand as a lazily computed stream of up to 255 blocks. */
    public ByteSource expandStream(byte[] prk, byte[] info) {
        return new ExpandStream(newMac(prk), info.clone());
    }

    private int macLength() {
        return newMac(new byte[1]).getMacLength();
    }

    private Mac newMac(byte[] key) {
        try {
            Mac mac = Mac.getInstance(macAlgorithm);
            mac.init(new SecretKeySpec(key, macAlgorithm));
            return mac;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(macAlgorithm + " is not available", e);
        }
    }

    private static final class ExpandStream implements ByteSource {
        private final Mac mac;
        private final byte[] info;
        private byte[] block = new byte[0];
        private int position = 0;
        private int counter = 0;

        ExpandStream(Mac mac, byte[] info) {
            this.mac = mac;
            this.info = info;
        }

        @Override
        public int nextByte() {
            if (position == block.length) {
                nextBlock();
            }
            return block[position++] & 0xFF;
        }

        private void nextBlock() {
            if (counter == MAX_BLOCKS) {
                throw new IllegalStateException("HKDF output exhausted (255 blocks)");
            }
            counter++;
            mac.update(block);
            mac.update(info);
            mac.update((byte) counter);
            block = mac.doFinal();
            position = 0;
        }
    }
}
