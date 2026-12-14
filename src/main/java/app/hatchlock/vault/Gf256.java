package app.hatchlock.vault;

/**
 * Arithmetic in GF(2^8) with the AES polynomial x^8 + x^4 + x^3 + x + 1 ({@code 0x11B}; FIPS 197,
 * section 4), for the recovery shares (docs/vault-format-7.md, 4.4.2). Elements are {@code int}s
 * from 0 to 255; addition is XOR.
 * <p>
 * <b>Constant time.</b> Both operations run a fixed sequence of shifts, ANDs and XORs: no lookup
 * table, no array access, no branch and no loop bound that depends on an operand. The usual log
 * and exponent tables are deliberately not used: their cache footprint depends on the operands,
 * and the operands here are the recovery secret, the coefficients and the share values. A test
 * ({@code Gf256Test}) compares the multiplication with a table-based reference on all 65 536
 * pairs and checks that this source file holds no table, branch or conditional expression. The
 * JIT gives no guarantee that branch-free code stays branch-free; that residual is the same as
 * for every constant-time comparison in Java. The claim covers the field arithmetic only; the
 * text form of a share (alphabet lookups when it is written or read) is handled like the recovery
 * code's.
 */
final class Gf256 {

    private Gf256() {
    }

    /**
     * The product of {@code a} and {@code b} (each 0 to 255): eight rounds of mask-and-XOR. In each
     * round the low bit of {@code b} selects {@code a} by a mask (0 or all ones), and {@code a} is
     * multiplied by x, reduced by {@code 0x1B} under a mask of its high bit.
     */
    static int mul(int a, int b) {
        int p = 0;
        for (int round = 0; round < 8; round++) {
            p ^= a & -(b & 1);
            a = ((a << 1) ^ (0x1B & -((a >>> 7) & 1))) & 0xFF;
            b >>>= 1;
        }
        return p;
    }

    /**
     * The inverse {@code a^254} of {@code a} (0 for 0, so that the operation has no branch): a fixed
     * chain of squarings and multiplications, 254 = 2 + 4 + 8 + 16 + 32 + 64 + 128.
     */
    static int inverse(int a) {
        int square = mul(a, a);
        int result = square;
        for (int power = 2; power < 8; power++) {
            square = mul(square, square);
            result = mul(result, square);
        }
        return result;
    }
}
