package app.hatchlock.crypto;

import org.bouncycastle.crypto.generators.Argon2BytesGenerator;

import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.locks.ReentrantLock;

/**
 * The one memory pool of the memory-hard key derivations, Argon2id and scrypt: 1 KiB blocks
 * that both use, one run at a time, so that the process needs the memory of one hard KDF
 * run (1 GiB by default) instead of one per function.
 * <p>
 * Why: under the non-collecting Epsilon GC (see {@code HardenedJvm}) every byte allocated
 * stays allocated. BouncyCastle's Argon2id takes its blocks from a {@link Argon2BytesGenerator.BlockPool}
 * (this class) and clears every block before it returns it. scrypt with {@code r = 8} works on
 * blocks of {@code 128 r} = 1024 bytes, exactly the size of an Argon2 block ({@code long[128]});
 * {@link Scrypt} borrows the same blocks as {@code long[]} views and wipes them before it gives
 * them back. The view is BouncyCastle's private array inside each block, reached by
 * reflection; should a later BouncyCastle version change that, scrypt falls back to arrays of
 * its own (more memory, same results), and {@code KdfMemoryTest} fails so that it is noticed.
 * <p>
 * <b>One run at a time.</b> Every run holds {@link #lock()} for its whole duration, so an
 * unlock, a master or key file change, a token import, an export and an import never use the
 * memory at the same time: a second caller waits (fair order). The pool grows to the largest
 * run so far and never shrinks (nothing could be freed under Epsilon anyway).
 */
final class KdfMemory implements Argon2BytesGenerator.BlockPool {

    /** The pool of the process. */
    static final KdfMemory SHARED = new KdfMemory();

    /** Longs in one block: 1 KiB. */
    static final int BLOCK_LONGS = 128;
    /** Heap one pooled block costs: the long[128] (1024 + 16 bytes) and the block object. */
    static final long BLOCK_HEAP_BYTES = 1024 + 16 + 16;

    private static final Field BLOCK_ARRAY = blockArrayField();

    private final ReentrantLock lock = new ReentrantLock(true);
    private final List<Argon2BytesGenerator.Block> free = new ArrayList<>();
    /** Fallback blocks of scrypt if BouncyCastle's arrays are not reachable. */
    private final List<long[]> ownArrays = new ArrayList<>();
    private int created = 0;

    KdfMemory() {
    }

    private static Field blockArrayField() {
        try {
            Field field = Argon2BytesGenerator.Block.class.getDeclaredField("v");
            field.setAccessible(true);
            if (field.getType() != long[].class
                    || ((long[]) field.get(new Argon2BytesGenerator.Block())).length != BLOCK_LONGS) {
                return null;
            }
            return field;
        } catch (ReflectiveOperationException | RuntimeException e) {
            return null;
        }
    }

    /** True if scrypt shares the blocks of Argon2id (BouncyCastle's block arrays are reachable). */
    static boolean sharesArgon2Blocks() {
        return BLOCK_ARRAY != null;
    }

    /** Waits until no other KDF run uses the memory. Pair with {@link #unlock()} in a finally block. */
    void lock() {
        lock.lock();
    }

    void unlock() {
        lock.unlock();
    }

    /** Blocks created so far (each 1 KiB of key derivation memory). */
    synchronized int blocksCreated() {
        return created;
    }

    /**
     * Checks, before a run that needs {@code blocks} blocks, that the blocks the pool would have to
     * create keep the used heap below {@code heapLimit} of the maximum. The caller holds the lock.
     *
     * @throws IllegalStateException if the heap has no room
     */
    synchronized void requireRoomFor(long blocks, double heapLimit, String what) {
        long missing = Math.max(0, blocks - free.size()); // Argon2id takes its blocks from the free list
        if (missing == 0) {
            return;
        }
        Runtime runtime = Runtime.getRuntime();
        long used = runtime.totalMemory() - runtime.freeMemory();
        if (used + missing * BLOCK_HEAP_BYTES > heapLimit * runtime.maxMemory()) {
            throw new app.hatchlock.message.RefusedException(app.hatchlock.message.Code.KDF_MEMORY_LOW, "Not enough memory for "
                    + what + ": it needs " + (blocks >> 10) + " MiB; the app has " + (runtime.maxMemory() >> 20)
                    + " MiB in total and uses " + (used >> 20) + " MiB. Use the hatch command line, or restart the app first.",
                    java.util.Map.of("needed", blocks >> 10, "total", runtime.maxMemory() >> 20, "used", used >> 20));
        }
    }

    // ---- Argon2id (BouncyCastle calls these while the caller holds the lock) ----

    @Override
    public synchronized Argon2BytesGenerator.Block allocate() {
        if (!free.isEmpty()) {
            return free.removeLast();
        }
        Argon2BytesGenerator.Block block = new Argon2BytesGenerator.Block();
        created++;
        return block;
    }

    /** BouncyCastle clears the block before it returns it. */
    @Override
    public synchronized void deallocate(Argon2BytesGenerator.Block block) {
        free.add(block);
    }

    // ---- scrypt ----

    /**
     * Blocks lent to scrypt: the first {@code count} entries of {@code arrays}. The index arrays
     * are kept and reused by the next lease (only the lock holder has one), so a run allocates
     * nothing once the pool is large enough.
     */
    final class Lease {
        final long[][] arrays;
        final int count;

        private Lease(long[][] arrays, int count) {
            this.arrays = arrays;
            this.count = count;
        }
    }

    private Argon2BytesGenerator.Block[] leasedBlocks = new Argon2BytesGenerator.Block[0];
    private long[][] leasedArrays = new long[0][];

    /**
     * Lends {@code count} blocks as {@code long[128]} arrays; the caller holds the lock. Checks
     * first that new blocks keep the used heap below {@code heapLimit} of the maximum.
     *
     * @throws IllegalStateException if the heap has no room
     */
    synchronized Lease borrow(int count, double heapLimit, long memoryBytes) {
        int available = BLOCK_ARRAY != null ? free.size() : ownArrays.size();
        long missing = Math.max(0, count - available);
        if (missing > 0) {
            Runtime runtime = Runtime.getRuntime();
            long used = runtime.totalMemory() - runtime.freeMemory();
            if (used + missing * BLOCK_HEAP_BYTES > heapLimit * runtime.maxMemory()) {
                throw new app.hatchlock.message.RefusedException(app.hatchlock.message.Code.KDF_MEMORY_LOW,
                        "Not enough memory for scrypt: it needs " + (memoryBytes >> 20) + " MiB; the app has "
                        + (runtime.maxMemory() >> 20) + " MiB in total and uses " + (used >> 20)
                        + " MiB. Use the hatch command line, or restart the app first.",
                        java.util.Map.of("needed", memoryBytes >> 20, "total", runtime.maxMemory() >> 20, "used", used >> 20));
            }
        }
        if (leasedArrays.length < count) {
            leasedArrays = new long[count][];
            leasedBlocks = new Argon2BytesGenerator.Block[count];
        }
        if (BLOCK_ARRAY == null) {
            while (ownArrays.size() < count) {
                ownArrays.add(new long[BLOCK_LONGS]);
            }
            for (int i = 0; i < count; i++) {
                leasedArrays[i] = ownArrays.get(i);
            }
            return new Lease(leasedArrays, count);
        }
        int taken = 0;
        try {
            for (; taken < count; taken++) {
                Argon2BytesGenerator.Block block = allocate();
                leasedBlocks[taken] = block;
                leasedArrays[taken] = (long[]) BLOCK_ARRAY.get(block);
            }
        } catch (Throwable t) {
            // e.g. an OutOfMemoryError while the pool grows: blocks already taken go back first
            for (int i = 0; i <= taken && i < count; i++) {
                if (leasedBlocks[i] != null) {
                    free.add(leasedBlocks[i]);
                    leasedBlocks[i] = null;
                }
                leasedArrays[i] = null;
            }
            if (t instanceof IllegalAccessException e) {
                throw new IllegalStateException(e); // checked when the field was found
            }
            if (t instanceof RuntimeException e) {
                throw e;
            }
            if (t instanceof Error e) {
                throw e;
            }
            throw new IllegalStateException(t);
        }
        return new Lease(leasedArrays, count);
    }

    /** Wipes the lent blocks and puts them back into the pool. */
    synchronized void giveBack(Lease lease) {
        for (int i = 0; i < lease.count; i++) {
            Arrays.fill(lease.arrays[i], 0);
            lease.arrays[i] = null;
            if (BLOCK_ARRAY != null) {
                free.add(leasedBlocks[i]);
                leasedBlocks[i] = null;
            }
        }
    }
}
