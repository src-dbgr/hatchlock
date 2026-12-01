package app.hatchlock.crypto;

/**
 * An endless source of bytes, e.g. a pseudorandom stream.
 */
@FunctionalInterface
public interface ByteSource {

    /**
     * @return the next byte as an unsigned value in [0, 255]
     */
    int nextByte();
}
