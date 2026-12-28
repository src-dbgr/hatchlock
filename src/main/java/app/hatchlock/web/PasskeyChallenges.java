package app.hatchlock.web;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Iterator;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

/**
 * The WebAuthn challenges this server issued and that no assertion has answered yet: 32 random bytes each, good for
 * one answer to a request of the same purpose within five minutes. At most {@value #MAX_OPEN} are open; a new one
 * replaces the oldest, so that asking for them allocates nothing that stays.
 */
final class PasskeyChallenges {

    /** An assertion for a re-entry, an unlock or a test; or the one that ends the setup of a new passkey. */
    enum Purpose { ASSERT, ENROL }

    static final int LENGTH = 32;
    static final int MAX_OPEN = 8;
    static final long LIFETIME_NANOS = TimeUnit.MINUTES.toNanos(5);

    private record Open(byte[] challenge, Purpose purpose, long issued) {
    }

    private final Deque<Open> open = new ArrayDeque<>();
    private final SecureRandom random;
    private final LongSupplier nanoClock;

    PasskeyChallenges(SecureRandom random, LongSupplier nanoClock) {
        this.random = random;
        this.nanoClock = nanoClock;
    }

    synchronized byte[] issue(Purpose purpose) {
        byte[] challenge = new byte[LENGTH];
        random.nextBytes(challenge);
        if (open.size() == MAX_OPEN) {
            open.removeFirst();
        }
        open.addLast(new Open(challenge, purpose, nanoClock.getAsLong()));
        return challenge.clone();
    }

    /** Uses up the challenge; true if it was open, still valid and issued for this purpose. */
    synchronized boolean use(byte[] answered, Purpose purpose) {
        long now = nanoClock.getAsLong();
        for (Iterator<Open> all = open.iterator(); all.hasNext(); ) {
            Open candidate = all.next();
            if (MessageDigest.isEqual(candidate.challenge(), answered)) {
                all.remove();
                return candidate.purpose() == purpose && now - candidate.issued() <= LIFETIME_NANOS;
            }
        }
        return false;
    }
}
