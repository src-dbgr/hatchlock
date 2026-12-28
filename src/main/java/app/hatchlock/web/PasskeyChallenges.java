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
    private enum Purpose { ASSERT, ENROL }

    static final int LENGTH = 32;
    static final int MAX_OPEN = 8;
    static final long LIFETIME_NANOS = TimeUnit.MINUTES.toNanos(5);

    /** {@code prfSalt}: the offer of the vault an ENROL challenge belongs to; null for ASSERT. */
    private record Open(byte[] challenge, Purpose purpose, byte[] prfSalt, long issued) {
    }

    private final Deque<Open> open = new ArrayDeque<>();
    private final SecureRandom random;
    private final LongSupplier nanoClock;

    PasskeyChallenges(SecureRandom random, LongSupplier nanoClock) {
        this.random = random;
        this.nanoClock = nanoClock;
    }

    /** A challenge for an unlock, a re-entry or a test. */
    byte[] issue() {
        return issue(Purpose.ASSERT, null);
    }

    /**
     * A challenge that ends the setup offered with this PRF salt, and no other one: the passkey computes its output
     * for this salt, so the slot must be written with it.
     */
    byte[] issueFor(byte[] prfSalt) {
        return issue(Purpose.ENROL, prfSalt.clone());
    }

    private synchronized byte[] issue(Purpose purpose, byte[] prfSalt) {
        byte[] challenge = new byte[LENGTH];
        random.nextBytes(challenge);
        if (open.size() == MAX_OPEN) {
            open.removeFirst();
        }
        open.addLast(new Open(challenge, purpose, prfSalt, nanoClock.getAsLong()));
        return challenge.clone();
    }

    /** Uses up the challenge; true if it was open, still valid and issued by {@link #issue}. */
    boolean use(byte[] answered) {
        return take(answered, Purpose.ASSERT) != null;
    }

    /** Uses up the challenge; the PRF salt it was issued for ({@link #issueFor}), null if it is not open or not valid. */
    byte[] useOffer(byte[] answered) {
        Open taken = take(answered, Purpose.ENROL);
        return taken == null ? null : taken.prfSalt();
    }

    private synchronized Open take(byte[] answered, Purpose purpose) {
        long now = nanoClock.getAsLong();
        for (Iterator<Open> all = open.iterator(); all.hasNext(); ) {
            Open candidate = all.next();
            if (MessageDigest.isEqual(candidate.challenge(), answered)) {
                all.remove();
                return candidate.purpose() == purpose && now - candidate.issued() <= LIFETIME_NANOS ? candidate : null;
            }
        }
        return null;
    }
}
