package app.hatchlock.web;

import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

/**
 * Token bucket for requests without a valid session token: one for rejected requests
 * (malformed page proof requests included), one for static files and the instance challenge,
 * one for well-formed page proof requests, so that a flood of one kind never uses up the
 * budget of another. Requests beyond the rate get a bodiless {@code 429} without any work.
 * Authenticated requests are never limited themselves; but the open tab asks for a page proof
 * before it sends them, so a local process that floods the page proof with well-formed nonces
 * holds up the tab (availability only).
 * <p>
 * It does not protect the memory: under the non-collecting Epsilon GC every connection
 * allocates about 60 KiB in the JDK HTTP server for good, before the request reaches this
 * class. A local process opening connections as fast as it can still forces the memory
 * budget's clean stop (vault locked, server shut down, nothing leaked) within a minute; this
 * class only keeps each rejected request from costing more (DESIGN.md, section 10, "A local
 * process flooding the server").
 * <p>
 * Allocation-free; the clock is injectable for deterministic tests.
 */
final class RateLimiter {

    private final long capacity;
    private final long nanosPerToken;
    private final LongSupplier nanoClock;

    private long tokens;
    private long lastRefill;

    /**
     * @param burst     requests allowed at once (a page load fetches about ten files)
     * @param perSecond sustained requests per second
     */
    RateLimiter(int burst, int perSecond, LongSupplier nanoClock) {
        this.capacity = burst;
        this.nanosPerToken = TimeUnit.SECONDS.toNanos(1) / perSecond;
        this.nanoClock = nanoClock;
        this.tokens = burst;
        this.lastRefill = nanoClock.getAsLong();
    }

    /** @return true if the request may be handled, false if it gets a 429 */
    synchronized boolean tryAcquire() {
        long now = nanoClock.getAsLong();
        long earned = (now - lastRefill) / nanosPerToken;
        if (earned > 0) {
            tokens = Math.min(capacity, tokens + earned);
            lastRefill = tokens == capacity ? now : lastRefill + earned * nanosPerToken;
        }
        if (tokens == 0) {
            return false;
        }
        tokens--;
        return true;
    }
}
