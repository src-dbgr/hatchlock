package com.sam.key.web;

import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

/**
 * Token bucket for requests without a valid session token (rejected requests, static files,
 * the instance challenge). Under the non-collecting Epsilon GC every request allocates memory
 * for good, so a local process flooding the server with wrong tokens would otherwise drive it
 * into its memory budget and shut it down. Requests beyond the rate are dropped without any
 * work: the connection is closed without an answer. Authenticated requests are never limited.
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

    /** @return true if the request may be handled, false if it must be dropped */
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
