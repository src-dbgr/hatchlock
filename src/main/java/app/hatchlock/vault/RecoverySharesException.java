package app.hatchlock.vault;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.OptionalInt;

/**
 * Shares that were each read correctly do not combine (docs/vault-format-7.md, 4.4.2, combining;
 * concept recovery-shares 6.3). Shares are named by their position in the order entered (counted
 * from 1); the message and {@link #data()} never hold a byte of a share or of a combined value.
 * <p>
 * A share that does not fit the shares that opened the slot ({@code INCONSISTENT} in the concept)
 * is not a refusal: the recovery proceeds and reports it as set aside.
 */
public final class RecoverySharesException extends IllegalArgumentException {

    public enum Problem {
        /** More than 16 shares. */
        TOO_MANY,
        /** A share has another set id than the first. */
        OTHER_SET,
        /** A share has the set id of the first but another threshold. */
        THRESHOLD_MISMATCH,
        /** Fewer distinct indices than the threshold; {@code needed} says how many more. */
        NOT_ENOUGH,
        /** Two shares with the same index and different values, and no combination passes the digest. */
        CONFLICT,
        /** No combination passes the digest: at least one share is wrong; nothing is named. */
        DO_NOT_COMBINE,
        /** Several consistent groups of shares (two sets with one id, or forged shares), none opens the slot. */
        TWO_SETS
    }

    private final Problem problem;
    private final transient int[] shares;
    private final transient OptionalInt needed;
    private final transient int[][] groups;

    RecoverySharesException(Problem problem, int[] shares, OptionalInt needed, int[][] groups, String message) {
        super(message);
        this.problem = problem;
        this.shares = shares.clone();
        this.needed = needed;
        this.groups = groups;
    }

    public Problem problem() {
        return problem;
    }

    /** The positions (from 1, in the order entered) of the shares concerned; may be empty. */
    public int[] shares() {
        return shares.clone();
    }

    /** For NOT_ENOUGH: how many more shares (with new indices) are needed. */
    public OptionalInt needed() {
        return needed;
    }

    /** For TWO_SETS: the positions of each group of shares that fit together, in the order tried. */
    public int[][] groups() {
        int[][] copy = new int[groups.length][];
        for (int i = 0; i < groups.length; i++) {
            copy[i] = groups[i].clone();
        }
        return copy;
    }

    /** {@code problem}, {@code shares}, and {@code needed} or {@code groups} where they apply. */
    public Map<String, Object> data() {
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("problem", problem.name());
        data.put("shares", Arrays.stream(shares).boxed().toList());
        needed.ifPresent(n -> data.put("needed", n));
        if (groups.length > 0) {
            List<List<Integer>> list = new ArrayList<>();
            for (int[] group : groups) {
                list.add(Arrays.stream(group).boxed().toList());
            }
            data.put("groups", list);
        }
        return data;
    }
}
