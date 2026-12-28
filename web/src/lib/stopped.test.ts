import { describe, expect, it, vi } from "vitest";
import { forgetToken, goneReason, LEAVE_AFTER_STOP_MS, leaveAfterStop, RETRY_DELAY_MS } from "./stopped";

describe("goneReason (retry before wipe)", () => {
  it("waits a few seconds and asks once more before it gives up", async () => {
    const calls: string[] = [];
    const gone = await goneReason(
      async () => {
        calls.push("ask");
        return "network";
      },
      async (ms) => {
        calls.push(`wait ${ms}`);
      },
    );
    expect(gone).toBe("network");
    expect(calls).toEqual([`wait ${RETRY_DELAY_MS}`, "ask"]);
    expect(RETRY_DELAY_MS).toBeGreaterThanOrEqual(5000); // a wake's network change, a connection flood
  });

  it("a transient failure is not the end: an answer on the retry keeps the tab", async () => {
    const ask = vi.fn(async () => null);
    expect(await goneReason(ask, async () => undefined)).toBeNull();
    expect(ask).toHaveBeenCalledTimes(1);
  });

  it("a retry that throws counts as no answer", async () => {
    expect(
      await goneReason(
        () => Promise.reject(new TypeError("Failed to fetch")),
        async () => undefined,
      ),
    ).toBe("network");
  });

  it("passes on what the retry found out", async () => {
    for (const reason of ["unverified", "shutdown"] as const) {
      expect(await goneReason(async () => reason, async () => undefined)).toBe(reason);
    }
  });
});

describe("forgetToken", () => {
  it("removes the token and survives a storage that throws", () => {
    const removed: string[] = [];
    forgetToken("hatch-token", { removeItem: (key) => removed.push(key) });
    expect(removed).toEqual(["hatch-token"]);
    expect(() =>
      forgetToken("hatch-token", {
        removeItem: () => {
          throw new Error("denied");
        },
      }),
    ).not.toThrow();
    expect(() => forgetToken("hatch-token", null)).not.toThrow();
  });
});

describe("leaveAfterStop", () => {
  it("leaves for about:blank with replace after a few seconds", () => {
    const replaced: string[] = [];
    let scheduled: { run: () => void; ms: number } | null = null;
    leaveAfterStop({ replace: (url) => replaced.push(String(url)) }, (run, ms) => {
      scheduled = { run, ms };
      return () => undefined;
    });
    expect(replaced).toEqual([]);
    expect(scheduled).not.toBeNull();
    const { run, ms } = scheduled as unknown as { run: () => void; ms: number };
    expect(ms).toBe(LEAVE_AFTER_STOP_MS);
    run();
    expect(replaced).toEqual(["about:blank"]);
  });
});
