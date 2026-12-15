import { describe, expect, it, vi } from "vitest";
import { forgetToken, isGone, LEAVE_AFTER_QUIT_MS, leaveAfterQuit, RETRY_DELAY_MS } from "./stopped";

describe("isGone (retry before wipe)", () => {
  it("waits about a second and asks once more before it gives up", async () => {
    const calls: string[] = [];
    const gone = await isGone(
      async () => {
        calls.push("ask");
        return false;
      },
      async (ms) => {
        calls.push(`wait ${ms}`);
      },
    );
    expect(gone).toBe(true);
    expect(calls).toEqual([`wait ${RETRY_DELAY_MS}`, "ask"]);
    expect(RETRY_DELAY_MS).toBeGreaterThanOrEqual(1000);
  });

  it("a transient failure is not the end: an answer on the retry keeps the tab", async () => {
    const answers = vi.fn(async () => true);
    expect(await isGone(answers, async () => undefined)).toBe(false);
    expect(answers).toHaveBeenCalledTimes(1);
  });

  it("a retry that throws counts as no answer", async () => {
    expect(
      await isGone(
        () => Promise.reject(new TypeError("Failed to fetch")),
        async () => undefined,
      ),
    ).toBe(true);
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

describe("leaveAfterQuit", () => {
  it("leaves for about:blank with replace after a few seconds", () => {
    const replaced: string[] = [];
    let scheduled: { run: () => void; ms: number } | null = null;
    leaveAfterQuit({ replace: (url) => replaced.push(String(url)) }, (run, ms) => {
      scheduled = { run, ms };
      return () => undefined;
    });
    expect(replaced).toEqual([]);
    expect(scheduled).not.toBeNull();
    const { run, ms } = scheduled as unknown as { run: () => void; ms: number };
    expect(ms).toBe(LEAVE_AFTER_QUIT_MS);
    run();
    expect(replaced).toEqual(["about:blank"]);
  });
});
