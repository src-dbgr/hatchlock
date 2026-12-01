import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { clearIfStillHolds, createSecretClipboard, type ClipboardEnv } from "./clipboard";

function fakeEnv(opts: { readable: boolean; focused: boolean }) {
  const state = { clipboard: "", focused: opts.focused, readable: opts.readable };
  const env: ClipboardEnv = {
    writeText: vi.fn(async (t: string) => {
      state.clipboard = t;
    }),
    readTextIfPermitted: async () => (state.readable ? state.clipboard : null),
    hasFocus: () => state.focused,
    setTimeout: (fn, ms) => setTimeout(fn, ms) as unknown as number,
    clearTimeout: (id) => clearTimeout(id),
  };
  return { env, state };
}

beforeEach(() => vi.useFakeTimers());
afterEach(() => vi.useRealTimers());

describe("clearIfStillHolds", () => {
  it("clears when readable and unchanged", async () => {
    const { env, state } = fakeEnv({ readable: true, focused: false });
    state.clipboard = "pw";
    expect(await clearIfStillHolds(env, "pw")).toBe(true);
    expect(state.clipboard).toBe("");
  });

  it("keeps something else the user copied", async () => {
    const { env, state } = fakeEnv({ readable: true, focused: true });
    state.clipboard = "other";
    expect(await clearIfStillHolds(env, "pw")).toBe(false);
    expect(state.clipboard).toBe("other");
  });

  it("clears unconditionally when not readable but focused", async () => {
    const { env, state } = fakeEnv({ readable: false, focused: true });
    state.clipboard = "whatever";
    expect(await clearIfStillHolds(env, "pw")).toBe(true);
    expect(state.clipboard).toBe("");
  });

  it("does nothing when not readable and not focused", async () => {
    const { env, state } = fakeEnv({ readable: false, focused: false });
    state.clipboard = "pw";
    expect(await clearIfStillHolds(env, "pw")).toBe(false);
    expect(state.clipboard).toBe("pw");
  });
});

describe("createSecretClipboard", () => {
  it("clears the secret after 20 s", async () => {
    const { env, state } = fakeEnv({ readable: true, focused: true });
    const cb = createSecretClipboard(env);
    await cb.copySecret(Promise.resolve("pw"));
    expect(state.clipboard).toBe("pw");
    await vi.advanceTimersByTimeAsync(19_999);
    expect(state.clipboard).toBe("pw");
    await vi.advanceTimersByTimeAsync(1);
    expect(state.clipboard).toBe("");
  });

  it("a second copy cancels the first timer", async () => {
    const { env, state } = fakeEnv({ readable: true, focused: true });
    const cb = createSecretClipboard(env);
    await cb.copySecret("one");
    await vi.advanceTimersByTimeAsync(15_000);
    await cb.copySecret("two");
    await vi.advanceTimersByTimeAsync(10_000);
    expect(state.clipboard).toBe("two");
    await vi.advanceTimersByTimeAsync(10_000);
    expect(state.clipboard).toBe("");
  });

  it("flush clears immediately and cancels the timer", async () => {
    const { env, state } = fakeEnv({ readable: true, focused: true });
    const cb = createSecretClipboard(env);
    await cb.copySecret("pw");
    await cb.flush();
    expect(state.clipboard).toBe("");
    state.clipboard = "later";
    await vi.advanceTimersByTimeAsync(30_000);
    expect(state.clipboard).toBe("later");
  });

  it("a failed second copy keeps the first secret's clear", async () => {
    const { env, state } = fakeEnv({ readable: false, focused: true });
    const cb = createSecretClipboard(env);
    await cb.copySecret("one");
    await vi.advanceTimersByTimeAsync(5_000);
    await expect(cb.copySecret(Promise.reject(new Error("423")))).rejects.toThrow("423");
    expect(state.clipboard).toBe("one");
    await vi.advanceTimersByTimeAsync(15_000);
    expect(state.clipboard).toBe("");
  });

  it("an earlier timer never wipes a newer password (clipboard not readable)", async () => {
    const { env, state } = fakeEnv({ readable: false, focused: true });
    const cb = createSecretClipboard(env);
    await cb.copySecret("one");
    await vi.advanceTimersByTimeAsync(10_000);
    await cb.copySecret("two");
    await vi.advanceTimersByTimeAsync(10_000); // first copy's 20 s are over
    expect(state.clipboard).toBe("two");
    await vi.advanceTimersByTimeAsync(10_000);
    expect(state.clipboard).toBe("");
  });

  it("overlapping copies: the write that completes last owns the clear", async () => {
    const { env, state } = fakeEnv({ readable: true, focused: true });
    const cb = createSecretClipboard(env);
    let resolveSlow!: (v: string) => void;
    const slow = cb.copySecret(new Promise<string>((r) => (resolveSlow = r)));
    await cb.copySecret("fast");
    expect(state.clipboard).toBe("fast");
    await vi.advanceTimersByTimeAsync(5_000);
    resolveSlow("slow");
    await slow;
    expect(state.clipboard).toBe("slow");
    await vi.advanceTimersByTimeAsync(15_000); // fast's timer would fire now
    expect(state.clipboard).toBe("slow");
    await vi.advanceTimersByTimeAsync(5_000);
    expect(state.clipboard).toBe("");
    expect(vi.getTimerCount()).toBe(0);
  });

  it("flush during a pending copy clears as soon as the write completes", async () => {
    const { env, state } = fakeEnv({ readable: true, focused: true });
    const cb = createSecretClipboard(env);
    let resolve!: (v: string) => void;
    const copying = cb.copySecret(new Promise<string>((r) => (resolve = r)));
    await cb.flush();
    resolve("pw");
    await copying;
    expect(state.clipboard).toBe("");
    expect(vi.getTimerCount()).toBe(0);
  });

  it("copying plain text cancels the clear, so the text stays", async () => {
    const { env, state } = fakeEnv({ readable: false, focused: true });
    const cb = createSecretClipboard(env);
    await cb.copySecret("pw");
    await cb.copyText("username");
    await vi.advanceTimersByTimeAsync(30_000);
    expect(state.clipboard).toBe("username");
  });

  it("propagates a failed fetch and schedules nothing", async () => {
    const { env, state } = fakeEnv({ readable: true, focused: true });
    const cb = createSecretClipboard(env);
    await expect(cb.copySecret(Promise.reject(new Error("423")))).rejects.toThrow("423");
    expect(env.writeText).not.toHaveBeenCalled();
    expect(state.clipboard).toBe("");
    expect(vi.getTimerCount()).toBe(0);
  });
});
