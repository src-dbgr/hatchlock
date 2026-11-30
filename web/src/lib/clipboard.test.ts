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

  it("propagates a failed fetch and schedules nothing", async () => {
    const { env, state } = fakeEnv({ readable: true, focused: true });
    const cb = createSecretClipboard(env);
    await expect(cb.copySecret(Promise.reject(new Error("423")))).rejects.toThrow("423");
    expect(env.writeText).not.toHaveBeenCalled();
    expect(state.clipboard).toBe("");
    expect(vi.getTimerCount()).toBe(0);
  });
});
