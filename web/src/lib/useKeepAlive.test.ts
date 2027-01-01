import { describe, expect, it, vi } from "vitest";
import { createKeepAlive } from "./useKeepAlive";

function env() {
  const state = { now: 0, visible: true };
  const ping = vi.fn(() => Promise.resolve());
  return { state, ping, keepAlive: createKeepAlive({ now: () => state.now, visible: () => state.visible, ping }, 60_000) };
}

describe("createKeepAlive", () => {
  it("pings at most once per minute while active", () => {
    const { state, ping, keepAlive } = env();
    state.now = 30_000;
    keepAlive.activity();
    keepAlive.activity();
    expect(ping, "at once: a page that was loaded anew has made no request that counts").toHaveBeenCalledTimes(1);
    state.now = 89_999;
    keepAlive.activity();
    expect(ping).toHaveBeenCalledTimes(1);
    state.now = 90_000;
    keepAlive.activity();
    expect(ping).toHaveBeenCalledTimes(2);
  });

  it("tries again soon after a ping that failed, ever later, and once a minute after one that went well", async () => {
    const { state, ping, keepAlive } = env();
    const at = async (now: number): Promise<number> => {
      state.now = now;
      keepAlive.activity();
      await Promise.resolve();
      await Promise.resolve();
      return ping.mock.calls.length;
    };
    ping.mockRejectedValueOnce(new Error("down")).mockRejectedValueOnce(new Error("down"));
    expect(await at(0)).toBe(1);
    expect(await at(4_999)).toBe(1);
    expect(await at(5_000)).toBe(2);
    expect(await at(14_999)).toBe(2);
    expect(await at(15_000)).toBe(3);
    expect(await at(74_999), "that one went well").toBe(3);
    expect(await at(75_000)).toBe(4);
    ping.mockRejectedValue(new Error("down"));
    let now = 135_000;
    expect(await at(now)).toBe(5);
    for (const wait of [5_000, 10_000, 20_000, 40_000, 60_000, 60_000]) {
      const before = ping.mock.calls.length;
      expect(await at(now + wait - 1)).toBe(before);
      expect(await at((now += wait))).toBe(before + 1);
    }
  });

  it("never pings without activity or while the tab is hidden", () => {
    const { state, ping, keepAlive } = env();
    state.now = 10 * 60_000;
    expect(ping).not.toHaveBeenCalled();
    state.visible = false;
    keepAlive.activity();
    expect(ping).not.toHaveBeenCalled();
    state.visible = true;
    keepAlive.activity();
    expect(ping).toHaveBeenCalledTimes(1);
  });
});
