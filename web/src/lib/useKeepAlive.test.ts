import { describe, expect, it, vi } from "vitest";
import { createKeepAlive } from "./useKeepAlive";

function env() {
  const state = { now: 0, visible: true };
  const ping = vi.fn();
  return { state, ping, keepAlive: createKeepAlive({ now: () => state.now, visible: () => state.visible, ping }, 60_000) };
}

describe("createKeepAlive", () => {
  it("pings at most once per minute while active", () => {
    const { state, ping, keepAlive } = env();
    state.now = 30_000;
    keepAlive.activity();
    expect(ping).not.toHaveBeenCalled();
    state.now = 60_000;
    keepAlive.activity();
    keepAlive.activity();
    expect(ping).toHaveBeenCalledTimes(1);
    state.now = 119_999;
    keepAlive.activity();
    expect(ping).toHaveBeenCalledTimes(1);
    state.now = 120_000;
    keepAlive.activity();
    expect(ping).toHaveBeenCalledTimes(2);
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
