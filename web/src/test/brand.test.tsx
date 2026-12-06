// @vitest-environment jsdom
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it } from "vitest";
import { installMock, renderApp, waitForVault } from "./harness";

const mark = () => document.querySelector(".brand-mark");
const favicon = () => document.querySelector('link[rel="icon"]')?.getAttribute("href");

describe("the lock in the logo", () => {
  beforeEach(() => {
    document.head.querySelectorAll('link[rel="icon"]').forEach((link) => link.remove());
    const link = document.createElement("link");
    link.rel = "icon";
    link.href = "/favicon.svg";
    document.head.append(link);
  });

  it("is open while the vault is unlocked and closed again after locking", async () => {
    installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    expect(mark()?.classList.contains("brand-mark-open")).toBe(true);
    expect(favicon()).toBe("/favicon-open.svg");

    await user.click(screen.getByRole("button", { name: "Lock" }));
    await screen.findByRole("heading", { name: /Unlock/ });
    expect(mark()?.classList.contains("brand-mark-open")).toBe(false);
    expect(favicon()).toBe("/favicon.svg");
  });
});
