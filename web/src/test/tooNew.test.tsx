// @vitest-environment jsdom
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { installMock, renderApp } from "./harness";

describe("a vault written by a newer version (TOO_NEW)", () => {
  it("shows which version opens it and that nothing was changed, without an unlock form", async () => {
    const mock = installMock({ tooNewFormat: 8, tooNewVersion: "3.0" });
    renderApp();
    await screen.findByRole("heading", { name: /vault needs Hatchlock 3.0 or newer/ });
    expect(document.body.textContent).toContain("Nothing was changed.");
    expect(document.body.textContent).toContain("vault format 8");
    expect(screen.queryByLabelText("Master passphrase")).toBeNull();
    expect(screen.getByRole("link", { name: /latest release/ }).getAttribute("href")).toBe(
      "https://github.com/src-dbgr/hatchlock/releases/latest",
    );
    expect(mock.callsTo("POST", "/api/unlock")).toHaveLength(0);
  });

  it("an unknown newer format names no version", async () => {
    installMock({ tooNewFormat: 9 });
    renderApp();
    await screen.findByRole("heading", { name: /vault needs a newer Hatchlock/ });
    expect(document.body.textContent).toContain("vault format 9");
  });

  it("can switch to another vault", async () => {
    installMock({ tooNewFormat: 8 });
    const user = userEvent.setup();
    renderApp();
    await screen.findByRole("heading", { name: /needs a newer Hatchlock/ });
    await user.click(screen.getByRole("button", { name: /Switch vault/ }));
    await user.click(await screen.findByRole("menuitemradio", { name: "work" }));
    await screen.findByRole("heading", { name: /Unlock/ });
  });
});
