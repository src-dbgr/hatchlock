// @vitest-environment jsdom
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { installMock, renderApp, waitForVault } from "./harness";

const NOTES = "https://github.com/src-dbgr/hatchlock/releases/tag/v1.1.0";
const LATEST = "https://github.com/src-dbgr/hatchlock/releases/latest";

/** The footer of the current screen. */
function footer(): HTMLElement {
  const element = document.querySelector("footer");
  if (!(element instanceof HTMLElement)) throw new Error("no footer");
  return element;
}

/** The link opens a new tab without access to this one. */
function expectExternal(link: HTMLElement, href: string) {
  expect(link.getAttribute("href")).toBe(href);
  expect(link.getAttribute("target")).toBe("_blank");
  expect(link.getAttribute("rel")).toBe("noopener noreferrer");
}

function expectVersionLinks(container: HTMLElement) {
  expect(container.textContent).toContain("Hatchlock 1.1.0");
  expectExternal(within(container).getByRole("link", { name: /^Release notes/ }), NOTES);
  expectExternal(within(container).getByRole("link", { name: /^Check for updates/ }), LATEST);
}

describe("version in the footer", () => {
  it("shows the version and both links below the vault", async () => {
    installMock();
    renderApp();
    await waitForVault();
    expect(footer().textContent).toContain("Locks after 10 minutes without activity");
    expectVersionLinks(footer());
  });

  it("shows it on the unlock screen", async () => {
    installMock({ initial: "locked" });
    renderApp();
    await screen.findByRole("heading", { name: /Unlock/ });
    expectVersionLinks(footer());
  });

  it("shows it on the create screen", async () => {
    installMock({ initial: "uninitialized" });
    renderApp();
    await screen.findByRole("heading", { name: /Create vault/ });
    expectVersionLinks(footer());
  });

  it("a development build has no release notes, but the update link", async () => {
    installMock({ version: null });
    renderApp();
    await waitForVault();
    expect(footer().textContent).toContain("Hatchlock (development build)");
    expect(within(footer()).queryByRole("link", { name: /^Release notes/ })).toBeNull();
    expectExternal(within(footer()).getByRole("link", { name: /^Check for updates/ }), LATEST);
  });

  it("makes no request for updates on its own", async () => {
    const mock = installMock();
    renderApp();
    await waitForVault();
    expect(mock.calls.every((c) => c.url.startsWith("/api/"))).toBe(true);
  });
});

describe("version in the security dialog", () => {
  it("has an About line with the version and both links", async () => {
    installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: /Security/ }));
    const dialog = await screen.findByRole("dialog", { name: "Security" });
    const about = within(dialog).getByRole("heading", { name: "About" }).parentElement!;
    expectVersionLinks(about);
    expect(about.textContent).toContain("does not check for updates on its own");
  });
});
