// @vitest-environment jsdom
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { parseUnlockFrame } from "../lib/unlockFrame";
import { installMock, renderApp, text, waitForVault } from "./harness";

// The zxcvbn chunks cannot be loaded (e.g. a damaged installation): the dynamic import fails.
vi.mock("@zxcvbn-ts/core", () => {
  throw new Error("chunk failed to load");
});

describe("strength estimate unavailable", () => {
  it("says so instead of waiting forever and only checks the minimum length", async () => {
    const mock = installMock({ initial: "uninitialized" });
    const user = userEvent.setup();
    renderApp();
    await screen.findByRole("heading", { name: /Create vault/ });
    await user.type(screen.getByLabelText("Master passphrase"), "password1234");
    await user.type(screen.getByLabelText("Repeat master passphrase"), "password1234");
    await waitFor(() => expect(screen.getByText(/Strength could not be estimated/)).toBeTruthy());
    expect(screen.queryByText(/Estimating strength/)).toBeNull();
    expect(screen.queryByText(/^Strength: /)).toBeNull(); // no verdict and no time to crack without an estimate
    expect(screen.queryByText(/If someone stole your vault file/)).toBeNull();
    const live = () => document.querySelector(".passphrase-strength [aria-live]")?.textContent;
    await waitFor(() => expect(live()).toBe("Strength could not be estimated. Only the minimum length is checked."));

    await user.click(screen.getByRole("button", { name: "Create vault" }));
    await waitForVault();
    expect(text(parseUnlockFrame(mock.callsTo("POST", "/api/vault")[0]!.body).passphrase)).toBe("password1234");
  });
});
