// @vitest-environment jsdom
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { loadEstimator } from "../lib/strength";
import { confirmRecoveryCode, createdMaster, installMock, renderApp, waitForVault } from "./harness";

// zxcvbn cannot be set up: the dynamic import fails.
vi.mock("@zxcvbn-ts/core", () => {
  throw new Error("zxcvbn failed");
});

describe("strength estimate unavailable", () => {
  it("stays unavailable for this page: no second attempt", async () => {
    const first = loadEstimator();
    expect(await first).toBeNull();
    expect(loadEstimator()).toBe(first);
  });

  it("says so instead of waiting forever and only checks the minimum length", async () => {
    const mock = installMock({ initial: "uninitialized" });
    const user = userEvent.setup();
    renderApp();
    await screen.findByRole("heading", { name: /Create vault/ });
    await user.type(screen.getByLabelText("Master passphrase"), "password1234");
    await user.type(screen.getByLabelText("Repeat master passphrase"), "password1234");
    // the visible note; the live region below says it as well, once its announcement is due
    await waitFor(() => expect(screen.getByText(/Strength could not be estimated \(the strength checker did not load\)/)).toBeTruthy());
    expect(screen.queryByText(/Estimating strength/)).toBeNull();
    expect(screen.queryByText(/^Strength: /)).toBeNull(); // no verdict without an estimate
    const live = () => document.querySelector(".passphrase-strength [aria-live]")?.textContent;
    await waitFor(() => expect(live()).toBe("Strength could not be estimated. Only the minimum length is checked."));

    await user.click(screen.getByRole("button", { name: "Next: your recovery code" }));
    await confirmRecoveryCode(user);
    await waitForVault();
    expect(createdMaster(mock.callsTo("POST", "/api/vault")[0]!.body)).toBe("password1234");
  });
});
