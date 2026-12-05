// @vitest-environment jsdom
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { api } from "../api/client";
import { parseSecretFrame } from "../lib/secretFrame";
import { parseUnlockFrame } from "../lib/unlockFrame";
import { formError, installMock, renderApp, SAMPLE_MASTER, text, waitForVault } from "./harness";

const SUGGESTION = /^[a-z]+(-[a-z]+){5,11}$/;

async function openCreate() {
  const mock = installMock({ initial: "uninitialized" });
  const user = userEvent.setup();
  renderApp();
  await screen.findByRole("heading", { name: /Create vault/ });
  const first = screen.getByLabelText("Master passphrase") as HTMLInputElement;
  const second = screen.getByLabelText("Repeat master passphrase") as HTMLInputElement;
  const create = () => user.click(screen.getByRole("button", { name: "Create vault" }));
  return { mock, user, first, second, create };
}

/** The hidden live region of the meter: what screen readers hear once typing pauses. */
const announced = () => document.querySelector(".passphrase-strength [aria-live]")?.textContent ?? "";

/** The tip about random words: never styled as an unmet requirement. */
const wordsTip = () => screen.getByText(/random words, e\.g\. picked with dice/).closest("li")!;

describe("new master passphrase: strength meter", () => {
  it("rates a weak passphrase too weak and refuses to create the vault with it", async () => {
    const { mock, user, first, second, create } = await openCreate();
    await user.type(first, "password1234");
    await user.type(second, "password1234");
    expect(await screen.findByText("Strength: Too weak")).toBeTruthy();
    expect(screen.getByText(/too easy to guess, the app will not accept it/)).toBeTruthy();
    expect(screen.getByText(/similar to a commonly used password/)).toBeTruthy();
    expect(
      screen.getByText(
        "If someone stole your vault file, guessing this passphrase would take about 2 hours on one computer, " +
          "or less than a minute with 10 000 computers.",
      ),
    ).toBeTruthy();
    expect(screen.queryByText(/Estimated guesses/)).toBeNull(); // no 10^N for people

    await create();
    await waitFor(() => expect(formError()).toMatch(/^This passphrase is too weak: .*“Suggest a passphrase”/));
    expect(mock.callsTo("POST", "/api/vault")).toHaveLength(0);
    await waitFor(() => expect(document.activeElement).toBe(first));

    await user.clear(first);
    await user.type(first, "aaaaaaaaaaaa");
    expect(await screen.findByText("Strength: Too weak")).toBeTruthy();
  });

  it("refuses below 10^8 guesses, which zxcvbn itself would call fair", async () => {
    const { mock, user, first, second, create } = await openCreate();
    await user.type(first, "password2024!");
    await user.type(second, "password2024!");
    expect(await screen.findByText("Strength: Too weak")).toBeTruthy();
    await create();
    await waitFor(() => expect(formError()).toMatch(/^This passphrase is too weak: /));
    expect(mock.callsTo("POST", "/api/vault")).toHaveLength(0);
    expect(first.disabled).toBe(false);
  });

  it("accepts a fair passphrase with a warning, sending exactly the checked value", async () => {
    const { mock, user, first, second, create } = await openCreate();
    await user.type(first, "summer2024!!");
    await user.type(second, "summer2024!!");
    expect(await screen.findByText("Strength: Fair")).toBeTruthy();
    expect(screen.getByText(/Fair is accepted, but an attacker with many computers and a copy of your vault file/)).toBeTruthy();
    expect(screen.getByText(/try “Suggest a passphrase”/)).toBeTruthy();
    expect(
      screen.getByText(
        "If someone stole your vault file, guessing this passphrase would take about 2 years on one computer, " +
          "or about 1 hour with 10 000 computers.",
      ),
    ).toBeTruthy();
    expect(screen.getByText(/^Assumes every guess costs one Argon2id run with 1 GiB of memory.*estimated by zxcvbn\.$/)).toBeTruthy();
    await create();
    await waitForVault();
    expect(mock.callsTo("POST", "/api/vault")).toHaveLength(1);
    expect(text(parseUnlockFrame(mock.callsTo("POST", "/api/vault")[0]!.body).passphrase)).toBe("summer2024!!");
  });

  it("rates a random 14-character password strong, not very strong, without a contradiction", async () => {
    const { user, first } = await openCreate();
    await user.type(first, "Xk9#mQ2vL7pR4z");
    expect(await screen.findByText("Strength: Strong")).toBeTruthy();
    expect(screen.queryByText(/Fair is accepted/)).toBeNull();
    expect(screen.getByText(/would take millions of years on one computer, or about 160 years with 10 000/)).toBeTruthy();
    // a single "word": the words line is a tip, never an unmet requirement next to "Strong"
    expect(wordsTip().className).toBe("tip");
    expect(wordsTip().textContent).toMatch(/^Tip: 6 or more random words/);
    expect(screen.getByText(/At least 12 characters/).closest("li")!.className).toBe("ok");
  });

  it("rates several random words very strong; the meter describes the field and is announced after a pause", async () => {
    const { user, first } = await openCreate();
    expect(screen.getByText(/Strength: type a passphrase, or let the app suggest one/)).toBeTruthy();
    expect(screen.getByText(/At least 12 characters/).closest("li")!.className).toBe("");
    await user.type(first, "a much better passphrase");
    const label = await screen.findByText("Strength: Very strong");
    const described = first.getAttribute("aria-describedby")!.split(" ").map((id) => document.getElementById(id)!);
    expect(described.some((element) => element.contains(label))).toBe(true);
    expect(label.closest("[aria-live]")).toBeNull(); // the time changes with every key: not read out each time
    await waitFor(() =>
      expect(announced()).toMatch(/^Strength: Very strong\. If someone stole your vault file, .*thousands of years/),
    );
    expect(announced()).not.toContain("a much better passphrase");
    expect(screen.queryByText(/too easy to guess/)).toBeNull();
    expect(screen.queryByText(/Fair is accepted/)).toBeNull();
    expect(wordsTip().className).toBe("tip");
    expect(screen.getByText(/With a key file \(below\)/)).toBeTruthy(); // create screen only
    expect(screen.getByText(/Nobody can recover your master passphrase/)).toBeTruthy();
  });
});

describe("new master passphrase: suggestion", () => {
  it("fills both fields, shows the passphrase with its exact strength and creates the vault with it", async () => {
    const { mock, user, first, second, create } = await openCreate();
    await user.click(screen.getByRole("button", { name: "Suggest a passphrase" }));
    expect(await screen.findByText(/6 random words, 77.5 bits – exact, not an estimate/)).toBeTruthy();
    expect(mock.callsTo("POST", "/api/passphrase")).toHaveLength(1);
    const suggestion = first.value;
    expect(suggestion).toMatch(SUGGESTION);
    expect(second.value).toBe(suggestion);
    expect(first.type).toBe("text"); // shown once in plain text, to be written down
    expect(second.type).toBe("password");
    expect(screen.getByText(/Write this passphrase down now/)).toBeTruthy();
    const note = document.querySelector(".suggestion-text")!;
    expect(note.textContent).toBe(suggestion); // in full, to write down
    expect(screen.getByText("Passphrases match.")).toBeTruthy();
    expect(screen.getByText(/\(6 words\)/)).toBeTruthy(); // the suggestion's count, also with t-shirt or yo-yo
    // ≈ 10^23 guesses: rated by its exact strength, with the time in words
    expect(screen.getByText("Strength: Very strong")).toBeTruthy();
    expect(
      screen.getByText(
        "If someone stole your vault file, guessing this passphrase would take longer than the age of the universe, " +
          "even with 10 000 computers.",
      ),
    ).toBeTruthy();
    expect(screen.getByText(/Possibilities counted exactly\.$/)).toBeTruthy();
    expect(wordsTip().className).toBe("tip");

    // announced without the passphrase; the note is neither announced nor part of the description
    await waitFor(() => expect(announced()).toMatch(/^Strength: Very strong, exact\. .*Suggestion filled in; shown below\.$/));
    const live = [...document.querySelectorAll("[aria-live]")];
    expect(live.some((region) => (region.textContent ?? "").includes(suggestion))).toBe(false);
    expect(note.closest("[aria-live]")).toBeNull();
    for (const describedBy of first.getAttribute("aria-describedby")!.split(" ")) {
      expect(document.getElementById(describedBy)!.contains(note)).toBe(false);
    }

    // "Hide" hides it in the note too
    await user.click(screen.getByRole("button", { name: "Hide master passphrase" }));
    expect(first.type).toBe("password");
    expect(document.querySelector(".suggestion-text")).toBeNull();
    expect(document.body.textContent).not.toContain(suggestion);
    expect(screen.getByText(/The suggestion is hidden/)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Show master passphrase" }));
    expect(document.querySelector(".suggestion-text")?.textContent).toBe(suggestion);

    await create();
    await waitForVault();
    expect(text(parseUnlockFrame(mock.callsTo("POST", "/api/vault")[0]!.body).passphrase)).toBe(suggestion);
  });

  it("can be edited or replaced; an edited suggestion is estimated like any passphrase", async () => {
    const { mock, user, first, second } = await openCreate();
    await user.click(screen.getByRole("button", { name: "Suggest a passphrase" }));
    await screen.findByText(/exact, not an estimate/);
    const firstSuggestion = first.value;

    await user.click(screen.getByRole("button", { name: "Suggest a passphrase" }));
    await waitFor(() => expect(first.value).not.toBe(firstSuggestion));
    expect(second.value).toBe(first.value);
    expect(mock.callsTo("POST", "/api/passphrase")).toHaveLength(2);

    await user.type(first, "-mine");
    await waitFor(() => expect(screen.queryByText(/exact, not an estimate/)).toBeNull());
    expect(document.querySelector(".suggestion-text")).toBeNull();
    expect(await screen.findByText(/^Strength: (Strong|Very strong)$/)).toBeTruthy();
    expect(screen.getByText("Passphrases do not match yet.")).toBeTruthy();
  });

  it("locks both fields while the suggestion is on its way", async () => {
    const { user, first, second } = await openCreate();
    let answer: (value: { passphrase: string; words: number; bits: number }) => void = () => undefined;
    vi.spyOn(api, "suggestPassphrase").mockReturnValue(new Promise((resolve) => (answer = resolve)));
    await user.click(screen.getByRole("button", { name: "Suggest a passphrase" }));
    expect(first.disabled && second.disabled).toBe(true);
    expect((screen.getByRole("button", { name: "Suggest a passphrase" }) as HTMLButtonElement).disabled).toBe(true);
    await act(async () => answer({ passphrase: "abacus-zoom-abdomen-abacus-zoom-abdomen", words: 6, bits: 77.5 }));
    expect(first.disabled || second.disabled).toBe(false);
    expect(second.value).toBe("abacus-zoom-abdomen-abacus-zoom-abdomen");
  });

  it("works in the change master passphrase dialog", async () => {
    const mock = installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: /Security/ }));
    const dialog = await screen.findByRole("dialog", { name: "Security" });
    await user.click(within(dialog).getByRole("button", { name: "Change master passphrase" }));
    expect(within(dialog).queryByText(/With a key file \(below\)/)).toBeNull();

    await user.type(within(dialog).getByLabelText("Current master passphrase"), SAMPLE_MASTER);
    await user.click(within(dialog).getByRole("button", { name: "Suggest a passphrase" }));
    await within(dialog).findByText(/6 random words, 77.5 bits/);
    const suggestion = (within(dialog).getByLabelText("New master passphrase") as HTMLInputElement).value;
    expect(suggestion).toMatch(SUGGESTION);
    await user.click(within(dialog).getByRole("button", { name: "Change master passphrase" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const [call] = mock.callsTo("POST", "/api/vault/master");
    expect(parseSecretFrame(call!.body, 3).map(text)).toEqual(["", SAMPLE_MASTER, suggestion]);
  });

  it("refuses a weak new master passphrase in the dialog", async () => {
    const mock = installMock();
    const user = userEvent.setup();
    renderApp();
    await waitForVault();
    await user.click(screen.getByRole("button", { name: /Security/ }));
    const dialog = await screen.findByRole("dialog", { name: "Security" });
    await user.click(within(dialog).getByRole("button", { name: "Change master passphrase" }));
    await user.type(within(dialog).getByLabelText("Current master passphrase"), SAMPLE_MASTER);
    await user.type(within(dialog).getByLabelText("New master passphrase"), "qwertyuiop12");
    await user.type(within(dialog).getByLabelText("Repeat new master passphrase"), "qwertyuiop12");
    await user.click(within(dialog).getByRole("button", { name: "Change master passphrase" }));
    await waitFor(() => expect(formError()).toMatch(/^This passphrase is too weak: /));
    expect(mock.callsTo("POST", "/api/vault/master")).toHaveLength(0);
  });
});
