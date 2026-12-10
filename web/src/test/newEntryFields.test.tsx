// @vitest-environment jsdom
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { parseSecretFrame } from "../lib/secretFrame";
import { escape, formError, installMock, renderApp, text, waitForVault } from "./harness";

/** RFC 6238 seed "12345678901234567890" in base32. */
const KEY = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

async function openNewEntry() {
  const user = userEvent.setup();
  renderApp();
  await waitForVault();
  await screen.findByText("github.com");
  await user.click(screen.getAllByRole("button", { name: /New entry/ })[0]!);
  const dialog = await screen.findByRole("dialog", { name: "New entry" });
  return { user, dialog };
}

const row = (dialog: HTMLElement, n: number) => within(within(dialog).getByRole("group", { name: `Field ${n}` }));

describe("fields, tags, favourite and expiry in the New entry dialog", () => {
  it("starts without extra fields and keeps the options of a login closed", async () => {
    installMock();
    const { user, dialog } = await openNewEntry();
    const toggle = within(dialog).getByRole("button", { name: /More options/ });
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    await user.click(toggle);
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
    expect(within(dialog).queryByRole("group", { name: "Field 1" })).toBeNull();
    expect(within(dialog).getByRole("button", { name: /Add field/ })).toBeTruthy();
  });

  it("creates a login with tags, favourite, expiry and fields in one request; secrets only in the frame", async () => {
    const mock = installMock();
    const { user, dialog } = await openNewEntry();
    await user.type(within(dialog).getByLabelText("Site"), "bank.example");
    await user.type(within(dialog).getByLabelText(/^Username/), "jane");
    await user.click(within(dialog).getByRole("button", { name: /More options/ }));
    await user.type(within(dialog).getByLabelText(/^Tags/), "bank, work");
    await user.type(within(dialog).getByLabelText(/^Expires/), "2030-01");
    await user.click(within(dialog).getByLabelText(/Favourite/));

    const add = within(dialog).getByRole("button", { name: /Add field/ });
    await user.click(add);
    expect(document.activeElement).toBe(row(dialog, 1).getByLabelText("Kind of field")); // focus on the new row
    await user.type(row(dialog, 1).getByLabelText(/^Label/), "Customer no.");
    await user.type(row(dialog, 1).getByLabelText(/^Value/), "4711");

    await user.click(add);
    await user.selectOptions(row(dialog, 2).getByLabelText("Kind of field"), "hidden");
    await user.type(row(dialog, 2).getByLabelText(/^Label/), "PIN");
    const pin = row(dialog, 2).getByLabelText("Hidden value") as HTMLInputElement;
    expect(pin.type).toBe("password"); // masked
    await user.type(pin, "8642");
    await user.click(row(dialog, 2).getByRole("button", { name: "Show hidden value" }));
    expect(pin.type).toBe("text");

    await user.click(add);
    await user.selectOptions(row(dialog, 3).getByLabelText("Kind of field"), "date");
    await user.type(row(dialog, 3).getByLabelText(/^Label/), "Gone");
    await user.type(row(dialog, 3).getByLabelText(/^Date/), "2020-01-01");

    await user.click(add);
    await user.selectOptions(row(dialog, 4).getByLabelText("Kind of field"), "totp");
    await user.type(row(dialog, 4).getByLabelText("Key or otpauth:// address"), KEY);

    await user.click(add);
    await user.selectOptions(row(dialog, 5).getByLabelText("Kind of field"), "date");
    await user.type(row(dialog, 5).getByLabelText(/^Label/), "Since");
    await user.type(row(dialog, 5).getByLabelText(/^Date/), "05/21");

    // the date field "Gone" is removed again; the rows after it move up
    await user.click(row(dialog, 3).getByRole("button", { name: "Remove Gone" }));
    expect(within(dialog).queryByRole("group", { name: "Field 5" })).toBeNull();
    expect(document.activeElement).toBe(row(dialog, 3).getByLabelText("Kind of field"));

    await user.click(within(dialog).getByRole("button", { name: "Create entry" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    const calls = mock.callsTo("POST", "/api/entries/login");
    expect(calls).toHaveLength(1);
    const [json, password, pinValue, key] = parseSecretFrame(calls[0]!.body, 4).map(text);
    const body = JSON.parse(json!);
    expect(body).toMatchObject({
      title: "bank.example",
      username: "jane",
      tags: ["bank", "work"],
      favorite: true,
      expires: "2030-01",
      reprompt: false,
      policy: { length: 32 },
    });
    expect(body.fields).toEqual([
      { kind: "text", label: "Customer no.", role: "", value: "4711" },
      { kind: "hidden", label: "PIN", role: "", value: null },
      { kind: "totp", label: "", role: "", value: null },
      { kind: "date", label: "Since", role: "", value: "2021-05" },
    ]);
    expect(password).toBe("");
    expect(pinValue).toBe("8642");
    expect(key).toBe(KEY);
    expect(json).not.toContain("8642");
    expect(json).not.toContain(KEY);

    // the new login is listed with its details
    const id = mock.server.dir.current.idOf("bank.example");
    const details = mock.server.dir.current.getDetails(id);
    expect(details.fields.map((f) => f.label)).toEqual(["Customer no.", "PIN", "", "Since"]);
    expect(details.tags).toEqual(["bank", "work"]);
  });

  it("creates a login with several websites, the main one first", async () => {
    const mock = installMock();
    const { user, dialog } = await openNewEntry();
    await user.type(within(dialog).getByLabelText("Site"), "shop.example");
    await user.type(within(dialog).getByLabelText("Main website"), "https://shop.example/login");
    await user.click(within(dialog).getByRole("button", { name: /Add website/ }));
    await user.type(within(dialog).getByLabelText("Website 2"), "https://checkout.shop.example");
    await user.click(within(dialog).getByRole("button", { name: /Add website/ }));
    await user.click(within(dialog).getByRole("button", { name: "Create entry" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    const calls = mock.callsTo("POST", "/api/entries/login");
    expect(calls).toHaveLength(1);
    const [json] = parseSecretFrame(calls[0]!.body, 2).map(text);
    expect(JSON.parse(json!).urls).toEqual(["https://shop.example/login", "https://checkout.shop.example"]); // the empty row is left out
  });

  it("sends a saved password and the field values in their order", async () => {
    const mock = installMock();
    const { user, dialog } = await openNewEntry();
    await user.type(within(dialog).getByLabelText("Site"), "shop.example");
    await user.click(within(dialog).getByRole("radio", { name: /Save an existing password/ }));
    await user.type(within(dialog).getByLabelText("Existing password"), "my old secret");
    await user.click(within(dialog).getByRole("button", { name: /More options/ }));
    await user.click(within(dialog).getByRole("button", { name: /Add field/ }));
    await user.selectOptions(row(dialog, 1).getByLabelText("Kind of field"), "hidden");
    await user.type(row(dialog, 1).getByLabelText("Hidden value"), "answer");
    await user.click(within(dialog).getByRole("button", { name: "Save entry" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    const [json, password, hidden] = parseSecretFrame(mock.callsTo("POST", "/api/entries/login")[0]!.body, 3).map(text);
    expect(JSON.parse(json!)).toMatchObject({ title: "shop.example", policy: null, fields: [{ kind: "hidden" }] });
    expect(password).toBe("my old secret");
    expect(hidden).toBe("answer");
  });

  it("refuses an empty hidden value or an invalid date before anything is sent, and drops an untouched row", async () => {
    const mock = installMock();
    const { user, dialog } = await openNewEntry();
    await user.type(within(dialog).getByLabelText("Site"), "x.example");
    await user.click(within(dialog).getByRole("button", { name: /More options/ }));
    const add = within(dialog).getByRole("button", { name: /Add field/ });
    await user.click(add); // left empty: not sent
    await user.click(add);
    await user.selectOptions(row(dialog, 2).getByLabelText("Kind of field"), "hidden");
    await user.type(row(dialog, 2).getByLabelText(/^Label/), "PIN");
    await user.click(within(dialog).getByRole("button", { name: "Create entry" }));
    expect(formError()).toBe("PIN: enter the hidden value, or remove the field.");

    await user.selectOptions(row(dialog, 2).getByLabelText("Kind of field"), "date");
    await user.type(row(dialog, 2).getByLabelText(/^Date/), "tomorrow");
    await user.click(within(dialog).getByRole("button", { name: "Create entry" }));
    expect(formError()).toBe("PIN: enter a date as YYYY-MM-DD, YYYY-MM or MM/YY.");
    expect(mock.callsTo("POST", "/api/entries/login")).toHaveLength(0);

    await user.clear(row(dialog, 2).getByLabelText(/^Date/));
    await user.type(row(dialog, 2).getByLabelText(/^Date/), "2024-02-29");
    await user.click(within(dialog).getByRole("button", { name: "Create entry" }));
    await waitFor(() => expect(mock.callsTo("POST", "/api/entries/login")).toHaveLength(1));
    const [json] = parseSecretFrame(mock.callsTo("POST", "/api/entries/login")[0]!.body, 2).map(text);
    expect(JSON.parse(json!).fields).toEqual([{ kind: "date", label: "PIN", role: "", value: "2024-02-29" }]);
  });

  it("marks the dialog dirty once a field is added and filled", async () => {
    installMock();
    const { user, dialog } = await openNewEntry();
    await user.click(within(dialog).getByRole("button", { name: /More options/ }));
    await user.click(within(dialog).getByRole("button", { name: /Add field/ }));
    await user.type(row(dialog, 1).getByLabelText(/^Value/), "something");
    escape(dialog as HTMLElement);
    expect(within(dialog).getByText(/Discard your changes\?/)).toBeTruthy();
  });

  it("adds fields of its own to another kind, after its built-in fields", async () => {
    const mock = installMock();
    const { user, dialog } = await openNewEntry();
    await user.selectOptions(within(dialog).getByLabelText("Kind"), "other");
    await user.type(within(dialog).getByLabelText("Title"), "Gym");
    await user.click(within(dialog).getByRole("button", { name: /Add field/ }));
    await user.type(row(dialog, 1).getByLabelText(/^Label/), "Locker");
    await user.type(row(dialog, 1).getByLabelText(/^Value/), "117");
    await user.click(within(dialog).getByRole("button", { name: /Add field/ }));
    await user.selectOptions(row(dialog, 2).getByLabelText("Kind of field"), "hidden");
    await user.type(row(dialog, 2).getByLabelText(/^Label/), "Combination");
    await user.type(row(dialog, 2).getByLabelText("Hidden value"), "4-19-27");
    await user.click(within(dialog).getByRole("button", { name: "Create entry" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    const [json, combination] = parseSecretFrame(mock.callsTo("POST", "/api/entries/kinds")[0]!.body, 2).map(text);
    expect(JSON.parse(json!).fields).toEqual([
      { kind: "text", label: "Locker", role: "", value: "117" },
      { kind: "hidden", label: "Combination", role: "", value: null },
    ]);
    expect(combination).toBe("4-19-27");
  });
});
