import { describe, expect, it, vi } from "vitest";
import { canReadQrCodes, QrUnsupported, readQrCode } from "./qr";

function stub(formats: string[] | null, codes: { rawValue: string }[] = []) {
  const Detector = class {
    detect = async () => codes;
  };
  vi.stubGlobal("BarcodeDetector", formats === null ? Detector : Object.assign(Detector, { getSupportedFormats: async () => formats }));
  vi.stubGlobal("createImageBitmap", vi.fn(async () => ({ close: () => undefined })));
}

describe("QR codes from an image", () => {
  it("cannot be read without a BarcodeDetector", async () => {
    vi.stubGlobal("BarcodeDetector", undefined);
    expect(await canReadQrCodes()).toBe(false);
    await expect(readQrCode(new Blob([]))).rejects.toBeInstanceOf(QrUnsupported);
  });

  it("cannot be read by a detector without the qr_code format", async () => {
    stub([]);
    expect(await canReadQrCodes()).toBe(false);
    await expect(readQrCode(new Blob([]))).rejects.toBeInstanceOf(QrUnsupported);
    stub(["ean_13"]);
    expect(await canReadQrCodes()).toBe(false);
    stub(null); // no getSupportedFormats: nothing known, nothing offered
    expect(await canReadQrCodes()).toBe(false);
  });

  it("prefers an otpauth:// code and answers null for an image without one", async () => {
    stub(["qr_code"], [{ rawValue: "https://example.com" }, { rawValue: "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP" }]);
    expect(await canReadQrCodes()).toBe(true);
    expect(await readQrCode(new Blob([]))).toBe("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP");
    stub(["qr_code"], []);
    expect(await readQrCode(new Blob([]))).toBeNull();
  });
});
