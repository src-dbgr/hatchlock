// Reads the QR code of a one-time code from a local image with the browser's own BarcodeDetector
// (Shape Detection API): no library, no network, the image never leaves the page. Browsers without
// it, or whose detector cannot read QR codes (Firefox, Safari, Chrome on Windows and Linux at the
// time of writing), offer paste only.

interface DetectedBarcode {
  rawValue: string;
}

interface BarcodeDetectorLike {
  detect(source: ImageBitmap): Promise<DetectedBarcode[]>;
}

type BarcodeDetectorConstructor = (new (options?: { formats: string[] }) => BarcodeDetectorLike) & {
  getSupportedFormats?: () => Promise<string[]>;
};

/** The browser has no QR reader after all (the picker should not have been offered). */
export class QrUnsupported extends Error {
  constructor() {
    super("This browser cannot read QR codes");
    this.name = "QrUnsupported";
  }
}

function detectorConstructor(): BarcodeDetectorConstructor | null {
  const ctor = (globalThis as { BarcodeDetector?: unknown }).BarcodeDetector;
  return typeof ctor === "function" && typeof globalThis.createImageBitmap === "function" ? (ctor as BarcodeDetectorConstructor) : null;
}

/**
 * Whether this browser can read QR codes from an image without a library: a BarcodeDetector whose
 * supported formats include "qr_code" (a detector may exist and support none, e.g. without the
 * platform's barcode service).
 */
export async function canReadQrCodes(): Promise<boolean> {
  const Detector = detectorConstructor();
  if (Detector === null) return false;
  try {
    const formats = (await Detector.getSupportedFormats?.()) ?? [];
    return formats.includes("qr_code");
  } catch {
    return false;
  }
}

/**
 * The text of the QR code in the image: an otpauth:// address if there is one, else the first code
 * found; null if the image has none. Throws QrUnsupported if the browser cannot read QR codes, and
 * another error if it cannot read the image.
 */
export async function readQrCode(image: Blob): Promise<string | null> {
  const Detector = detectorConstructor();
  if (Detector === null || !(await canReadQrCodes())) throw new QrUnsupported();
  const bitmap = await createImageBitmap(image);
  try {
    const codes = await new Detector({ formats: ["qr_code"] }).detect(bitmap);
    return codes.find((c) => c.rawValue.toLowerCase().startsWith("otpauth://"))?.rawValue ?? codes[0]?.rawValue ?? null;
  } finally {
    bitmap.close();
  }
}
