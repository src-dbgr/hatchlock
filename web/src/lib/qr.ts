// Reads the QR code of a one-time code from a local image with the browser's own BarcodeDetector
// (Shape Detection API): no library, no network, the image never leaves the page. Browsers without
// it (Firefox, Safari, Chrome on Windows and Linux at the time of writing) offer paste only.

interface DetectedBarcode {
  rawValue: string;
}

interface BarcodeDetectorLike {
  detect(source: ImageBitmap): Promise<DetectedBarcode[]>;
}

type BarcodeDetectorConstructor = (new (options?: { formats: string[] }) => BarcodeDetectorLike) & {
  getSupportedFormats?: () => Promise<string[]>;
};

function detectorConstructor(): BarcodeDetectorConstructor | null {
  const ctor = (globalThis as { BarcodeDetector?: unknown }).BarcodeDetector;
  return typeof ctor === "function" && typeof globalThis.createImageBitmap === "function" ? (ctor as BarcodeDetectorConstructor) : null;
}

/** Whether this browser can read QR codes from an image without a library. */
export function canReadQrCodes(): boolean {
  return detectorConstructor() !== null;
}

/**
 * The text of the QR code in the image: an otpauth:// address if there is one, else the first code
 * found; null if there is none. Throws if the browser cannot read the image or QR codes.
 */
export async function readQrCode(image: Blob): Promise<string | null> {
  const Detector = detectorConstructor();
  if (Detector === null) throw new Error("QR codes cannot be read in this browser");
  const formats = (await Detector.getSupportedFormats?.()) ?? ["qr_code"];
  if (!formats.includes("qr_code")) throw new Error("QR codes cannot be read in this browser");
  const bitmap = await createImageBitmap(image);
  try {
    const codes = await new Detector({ formats: ["qr_code"] }).detect(bitmap);
    return codes.find((c) => c.rawValue.toLowerCase().startsWith("otpauth://"))?.rawValue ?? codes[0]?.rawValue ?? null;
  } finally {
    bitmap.close();
  }
}
