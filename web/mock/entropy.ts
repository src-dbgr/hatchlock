// Exact entropy as in DESIGN.md 2.4 (inclusion–exclusion), computed in the log domain.
const CLASS_SIZES: Record<string, number> = { l: 26, u: 26, d: 10, s: 28 };

export function entropyBits(length: number, classes: string): number {
  const sizes = [...classes].map((c) => CLASS_SIZES[c] ?? 0);
  const n = sizes.reduce((a, b) => a + b, 0);
  let sum = 0;
  for (let mask = 0; mask < 1 << sizes.length; mask++) {
    let missing = 0;
    let bits = 0;
    sizes.forEach((size, i) => {
      if (mask & (1 << i)) {
        missing += size;
        bits++;
      }
    });
    sum += (bits % 2 === 0 ? 1 : -1) * Math.pow((n - missing) / n, length);
  }
  return length * Math.log2(n) + Math.log2(sum);
}
