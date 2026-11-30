export function BrandMark() {
  return (
    <svg className="brand-mark" viewBox="0 0 32 32" width="28" height="28" aria-hidden="true" focusable="false">
      <rect x="1" y="1" width="30" height="30" rx="9" className="brand-mark-bg" />
      <circle cx="12" cy="17" r="4.5" className="brand-mark-fg" />
      <path d="M15.3 13.7 23 6M20.5 8.5l2.5 2.5M18 11l1.6 1.6" className="brand-mark-fg" />
    </svg>
  );
}

export function Brand() {
  return (
    <span className="brand">
      <BrandMark />
      <span className="brand-name">Seed Perm</span>
    </span>
  );
}
