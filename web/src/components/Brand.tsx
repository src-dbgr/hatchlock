export function BrandMark() {
  return (
    <svg className="brand-mark" viewBox="0 0 32 32" width="28" height="28" aria-hidden="true" focusable="false">
      <rect x="1" y="1" width="30" height="30" rx="9" className="brand-mark-bg" />
      {/* Egg with a keyhole cut out (same mark as web/public/favicon.svg). */}
      <path
        d="M16 6.5C20.5 6.5 24 12.3 24 17.6C24 22.6 20.5 26.5 16 26.5C11.5 26.5 8 22.6 8 17.6C8 12.3 11.5 6.5 16 6.5ZM14.75 16.95A2.75 2.75 0 1 1 17.25 16.95L18 21.5H14Z"
        className="brand-mark-fg"
      />
    </svg>
  );
}

export function Brand() {
  return (
    <span className="brand">
      <BrandMark />
      <span className="brand-name">Hatchlock</span>
    </span>
  );
}
