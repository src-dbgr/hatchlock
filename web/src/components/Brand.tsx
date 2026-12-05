export function BrandMark() {
  return (
    <svg className="brand-mark" viewBox="0 0 32 32" width="28" height="28" aria-hidden="true" focusable="false">
      <rect x="1" y="1" width="30" height="30" rx="9" className="brand-mark-bg" />
      {/* Egg-shaped padlock (same mark as web/public/favicon.svg): shackle, a tile-coloured
          outline that tucks the shackle behind the egg, then the egg with the keyhole cut out. */}
      <path d="M11.8 15.7V9.7A4.2 4.2 0 0 1 20.2 9.7V15.7" className="brand-mark-shackle" />
      <path d="M16 11.5C20.2 11.5 23.4 16.27 23.4 20.62C23.4 24.75 20.2 28 16 28C11.8 28 8.6 24.75 8.6 20.62C8.6 16.27 11.8 11.5 16 11.5Z" className="brand-mark-gap" />
      <path d="M16 11.5C20.2 11.5 23.4 16.27 23.4 20.62C23.4 24.75 20.2 28 16 28C11.8 28 8.6 24.75 8.6 20.62C8.6 16.27 11.8 11.5 16 11.5ZM14.85 20.43A2.6 2.6 0 1 1 17.15 20.43L17.9 24.2H14.1Z" className="brand-mark-fg" />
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
