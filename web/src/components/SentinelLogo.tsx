export function SentinelLogo({ size = 24 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      aria-hidden="true"
    >
      <path
        d="M16 3L5 7.5V15.5C5 22.3 9.7 28.4 16 30C22.3 28.4 27 22.3 27 15.5V7.5L16 3Z"
        stroke="var(--accent-primary)"
        strokeWidth="2.2"
        fill="var(--accent-soft)"
      />
      <circle cx="16" cy="15.5" r="4.5" stroke="var(--accent-primary)" strokeWidth="2" />
      <path d="M16 8.5V11M16 20V22.5M9 15.5H11.5M20.5 15.5H23" stroke="var(--accent-primary)" strokeWidth="1.8" strokeLinecap="round" />
    </svg>
  );
}
