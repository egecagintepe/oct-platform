export function SentinelLogo({ size = 32 }: { size?: number }) {
  return (
    <svg
      aria-hidden
      width={size}
      height={size}
      viewBox="0 0 36 40"
      fill="currentColor"
    >
      <path d="M18 0 35 7v7L18 7 8 11v4l20 8v7L1 19V7z" />
      <path d="M35 17v9Q31 35 18 40 4 33 1 22l10 4 7 6q8-4 10-10v-8z" />
    </svg>
  );
}
