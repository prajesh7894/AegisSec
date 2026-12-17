import { useId } from "react";

interface BrandLogoProps {
  size?: "sm" | "md" | "lg";
  className?: string;
}

/** Custom geometric AegisSec vector mark featuring an 'A' prism inside a faceted shield. */
export function BrandLogo({ size = "md", className = "" }: BrandLogoProps) {
  const uid = useId().replace(/:/g, "");
  const dim = size === "sm" ? "h-8 w-8" : size === "lg" ? "h-11 w-11" : "h-9 w-9";

  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 64 64"
      fill="none"
      aria-hidden="true"
      className={`${dim} shrink-0 drop-shadow-sm ${className}`}
    >
      <defs>
        <linearGradient id={`${uid}-bg`} x1="6" y1="4" x2="58" y2="60" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#0f172a" />
          <stop offset="100%" stopColor="#020617" />
        </linearGradient>
        <linearGradient id={`${uid}-fill`} x1="16" y1="12" x2="48" y2="54" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#38bdf8" stopOpacity="0.28" />
          <stop offset="100%" stopColor="#2563eb" stopOpacity="0.14" />
        </linearGradient>
        <linearGradient id={`${uid}-stroke`} x1="16" y1="12" x2="48" y2="54" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#7dd3fc" />
          <stop offset="55%" stopColor="#0ea5e9" />
          <stop offset="100%" stopColor="#3b82f6" />
        </linearGradient>
      </defs>
      <rect width="64" height="64" rx="16" fill={`url(#${uid}-bg)`} />
      <rect
        x="1.25"
        y="1.25"
        width="61.5"
        height="61.5"
        rx="14.75"
        stroke={`url(#${uid}-stroke)`}
        strokeOpacity="0.4"
        strokeWidth="1.5"
      />
      <path
        d="M32 11L49 18.2V31.5C49 42.4 41.7 50.2 32 53.5C22.3 50.2 15 42.4 15 31.5V18.2L32 11Z"
        fill={`url(#${uid}-fill)`}
        stroke={`url(#${uid}-stroke)`}
        strokeWidth="2.5"
        strokeLinejoin="round"
      />
      <path d="M32 18.5L42.5 40.5H36.8L32 30L27.2 40.5H21.5L32 18.5Z" fill="#f8fafc" />
      <path d="M32 34.5L35.2 38.2L32 42L28.8 38.2L32 34.5Z" fill="#38bdf8" />
    </svg>
  );
}
