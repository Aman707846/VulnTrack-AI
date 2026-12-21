"use client";

export default function BrandLogo({ size = 40, showText = true, subtitle = "Cyber Surveillance & Threat AI" }) {
  return (
    <span className="inline-flex min-w-0 items-center gap-3">
      <span
        style={{ width: size, height: size }}
        className="relative grid shrink-0 place-items-center rounded-2xl border border-[rgba(115,240,207,0.28)] bg-[linear-gradient(135deg,rgba(115,240,207,0.18),rgba(99,102,241,0.26))] shadow-[0_10px_28px_rgba(115,240,207,0.18)]"
      >
        <svg
          width={Math.round(size * 0.62)}
          height={Math.round(size * 0.62)}
          viewBox="0 0 32 32"
          fill="none"
          aria-hidden="true"
        >
          <path
            d="M16 2.5L27 6.8V15.2C27 22.1 22.2 27.6 16 29.5C9.8 27.6 5 22.1 5 15.2V6.8L16 2.5Z"
            stroke="#73F0CF"
            strokeWidth="2.1"
            fill="rgba(115,240,207,0.1)"
          />
          <path
            d="M10.5 13.5L14.8 20.5L21.8 11"
            stroke="#EFF4FF"
            strokeWidth="2.3"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
          <circle cx="22" cy="11" r="2.2" fill="#73F0CF" />
        </svg>
      </span>
      {showText ? (
        <span className="min-w-0">
          <strong className="block truncate text-base font-bold tracking-[-0.02em] text-white">
            VulnTrack AI
          </strong>
          {subtitle ? (
            <small className="block truncate text-[0.76rem] text-vt-muted">{subtitle}</small>
          ) : null}
        </span>
      ) : null}
    </span>
  );
}
