import React from "react";

interface Props {
  className?: string;
}

/** Custom geometric Mantis emblem — no background box, crisp SVG strokes and facets. */
export const MantisLogo: React.FC<Props> = ({ className = "w-9 h-9" }) => (
  <svg
    viewBox="0 0 64 64"
    fill="none"
    xmlns="http://www.w3.org/2000/svg"
    className={className}
    aria-label="Mantis logo"
  >
    {/* Antennae */}
    <path
      d="M24 18L13 7M40 18L51 7"
      stroke="#0F766E"
      strokeWidth="3.2"
      strokeLinecap="round"
    />
    {/* Angular mantis head shield */}
    <path
      d="M12 22L32 14L52 22L44 43L32 56L20 43L12 22Z"
      fill="#0F766E"
    />
    {/* Inner geometric facet */}
    <path
      d="M32 14L52 22L44 43L32 56V14Z"
      fill="#0D9488"
    />
    {/* Compound eyes */}
    <path d="M16 25L26 29L22 36L15 31L16 25Z" fill="#CCFBF1" />
    <path d="M48 25L38 29L42 36L49 31L48 25Z" fill="#CCFBF1" />
    {/* Center mandibles / spine accent */}
    <path
      d="M32 34V49"
      stroke="#99F6E4"
      strokeWidth="2.4"
      strokeLinecap="round"
    />
  </svg>
);
