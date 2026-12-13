/**
 * SEER's mark: the radar inside the laurel, as on the landing page
 * (frontend/landing/index.html). One drawing everywhere, so the sign-in
 * screen, the sidebar and the landing page show the same logo.
 *
 * The lines take the surrounding text colour, so the mark follows the light
 * and dark themes; the green dot is the fixed accent.
 */
export default function SeerLogo({ size = 26 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 48 48"
      fill="none"
      role="img"
      aria-label="SEER"
    >
      <path d="M24 43C10 40 8 18 22.5 8" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
      <path d="M24 43C38 40 40 18 25.5 8" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
      <path
        d="M13 32q-5 1-7 5M15 22q-5-1-7-5M20 13q-4-2-5-6"
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinecap="round"
        opacity=".7"
      />
      <path
        d="M35 32q5 1 7 5M33 22q5-1 7-5M28 13q4-2 5-6"
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinecap="round"
        opacity=".7"
      />
      <circle cx="24" cy="27" r="6" stroke="currentColor" strokeWidth="1.6" />
      <line x1="24" y1="27" x2="28.5" y2="22.5" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
      <circle cx="24" cy="27" r="1.8" fill="currentColor" />
      <circle cx="28.5" cy="22.5" r="1.6" fill="#39bd87" />
    </svg>
  );
}
