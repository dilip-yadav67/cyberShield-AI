// "DY" monogram for Dilip Yadav. Replace this component (or public/favicon.svg) with your own logo file if you have one.
export default function DYLogo({ size = 40 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 40 40" role="img" aria-label="Dilip Yadav logo">
      <defs><linearGradient id="dyg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stopColor="#3b82f6" /><stop offset="1" stopColor="#7c3aed" /></linearGradient></defs>
      <rect width="40" height="40" rx="10" fill="url(#dyg)" />
      <g fill="none" stroke="#fff" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round"><path d="M8 12v16h4.5a8 8 0 0 0 0-16z" /><path d="M22 12l5 8 5-8M27 20v8" /></g>
    </svg>
  )
}
