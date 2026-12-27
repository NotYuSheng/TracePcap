/**
 * The text colour to put on a solid background colour: white on dark colours, near-black on
 * light ones (amber, yellow, lime), by WCAG relative luminance. Accepts #rgb / #rrggbb; anything
 * else gets white, the old default.
 */
export function readableTextOn(bg: string | undefined): string {
  const m = /^#([0-9a-f]{3}|[0-9a-f]{6})$/i.exec(bg?.trim() ?? '');
  if (!m) return '#fff';
  const hex = m[1].length === 3 ? [...m[1]].map(c => c + c).join('') : m[1];
  const [r, g, b] = [0, 2, 4].map(i => {
    const v = parseInt(hex.slice(i, i + 2), 16) / 255;
    return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
  });
  const L = 0.2126 * r + 0.7152 * g + 0.0722 * b;
  // Contrast against white (1.05 / (L + 0.05)) vs against #1a1a1a (≈ (L + 0.05) / 0.06).
  return 1.05 / (L + 0.05) >= (L + 0.05) / 0.06 ? '#fff' : '#1a1a1a';
}
