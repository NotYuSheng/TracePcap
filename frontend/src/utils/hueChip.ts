import type { CSSProperties } from 'react';

/** A stable hue (0–359) for a string, so the same name always gets the same colour. */
export function stringHue(s: string): number {
  let h = 0;
  for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) & 0xffffffff;
  return Math.abs(h) % 360;
}

/**
 * A muted chip coloured by the string's hue. Saturation and lightness come from the
 * --hue-chip-* theme tokens, so the chip is a pale tint in light mode and a deep one in dark.
 */
export function hashBadgeStyle(s: string): CSSProperties {
  const hue = stringHue(s);
  return {
    '--badge-hue': hue,
    background: `hsl(${hue} var(--hue-chip-bg))`,
    color: `hsl(${hue} var(--hue-chip-fg))`,
    border: `1px solid hsl(${hue} var(--hue-chip-border))`,
  } as CSSProperties;
}
