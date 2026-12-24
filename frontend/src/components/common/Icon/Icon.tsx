import type { LucideProps } from 'lucide-react';
import { iconFor } from './icons';

interface IconProps extends Omit<LucideProps, 'name'> {
  /** An app icon name, e.g. `server` or `bi-server`. */
  name: string | null | undefined;
}

/** An icon named by data. Decorative unless given an aria-label. */
export function Icon({ name, ...props }: IconProps) {
  const Glyph = iconFor(name);
  return <Glyph aria-hidden={props['aria-label'] ? undefined : true} {...props} />;
}
