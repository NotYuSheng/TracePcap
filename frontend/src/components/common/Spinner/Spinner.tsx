import { Loader2 } from 'lucide-react';
import { cn } from '@/lib/utils';

interface SpinnerProps {
  /** `border` spins a ring; `grow` pulses a dot. */
  animation?: 'border' | 'grow';
  size?: 'sm';
  className?: string;
  style?: React.CSSProperties;
  role?: string;
  /** Announced to assistive technology; the spinner graphic itself is decorative. */
  label?: string;
}

/**
 * The app's loading indicator. The graphic is decorative (aria-hidden); the status lives in a
 * visually hidden label beside it, which is what reaches assistive technology (#723).
 */
export function Spinner({
  animation = 'border',
  size,
  className,
  style,
  role,
  label,
}: SpinnerProps) {
  const graphic =
    animation === 'grow' ? (
      <span
        data-slot="spinner"
        data-animation="grow"
        className={cn(
          'inline-block animate-pulse rounded-full bg-current align-middle',
          size === 'sm' ? 'size-3' : 'size-6',
          className
        )}
        style={style}
        aria-hidden="true"
      />
    ) : (
      <Loader2
        data-slot="spinner"
        data-animation="border"
        className={cn(
          'inline-block animate-spin align-middle',
          size === 'sm' ? 'size-4' : 'size-7',
          className
        )}
        style={style}
        aria-hidden="true"
      />
    );
  return (
    <span role={role ?? 'status'} className="inline-flex items-center">
      {graphic}
      <span className="sr-only">{label ?? 'Loading…'}</span>
    </span>
  );
}
