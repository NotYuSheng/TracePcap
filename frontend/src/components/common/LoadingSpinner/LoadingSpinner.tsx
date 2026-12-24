import { Loader2 } from 'lucide-react';
import { cn } from '@/lib/utils';

interface LoadingSpinnerProps {
  size?: 'small' | 'medium' | 'large';
  message?: string;
  fullPage?: boolean;
}

const SIZE = { small: 'size-6', medium: 'size-10', large: 'size-14' };

/** A centred spinner with an optional message under it; `fullPage` gives it a page's height. */
export const LoadingSpinner = ({
  size = 'medium',
  message,
  fullPage = false,
}: LoadingSpinnerProps) => (
  <div
    className={cn(
      'flex flex-col items-center justify-center gap-4',
      fullPage ? 'min-h-[400px]' : 'p-8'
    )}
  >
    <span role="status">
      <Loader2 className={cn('animate-spin text-primary', SIZE[size])} aria-hidden="true" />
      <span className="sr-only">Loading...</span>
    </span>
    {message && <p className="m-0 text-[0.95rem] text-muted-foreground">{message}</p>}
  </div>
);
