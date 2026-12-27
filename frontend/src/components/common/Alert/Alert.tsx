import { forwardRef, type ComponentProps, type ReactNode } from 'react';
import { X } from 'lucide-react';
import { cn } from '@/lib/utils';

type Variant = 'danger' | 'warning' | 'info' | 'success' | 'secondary' | 'primary' | 'light';

const TONES: Record<Variant, string> = {
  danger: 'border-destructive/40 bg-destructive/10 [&_a]:text-destructive',
  warning: 'border-warning/50 bg-warning/15',
  info: 'border-info/40 bg-info/10',
  success: 'border-success/40 bg-success/10',
  secondary: 'border-border bg-muted',
  primary: 'border-primary/40 bg-primary/10',
  light: 'border-border bg-card',
};

export interface AlertProps extends Omit<ComponentProps<'div'>, 'title'> {
  variant?: Variant;
  /** Shows a × that calls onClose. */
  dismissible?: boolean;
  onClose?: () => void;
  /** Renders nothing when false. Defaults to shown. */
  show?: boolean;
  children?: ReactNode;
}

/**
 * A message box tinted by its variant: danger, warning, info, success, secondary. Same props as the
 * SGDS Alert it replaces, so callers keep `variant`, `dismissible` and `onClose`.
 */
const AlertBase = forwardRef<HTMLDivElement, AlertProps>(function Alert(
  { variant = 'info', dismissible, onClose, show = true, className, children, role, ...rest },
  ref
) {
  if (!show) return null;
  return (
    <div
      ref={ref}
      role={role ?? 'alert'}
      data-slot="alert"
      data-variant={variant}
      className={cn(
        'relative mb-4 rounded-lg border px-4 py-3 text-sm text-foreground',
        TONES[variant],
        dismissible && 'pr-10',
        className
      )}
      {...rest}
    >
      {children}
      {dismissible && (
        <button
          type="button"
          aria-label="Close"
          onClick={onClose}
          className="absolute top-2.5 right-2.5 rounded-sm p-0.5 opacity-60 transition-opacity hover:opacity-100 focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
        >
          <X className="size-4" aria-hidden="true" />
        </button>
      )}
    </div>
  );
});

function AlertHeading({ className, ...props }: ComponentProps<'h4'>) {
  return <h4 className={cn('mb-1 text-base font-semibold', className)} {...props} />;
}

function AlertLink({ className, ...props }: ComponentProps<'a'>) {
  return <a className={cn('font-semibold underline underline-offset-2', className)} {...props} />;
}

export const Alert = Object.assign(AlertBase, { Heading: AlertHeading, Link: AlertLink });
