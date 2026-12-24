import { forwardRef, type ComponentProps, type ReactNode } from 'react';
import { cn } from '@/lib/utils';

export interface CheckProps extends Omit<ComponentProps<'input'>, 'type'> {
  /** A checkbox, a radio button, or an on/off switch. */
  type?: 'checkbox' | 'radio' | 'switch';
  label?: ReactNode;
  /** Sits in a row with its siblings instead of on its own line. */
  inline?: boolean;
  /** Marks it invalid (sets aria-invalid). */
  isInvalid?: boolean;
}

/** A native checkbox or radio's look, for an <input> written by hand. */
export const CHECK_BOX_CLASS =
  'size-4 shrink-0 cursor-pointer accent-[var(--primary)] disabled:cursor-not-allowed disabled:opacity-50';
/** A native checkbox drawn as an on/off switch (give it role="switch"). */
export const CHECK_SWITCH_CLASS =
  'relative h-5 w-9 shrink-0 cursor-pointer appearance-none rounded-full bg-input transition-colors ' +
  'before:absolute before:top-0.5 before:left-0.5 before:size-4 before:rounded-full before:bg-background ' +
  'before:shadow-sm before:transition-transform checked:bg-primary checked:before:translate-x-4 ' +
  'focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none ' +
  'disabled:cursor-not-allowed disabled:opacity-50';

/**
 * A checkbox, radio or switch with its label, on a native input: `onChange` gets the change event
 * (`e.target.checked`), as it did under SGDS's Form.Check. The label wraps the input, so clicking
 * it toggles even without an id.
 */
export const Check = forwardRef<HTMLInputElement, CheckProps>(function Check(
  { type = 'checkbox', label, inline, isInvalid, className, ...input },
  ref
) {
  const control = (
    <input
      ref={ref}
      type={type === 'switch' ? 'checkbox' : type}
      role={type === 'switch' ? 'switch' : undefined}
      aria-invalid={isInvalid || undefined}
      className={type === 'switch' ? CHECK_SWITCH_CLASS : CHECK_BOX_CLASS}
      {...input}
    />
  );
  return (
    <label
      data-slot="check"
      className={cn(
        'items-center gap-2 text-sm',
        inline ? 'mr-4 inline-flex' : 'flex',
        input.disabled ? 'cursor-not-allowed opacity-70' : 'cursor-pointer',
        className
      )}
    >
      {control}
      {label !== undefined && <span>{label}</span>}
    </label>
  );
});
