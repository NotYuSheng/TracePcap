import { cn } from '@/lib/utils';
import { CHECK_BOX_CLASS } from '@components/common/Check';
import type { InsightAudience, InsightFocus } from '@/features/insights/types/insights.types';
import { AUDIENCE_OPTIONS, FOCUS_OPTIONS } from './storyText';

function Choice<T extends string>({
  title,
  name,
  options,
  value,
  onChange,
}: {
  title: string;
  name: string;
  options: { value: T; label: string; desc: string }[];
  value: T;
  onChange: (v: T) => void;
}) {
  return (
    <fieldset>
      <legend className="font-semibold mb-2 text-muted-foreground text-xs uppercase tracking-wide">
        {title}
      </legend>
      <div className="flex flex-col gap-1">
        {options.map(opt => (
          <label
            key={opt.value}
            className={cn(
              'flex items-start gap-2 p-2 rounded border cursor-pointer',
              value === opt.value ? 'border-primary bg-card' : 'border-transparent'
            )}
          >
            <input
              type="radio"
              name={name}
              className={cn(CHECK_BOX_CLASS, 'mt-1')}
              checked={value === opt.value}
              onChange={() => onChange(opt.value)}
            />
            <span>
              <span className="font-semibold block">{opt.label}</span>
              <span className="text-muted-foreground text-xs">{opt.desc}</span>
            </span>
          </label>
        ))}
      </div>
    </fieldset>
  );
}

/** Who the story is written for and what it emphasises. */
export function StoryOptions({
  audience,
  focus,
  onAudience,
  onFocus,
}: {
  audience: InsightAudience;
  focus: InsightFocus;
  onAudience: (a: InsightAudience) => void;
  onFocus: (f: InsightFocus) => void;
}) {
  return (
    <div className="border rounded p-4 bg-muted text-sm grid gap-4 sm:grid-cols-2">
      <Choice
        title="Audience"
        name="story-audience"
        options={AUDIENCE_OPTIONS}
        value={audience}
        onChange={onAudience}
      />
      <Choice
        title="Focus"
        name="story-focus"
        options={FOCUS_OPTIONS}
        value={focus}
        onChange={onFocus}
      />
    </div>
  );
}
