import { formatCalendarDate } from '@/utils/formatters/time';
import { Badge } from '@/components/ui/badge';
import { useSuricataStatus } from '@/features/suricata/useSuricataStatus';
import { OctagonAlertIcon, ShieldCheckIcon, TriangleAlertIcon } from 'lucide-react';

function age(days: number): string {
  if (days <= 0) return 'today';
  if (days === 1) return '1 day old';
  return `${days} days old`;
}

/**
 * Which Suricata ruleset is behind the alerts, and how old it is (#600). A stale ruleset is
 * flagged, because a lack of alerts may then just mean old signatures. Renders nothing until the
 * status has loaded.
 */
export function SuricataRulesetNote({ className }: { className?: string }) {
  const s = useSuricataStatus();
  if (!s) return null;
  const date = s.rulesetDate ? formatCalendarDate(s.rulesetDate) : null;
  return (
    <div
      className={`text-sm text-muted-foreground ${className ?? ''}`}
      data-testid="suricata-ruleset"
    >
      <ShieldCheckIcon aria-hidden="true" className="mr-1" />
      Suricata rules: Emerging Threats{s.source === 'imported' ? ', imported' : ''}
      {date ? `, from ${date}` : ''}
      {s.ageDays != null ? ` (${age(s.ageDays)})` : ''}.
      {s.stale && (
        <Badge variant="warning" className="ml-1" data-testid="suricata-ruleset-stale">
          Older than {s.staleAfterDays} days: recent threats may be missed
        </Badge>
      )}
      {s.loadedRuleCount === 0 && (
        <span className="block text-destructive mt-1" data-testid="suricata-no-rules">
          <OctagonAlertIcon aria-hidden="true" className="mr-1" />
          Suricata loaded no rules on its last run, so captures get no IDS alerts. A clean result
          here doesn&apos;t mean the traffic is clean: check the backend log.
        </span>
      )}
      {s.importError && (
        <span
          className="block text-amber-700 dark:text-amber-300 mt-1"
          data-testid="suricata-import-error"
        >
          <TriangleAlertIcon aria-hidden="true" className="mr-1" />A newer ruleset in the import
          folder wasn't used: {s.importError}.
        </span>
      )}
    </div>
  );
}
