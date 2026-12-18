import type { NetworkBundleImport } from '@/features/monitor/services/monitorService';
import { plural } from '@/utils/formatters';

/** What each kind of row in a bundle is, one and many, for the result. */
const KINDS: Record<string, [string, string]> = {
  baseline_definitions: ['baseline entry', 'baseline entries'],
  subnet_definitions: ['subnet label', 'subnet labels'],
  custom_private_ranges: ['address range', 'address ranges'],
  ip_org_rules: ['organisation rule', 'organisation rules'],
  detection_rules: ['detection rule', 'detection rules'],
  rule_suppressions: ['rule suppression', 'rule suppressions'],
  device_links: ['device link', 'device links'],
  network_external_events: ['timeline event', 'timeline events'],
  network_annotations: ['note', 'notes'],
  snapshots: ['capture', 'captures'],
  change_event_reviews: ['reviewed change', 'reviewed changes'],
  snapshot_notes: ['capture note', 'capture notes'],
  role_labels: ['role label', 'role labels'],
};

/** "12 subnet labels, 1 device link": what an import brought in, for a confirmation. */
export function describeImport(result: NetworkBundleImport): string {
  const parts = Object.entries(result.imported)
    .filter(([, n]) => n > 0)
    .map(([kind, n]) => {
      const [one, many] = KINDS[kind] ?? [kind.replace(/_/g, ' '), kind.replace(/_/g, ' ')];
      return plural(n, one, many);
    });
  return parts.length ? parts.join(', ') : 'its settings only';
}
