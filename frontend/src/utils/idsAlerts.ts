/**
 * Reads a stored Suricata alert, `"<signature> (sid:<id>, sev:<n>)"`, the same way the backend's
 * `IdsAlertLookup.levelOf` / `isRisk` do (#452). Suricata's severity: 1 high, 2 medium, 3 informational, which is not a
 * risk on its own.
 */

/** Suricata's severity, 1 (high) to 3 (informational); 0 when the text doesn't say. */
export function idsAlertLevel(alert: string): number {
  const m = /sev:\s*(\d+)/.exec(alert);
  return m ? Number(m[1]) : 0;
}

/** Whether it counts as a risk: severity 1 or 2, or unknown (an unknown isn't dropped). */
export function isIdsAlertRisk(alert: string): boolean {
  const level = idsAlertLevel(alert);
  return level === 0 || level <= 2;
}
