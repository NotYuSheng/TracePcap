/**
 * The services a host was seen serving (the backend's `serviceRoles`: `ServiceLogRoles`), as people
 * read them. A service is not what a host *is*: that is the Identity verdict, which alone sets a
 * node's icon and colour (#499). Services show beside it, as small badges.
 */
export const SERVICE_ROLES = ['dns', 'web', 'api', 'tls'] as const;

const SERVICE_ROLE_CONFIG: Record<string, { label: string; icon: string; detail: string }> = {
  dns: { label: 'DNS', icon: 'bi-globe2', detail: 'Answered DNS queries' },
  web: { label: 'Web', icon: 'bi-window', detail: 'Served web pages over HTTP' },
  api: { label: 'API', icon: 'bi-braces', detail: 'Answered API (JSON) requests over HTTP' },
  tls: { label: 'TLS', icon: 'bi-lock-fill', detail: 'Accepted TLS on a web port; what it served is encrypted' },
};

export function serviceRoleLabel(role: string): string {
  return SERVICE_ROLE_CONFIG[role]?.label ?? role.toUpperCase();
}

export function serviceRoleIcon(role: string): string {
  return SERVICE_ROLE_CONFIG[role]?.icon ?? 'bi-gear';
}

export function serviceRoleDetail(role: string): string {
  return SERVICE_ROLE_CONFIG[role]?.detail ?? `Served ${role}`;
}

/** A host's services in display order, known ones first; empty for none. */
export function orderedServiceRoles(roles: readonly string[] | undefined): string[] {
  if (!roles?.length) return [];
  const known = SERVICE_ROLES.filter(r => roles.includes(r));
  return [...known, ...roles.filter(r => !(SERVICE_ROLES as readonly string[]).includes(r))];
}
