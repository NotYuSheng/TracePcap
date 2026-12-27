/**
 * What kind of org owns an address (#295), as the backend's `common/net/OrgKind` reads it from the
 * GeoIP org name. The backend decides; this only names each kind for people, so every view (the
 * badge, the traffic tiles, Monitor's change text) says the same words.
 */
export type OrgKind = 'VPN' | 'CDN' | 'HOSTING' | 'ISP' | 'EDUCATION' | 'GOVERNMENT';

export const ORG_KINDS: Record<OrgKind, { label: string; note: string }> = {
  VPN: {
    label: 'VPN',
    note: 'A VPN or proxy provider: the person behind this address is somewhere else.',
  },
  CDN: {
    label: 'Cloud / CDN',
    note: 'A big cloud, CDN or content provider: usually an ordinary service.',
  },
  HOSTING: {
    label: 'Hosting',
    note: 'Rented servers (VPS, datacentre). Anyone can rent one, so they often host C2 and exfiltration endpoints.',
  },
  ISP: { label: 'ISP', note: 'A telco or ISP: often a home or mobile connection.' },
  EDUCATION: { label: 'Education', note: 'A university or school network.' },
  GOVERNMENT: { label: 'Government', note: 'A government network.' },
};

/** The kind as people read it ("Hosting", "Cloud / CDN"), or null when unknown. */
export function orgKindLabel(kind?: string | null): string | null {
  return (kind && ORG_KINDS[kind as OrgKind]?.label) || null;
}
