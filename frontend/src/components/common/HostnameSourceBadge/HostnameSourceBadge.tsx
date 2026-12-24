import type { HostnameSource } from '@/types';
import { SourceBadge, type SourceInfo } from '@components/common/SourceBadge/SourceBadge';

const SOURCE_INFO: Record<HostnameSource, SourceInfo> = {
  dhcp: {
    label: 'DHCP',
    tooltip: 'Hostname advertised by the host in a DHCP request (option 12).',
    color: '#0072c6',
  },
  mdns: {
    label: 'mDNS',
    tooltip: 'Hostname announced via multicast DNS (e.g. a *.local Bonjour/Avahi name).',
    color: '#5c2d91',
  },
  nbns: {
    label: 'NBNS',
    tooltip: 'NetBIOS name observed from a NetBIOS Name Service registration or response.',
    color: '#b35900',
  },
  ntlm: {
    label: 'NTLM',
    tooltip:
      'Workstation name the host gave when it signed in with NTLM (e.g. to a Windows file share).',
    color: '#8a6d00',
  },
  lldp: {
    label: 'LLDP',
    tooltip:
      'Name a network device (switch, access point, phone) announced for itself over LLDP: the name it was configured with.',
    color: '#00695c',
  },
  cdp: {
    label: 'CDP',
    tooltip: 'Name a Cisco device announced for itself over CDP: the name it was configured with.',
    color: '#1b5e20',
  },
  llmnr: {
    label: 'LLMNR',
    tooltip:
      'Name a Windows host gave when answering a Link-Local Multicast Name Resolution query for itself.',
    color: '#7a3e9d',
  },
  tls_cert: {
    label: 'Cert',
    tooltip:
      'Name on the certificate this server presented. It names a service, so it is used only when nothing else named the host.',
    color: '#00758f',
  },
  sni: {
    label: 'SNI',
    tooltip:
      'Name a client asked this server for (TLS SNI or HTTP Host). The weakest source: a shared server answers to many names.',
    color: 'var(--muted-foreground)',
  },
  reverse_dns: {
    label: 'rDNS',
    tooltip: 'Name resolved from a reverse DNS (PTR) lookup of the IP address.',
    color: '#107c10',
  },
  manual: {
    label: 'Manual',
    tooltip: 'Hostname set manually by an analyst.',
    color: 'var(--muted-foreground)',
  },
};

interface HostnameSourceBadgeProps {
  source?: HostnameSource | string | null;
}

/** Small coloured chip showing how a host's name was discovered (DHCP, mDNS, NBNS, rDNS). */
export const HostnameSourceBadge = ({ source }: HostnameSourceBadgeProps) => (
  <SourceBadge source={source} info={SOURCE_INFO} />
);
