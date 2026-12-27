import type { ChangeEvent } from '@/features/monitor/types/monitor.types';
import { orgKindLabel } from '@utils/orgKind';

/** " [Hosting]" for an org kind on an event's value (#295), or nothing. */
function kindOf(v: Record<string, unknown>): string {
  const label = orgKindLabel(typeof v['orgKind'] === 'string' ? v['orgKind'] : null);
  return label ? ` [${label}]` : '';
}

/** Human label for a security-drift signalKind payload value. */
function securityKindLabel(kind: unknown): string {
  switch (kind) {
    case 'ids':
      return 'IDS alert';
    case 'signature':
      return 'Custom signature';
    case 'risk':
      return 'Flow risk';
    case 'fileType':
      return 'File type';
    default:
      return 'Security signal';
  }
}

/** An artifact new to the network, raised on its own (#1536): what it is and why it matters. */
function describeArtifact(nv: Record<string, unknown>): string {
  const label = String(nv['label'] ?? '');
  const reason = nv['reason'];
  switch (nv['kind']) {
    case 'file':
      return `Malicious file new to the network: ${label}${nv['detail'] ? ` (${nv['detail']})` : ''}${nv['url'] ? `, from ${nv['url']}` : ''}`;
    case 'credential':
      if (reason === 'accepted') return `A login that worked, sent in the clear: ${label}`;
      if (reason === 'hash')
        return `A password hash${nv['hashType'] ? ` (${nv['hashType']})` : ''} captured: ${label}`;
      return `A refused login, sent in the clear: ${label}`;
    case 'dns-name': {
      const codes = Array.isArray(nv['responseCodes'])
        ? ` (${(nv['responseCodes'] as string[]).join(', ')})`
        : '';
      return `A name nobody answered, new to the network: ${label}${codes}`;
    }
    case 'certificate':
      if (reason === 'changed')
        return `Server ${nv['server'] ?? '?'} presented a new certificate: ${label}${nv['issuer'] ? `, issued by ${nv['issuer']}` : ''}${nv['previousSubject'] ? ` (it showed ${nv['previousSubject']} before)` : ''}`;
      if (reason === 'expired') return `An expired certificate, new to the network: ${label}`;
      return `A self-signed certificate, new to the network: ${label}`;
    case 'user-agent':
      return `A scripting user agent, new to the network: ${label}`;
    case 'web-request':
      return `A web path new to the network that mostly fails: ${label} (${nv['errors'] ?? '?'} of ${nv['requests'] ?? '?'} requests failed)`;
    default:
      return `New to the network: ${label}`;
  }
}

/** One INFO event standing for every new artifact of one kind in a capture (#1536). */
function describeRollup(nv: Record<string, unknown>): string {
  const count = Number(nv['count'] ?? 0);
  const examples = Array.isArray(nv['examples']) ? (nv['examples'] as string[]) : [];
  const more = count > examples.length ? ', …' : '';
  return `${count.toLocaleString()} new ${nv['noun'] ?? 'artifacts'}${examples.length ? `: ${examples.join(', ')}${more}` : ''}`;
}

/** An artifact event's kind, for counts: "malicious file", "working cleartext login". */
function artifactKind(nv: Record<string, unknown>): string {
  const reason = nv['reason'];
  switch (nv['kind']) {
    case 'file':
      return 'malicious file';
    case 'credential':
      return reason === 'accepted'
        ? 'working cleartext login'
        : reason === 'hash'
          ? 'password hash'
          : 'refused login';
    case 'dns-name':
      return 'unanswered name';
    case 'certificate':
      return reason === 'changed'
        ? 'changed certificate'
        : reason === 'expired'
          ? 'expired certificate'
          : 'self-signed certificate';
    case 'user-agent':
      return 'scripting user agent';
    case 'web-request':
      return 'failing web path';
    default:
      return 'new artifact';
  }
}

/**
 * The event's MAC or address, with the device's name when it has one (#648): "LAPTOP-ALICE
 * (10.0.0.23)" reads as a machine; a bare address doesn't.
 */
function who(event: ChangeEvent): string {
  const name = event.deviceName?.trim();
  return name && name !== event.entityKey ? `${name} (${event.entityKey})` : event.entityKey;
}

export function describeEvent(event: ChangeEvent): string {
  const nv = event.newValue ?? {};
  const ov = event.oldValue ?? {};
  const name = event.deviceName?.trim();

  switch (event.changeType) {
    case 'MAC_ADDED': {
      const parts = [nv['manufacturer'], nv['deviceType']].filter(Boolean);
      if (name) parts.unshift(event.entityKey);
      const parens = parts.length ? ` (${parts.join(', ')})` : '';
      return `New device: ${name || event.entityKey}${parens}${nv['ip'] ? ` at ${nv['ip']}` : ''}`;
    }
    case 'IP_MAC_DRIFT':
      if (ov['mac'] && nv['mac'] && ov['mac'] !== nv['mac']) {
        // IP→MAC change: same IP, different MAC (possible ARP spoofing)
        return `Potential ARP spoof: ${who(event)} — MAC changed from ${ov['mac']} to ${nv['mac']}`;
      }
      // MAC→IP change: same MAC, different IP (DHCP reassignment)
      return `IP reassignment: ${who(event)} — IP changed from ${ov['ip'] ?? '?'} to ${nv['ip'] ?? '?'}`;
    case 'ASN_CHANGE':
      return `New ISP/ASN seen: ${nv['asn']}${nv['org'] ? ` — ${nv['org']}` : ''}${kindOf(nv)}${nv['country'] ? ` (${nv['country']})` : ''}`;
    case 'GATEWAY_CHANGE': {
      const fmtGw = (v: Record<string, unknown>) =>
        `${v['ip'] ?? '?'}${v['org'] ? ` (${v['org']}${kindOf(v)})` : ''}`;
      return `Gateway changed: ${fmtGw(ov)} → ${fmtGw(nv)}`;
    }
    case 'APP_ADDED':
      return `New application: ${event.entityKey}`;
    case 'PROTOCOL_ADDED':
      return `New protocol: ${event.entityKey}`;
    case 'VPN_DRIFT':
      // "vpn" (#294: the application nDPI files as a VPN); "riskType" on events from before.
      if (nv['vpn'] ?? nv['riskType']) return `VPN detected: ${nv['vpn'] ?? nv['riskType']}`;
      return `VPN gone: ${ov['vpn'] ?? ov['riskType'] ?? event.entityKey}`;
    case 'SECURITY_ALERT_ADDED':
      return `${securityKindLabel(nv['signalKind'])} appeared: ${event.entityKey}`;
    case 'SECURITY_ALERT_REMOVED':
      return `${securityKindLabel(ov['signalKind'])} cleared: ${event.entityKey}`;
    case 'BASELINE_MISSING': {
      const what = nv['entryType'] === 'GATEWAY' ? 'gateway' : 'device';
      return `Baselined ${what} not seen: ${who(event)}${nv['expected'] ? ` (expected at ${nv['expected']})` : ''}`;
    }
    case 'BASELINE_MISMATCH':
      return `Baseline mismatch: ${who(event)} — declared ${nv['expected'] ?? '?'}, observed ${nv['observed'] ?? '?'}`;
    case 'STP_ROOT_CHANGED':
      return `Spanning-tree root changed${event.entityKey.startsWith('VLAN') ? ` on ${event.entityKey}` : ''}: was ${ov['root'] ?? '?'}, now ${nv['root'] ?? '?'} (a switch added with a lower priority, a misconfiguration, or a host claiming the root)`;
    case 'NEW_ROUTER':
      return `New router: ${who(event)} sends ${nv['protocol'] ?? 'routing'} hellos${nv['routerId'] ? ` as router ${nv['routerId']}` : ''}, and the previous capture's hellos didn't include it`;
    case 'VOLUME_SPIKE': {
      const upload = nv['lens'] === 'sent';
      return `${String(nv['summary'] ?? event.entityKey)} (the median of its ${String(ov['captures'] ?? 'earlier')} earlier captures)${upload ? ': a large upload is worth checking for exfiltration' : ''}`;
    }
    case 'ARTIFACT_NEW':
      return describeArtifact(nv);
    case 'ARTIFACTS_NEW':
      return describeRollup(nv);
    case 'OS_CHANGED':
      return `OS changed: ${who(event)} was ${ov['os'] ?? '?'}, now ${nv['os'] ?? '?'}${nv['ip'] ? ` at ${nv['ip']}` : ''} (from its TCP handshakes)`;
    case 'ATTACK_TECHNIQUE_NEW': {
      const name = nv['techniqueName'] ? ` ${nv['techniqueName']}` : '';
      const tactics = Array.isArray(nv['tacticNames'])
        ? ` (${(nv['tacticNames'] as string[]).join(', ')})`
        : '';
      return `New ATT&CK technique on this network: ${event.entityKey}${name}${tactics}`;
    }
    case 'LABEL_STALE': {
      const changes = Array.isArray(nv['changes']) ? (nv['changes'] as string[]).join(', ') : '';
      const label = nv['roleLabel'] ? ` (${nv['roleLabel']})` : '';
      return `Label may be stale: ${who(event)}${label}${changes ? ` — ${changes}` : ''}`;
    }
    default:
      return event.entityKey;
  }
}

/** What kind of change, in a few words, for summaries ("New device", "Gateway changed"). */
export function changeKind(event: ChangeEvent): string {
  switch (event.changeType) {
    case 'MAC_ADDED':
      return 'new device';
    case 'IP_MAC_DRIFT':
      return 'address change';
    case 'ASN_CHANGE':
      return 'new ISP';
    case 'GATEWAY_CHANGE':
      return 'gateway change';
    case 'APP_ADDED':
      return 'new app';
    case 'PROTOCOL_ADDED':
      return 'new protocol';
    case 'VPN_DRIFT':
      return 'VPN change';
    case 'SECURITY_ALERT_ADDED':
      return 'security alert';
    case 'SECURITY_ALERT_REMOVED':
      return 'alert cleared';
    case 'BASELINE_MISSING':
      return 'missing baselined item';
    case 'BASELINE_MISMATCH':
      return 'baseline mismatch';
    case 'LABEL_STALE':
      return 'stale label';
    case 'ATTACK_TECHNIQUE_NEW':
      return 'new ATT&CK technique';
    case 'OS_CHANGED':
      return 'OS change';
    case 'STP_ROOT_CHANGED':
      return 'spanning-tree root change';
    case 'NEW_ROUTER':
      return 'new router';
    case 'VOLUME_SPIKE':
      return 'traffic spike';
    case 'ARTIFACT_NEW':
      return artifactKind(event.newValue ?? {});
    case 'ARTIFACTS_NEW':
      return `new ${singular(event.newValue ?? {})}`;
    default:
      return 'change';
  }
}

/** A roll-up's kind in the singular, for counting: "website", "DNS name". */
function singular(nv: Record<string, unknown>): string {
  switch (nv['kind']) {
    case 'websites':
      return 'website';
    case 'dns-names':
      return 'DNS name';
    case 'certificates':
      return 'certificate';
    case 'user-agents':
      return 'user agent';
    case 'web-requests':
      return 'web path';
    case 'credentials':
      return 'login';
    case 'files':
      return 'file';
    default:
      return 'artifact';
  }
}

const PLURAL: Record<string, string> = {
  'alert cleared': 'alerts cleared',
  'missing baselined item': 'missing baselined items',
  'new ISP': 'new ISPs',
};
/** The change kind's noun for a count: "new device" / "new devices". */
const kindNoun = (kind: string, n: number) => (n === 1 ? kind : (PLURAL[kind] ?? `${kind}s`));
/** "164 new devices · 7 new apps · 2 gateway changes", biggest first. */
export function changeSummary(events: ChangeEvent[]): string {
  const counts = new Map<string, number>();
  for (const e of events) {
    // A roll-up stands for its count ("14 new websites"), not one change.
    const n = e.changeType === 'ARTIFACTS_NEW' ? Number(e.newValue?.['count'] ?? 1) || 1 : 1;
    counts.set(changeKind(e), (counts.get(changeKind(e)) ?? 0) + n);
  }
  return [...counts.entries()]
    .sort((a, b) => b[1] - a[1])
    .map(([kind, n]) => `${n.toLocaleString()} ${kindNoun(kind, n)}`)
    .join(' · ');
}
