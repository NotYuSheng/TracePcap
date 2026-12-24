import type { KeyboardEvent } from 'react';
import { useState } from 'react';
import { Badge } from '@/components/ui/badge';
import { Card, CardContent, CardHeader } from '@/components/ui/card';
import { InfoIcon } from 'lucide-react';
import { Icon } from '@components/common/Icon';

/** Collapsible "How network monitoring works" explainer shown atop the detail page. */
export const MonitorInfoCard = () => {
  const [collapsed, setCollapsed] = useState(true);
  return (
    <Card className="mb-6" style={{ overflow: 'hidden' }}>
      <CardHeader
        className="flex items-center justify-between"
        role="button"
        tabIndex={0}
        aria-expanded={!collapsed}
        style={{
          cursor: 'pointer',
          userSelect: 'none',
          borderBottom: collapsed ? 'none' : undefined,
        }}
        onClick={() => setCollapsed(c => !c)}
        onKeyDown={(e: KeyboardEvent) => {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            setCollapsed(c => !c);
          }
        }}
      >
        <h6 className="mb-0">
          <InfoIcon className="mr-2" aria-hidden="true" />
          How network monitoring works
        </h6>
        <Icon
          name={collapsed ? 'chevron-down' : 'chevron-up'}
          className="text-muted-foreground"
          aria-hidden="true"
        />
      </CardHeader>
      {!collapsed && (
        <CardContent className="text-sm text-muted-foreground">
          <p className="mb-2">
            Each PCAP you add becomes a <strong>snapshot</strong> ordered by its capture time. After
            adding a second snapshot, the system automatically compares consecutive snapshots and
            emits <strong>change events</strong> across four signal categories:
          </p>
          <ul className="mb-4">
            <li>
              <strong>Device changes</strong> — new MAC addresses (<code>MAC_ADDED</code>) are
              flagged as WARNING. IP↔MAC rebinding is cross-checked: a MAC appearing at a new IP is
              flagged WARNING (DHCP drift), while an IP claimed by a new MAC is flagged CRITICAL
              (potential ARP spoofing — could also be a device swap).
            </li>
            <li>
              <strong>Gateway &amp; ISP changes</strong> — if the default gateway IP changes between
              snapshots, a CRITICAL <code>GATEWAY_CHANGE</code> event is raised. Shifts in the
              autonomous system (ASN) of top external peers are raised as INFO{' '}
              <code>ASN_CHANGE</code> events.
            </li>
            <li>
              <strong>Protocol &amp; application drift</strong> — newly seen layer-7 protocols or
              application names are raised as <code>PROTOCOL_ADDED</code> / <code>APP_ADDED</code>{' '}
              (INFO). Protocol names are normalised to uppercase so "Telnet" and "TELNET" are
              treated as the same.
            </li>
            <li>
              <strong>OS changes</strong> — a device (same MAC) whose TCP handshakes now fingerprint
              as another OS family, such as Windows before and Linux now, is raised as WARNING{' '}
              <code>OS_CHANGED</code>. Only confident guesses count, and only the family, not the
              version.
            </li>
            <li>
              <strong>Network infrastructure</strong> — a VLAN whose{' '}
              <strong>spanning-tree root</strong> bridge isn&apos;t the one the previous capture
              showed is raised as WARNING <code>STP_ROOT_CHANGED</code>: a switch added with a lower
              priority, a misconfiguration, or a host claiming the root to see traffic. A host
              sending <strong>OSPF or EIGRP hellos</strong> that the previous capture&apos;s hellos
              didn&apos;t include (by router ID or address) is WARNING <code>NEW_ROUTER</code>. Both
              compare only what both captures saw, so a capture taken somewhere else raises nothing.
            </li>
            <li>
              <strong>New artifacts</strong> — what a capture revealed that no earlier capture of
              the network did. Worth a look on their own: a file a scan flagged as malicious, or a
              login that worked sent in the clear, is CRITICAL <code>ARTIFACT_NEW</code>; a refused
              login or a password hash, a name nobody answered, a certificate that changed on a
              known server (or is self-signed or expired), a scripting user agent, or a web path
              that mostly fails is WARNING. Everything else new is counted in one INFO{' '}
              <code>ARTIFACTS_NEW</code> per kind (&ldquo;14 new websites&rdquo;), so a busy week
              doesn&apos;t bury the timeline. The network&apos;s
              <strong>Artifacts</strong> tab lists them all, with &ldquo;New in the latest
              capture&rdquo;.
            </li>
            <li>
              <strong>New ATT&amp;CK techniques</strong> — a MITRE ATT&amp;CK technique no earlier
              capture of the network showed is raised as WARNING <code>ATTACK_TECHNIQUE_NEW</code>.
              The network&apos;s <strong>ATT&amp;CK</strong> tab shows each tactic across the
              captures.
            </li>
            <li>
              <strong>VPN drift</strong> — conversations tagged with VPN-related risk flags are
              tracked. A VPN appearing for the first time is INFO; one disappearing unexpectedly is
              also flagged.
            </li>
          </ul>
          <p className="mb-2">
            <strong>Severity guide:</strong>{' '}
            <Badge variant="danger" className="mr-1">
              CRITICAL
            </Badge>{' '}
            security-relevant (potential ARP spoof, gateway hijack) ·{' '}
            <Badge variant="warning" className="mr-1">
              WARNING
            </Badge>{' '}
            notable change requiring review · <Badge variant="info">INFO</Badge> informational drift
          </p>
          <p className="mb-2">
            Click any row in the <strong>Capture Timeline</strong> to open the snapshot detail —
            including its network diagram, change events, context notes, and AI-generated snapshot
            insights. Changed nodes are highlighted by severity colour.
          </p>
          <p className="font-semibold mb-1 text-foreground">Additional features</p>
          <ul className="mb-0">
            <li>
              <strong>Subnet Definitions</strong> — manually define or auto-detect subnets (e.g.{' '}
              <code>10.0.1.0/24</code>). Defined subnets group IP addresses in the IP Addresses
              panel for easier navigation.
            </li>
            <li>
              <strong>Device &amp; IP roles</strong> — click any device or IP address badge to open
              its detail modal. Use <em>Suggest with AI</em> to have the LLM assign an operational
              role label (e.g. "SCADA Controller") based on traffic signals.
            </li>
            <li>
              <strong>Baseline Definitions</strong> — declare expected devices, IP↔MAC bindings,
              gateway IPs, protocols, and applications to suppress known-good change events.
            </li>
            <li>
              <strong>External Events</strong> — log real-world events (maintenance windows,
              firmware upgrades, scheduled tasks) with timestamps to correlate against network
              changes.
            </li>
            <li>
              <strong>Network Insights</strong> — click <em>Generate</em> in the Insights panel to
              have the LLM produce a structured narrative across all snapshots, correlating change
              events with device roles and external events.
            </li>
          </ul>
        </CardContent>
      )}
    </Card>
  );
};
