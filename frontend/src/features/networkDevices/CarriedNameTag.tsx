import { InfoPopover } from '@components/common/InfoPopover';
import { EscapableOverlayTrigger } from '@components/common/EscapableOverlayTrigger';
import { formatDate } from '@/utils/formatters';
import type { CarriedName } from './networkDeviceService';
import { badgeVariants } from '@/components/ui/badge';
import { cn } from '@/lib/utils';
import { InfoIcon } from 'lucide-react';

const SOURCE: Record<string, string> = {
  dhcp: 'DHCP',
  mdns: 'mDNS',
  llmnr: 'LLMNR',
  nbns: 'NetBIOS',
  ntlm: 'an NTLM sign-in',
};

/**
 * Says a device's name wasn't seen in the latest snapshot but carried from an earlier one by its
 * MAC (#1464), so it never reads as observed. Clicking it says where the name came from, and only
 * the reasons it could be wrong that apply to this device.
 */
export function CarriedNameTag({
  id,
  name,
  carried,
}: {
  id: string;
  name: string;
  carried: CarriedName;
}) {
  const how = SOURCE[carried.source ?? ''] ?? carried.source ?? 'itself';
  const when = carried.capturedAt ? ` (${formatDate(carried.capturedAt)})` : '';
  return (
    <EscapableOverlayTrigger
      trigger="click"
      placement="bottom"
      overlay={
        <InfoPopover
          id={id}
          kind="Carried name"
          title={name}
          source="this network's earlier snapshots"
        >
          <p className="mb-2">
            Named <strong>{name}</strong> by {how} in snapshot {carried.snapshot}
            {when}, on MAC <code>{carried.mac}</code>. This device hasn&apos;t named itself in the
            latest snapshot, so the name is carried by its MAC.
          </p>
          <ul className="mb-0 pl-4 text-sm">
            {carried.randomisedMac && (
              <li>
                This MAC looks randomised: phones and laptops change it per network or daily, so
                this name may not follow the device.
              </li>
            )}
            {carried.sharedMac && (
              <li>
                Several addresses use this MAC (a dock, a VM host or a failover pair). The name may
                belong to another of them.
              </li>
            )}
            <li>Carried by MAC, which can be cloned: not proof of which device this is.</li>
          </ul>
        </InfoPopover>
      }
    >
      <button
        type="button"
        className={cn(
          badgeVariants({ variant: 'default' }),
          'rounded-full bg-sky-500/10 text-sky-700 dark:text-sky-300 border border-sky-500/30 ml-1 align-middle'
        )}
        aria-label={`${name} is carried from snapshot ${carried.snapshot}: where it came from`}
      >
        carried
        <InfoIcon aria-hidden="true" className="ml-1" />
      </button>
    </EscapableOverlayTrigger>
  );
}
