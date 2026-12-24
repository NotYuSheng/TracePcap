import { describe, expect, it } from 'vitest';
import { deviceTypeIcon } from '@/utils/deviceType';
import { serviceRoleIcon, SERVICE_ROLES } from '@/utils/serviceRoles';
import { CANVAS_ICON_NODES, getNodeIcon, getServiceIcon, lucideName } from '../nodeIcons';

/**
 * Sigma's canvas can't render React, so nodeIcons.ts draws each node's icon from its Lucide shapes.
 * The icon is looked up through the same names and registry the legend uses, so the canvas can't
 * draw a different icon than the legend (#495, when hand-copied codepoints drew IoT as a lightbulb).
 * What can still go wrong is a legend icon with no shapes on the canvas: these tests catch that.
 */
const IDENTITIES = [
  'ROUTER',
  'MOBILE',
  'LAPTOP_DESKTOP',
  'SERVER',
  'IOT',
  'DNS_SERVER',
  'WEB_SERVER',
  'API_SERVER',
  'L2_DEVICE',
  'VIRTUAL_ADDRESS',
] as const;

describe('the canvas has shapes for every icon the legend shows', () => {
  it.each(IDENTITIES)('identity %s', identity => {
    const name = lucideName(deviceTypeIcon(identity));
    expect(CANVAS_ICON_NODES[name], `${identity} draws ${name}`).toBeDefined();
    expect(getNodeIcon(identity)).toBe(CANVAS_ICON_NODES[name]);
  });

  it.each([...SERVICE_ROLES])('service %s', role => {
    const name = lucideName(serviceRoleIcon(role));
    expect(CANVAS_ICON_NODES[name], `${role} draws ${name}`).toBeDefined();
    expect(getServiceIcon(role)).toBe(CANVAS_ICON_NODES[name]);
  });
});

describe('a node draws its identity, never a service (#499)', () => {
  it('uses the identity icon, the cluster icon for a cluster, else the question mark', () => {
    expect(getNodeIcon('IOT')).toBe(CANVAS_ICON_NODES.Cpu);
    expect(getNodeIcon('IOT', true)).toBe(CANVAS_ICON_NODES.Workflow);
    expect(getNodeIcon('UNKNOWN')).toBe(CANVAS_ICON_NODES.CircleHelp);
  });

  it('draws no badge without a service, or for a role with no badge of its own', () => {
    expect(getServiceIcon(undefined)).toBeUndefined();
    expect(getServiceIcon('smtp')).toBeUndefined();
  });
});
