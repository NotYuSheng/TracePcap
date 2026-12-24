// ---------------------------------------------------------------------------
// Node icons on Sigma's canvas, which can't render React components: each is the same Lucide icon
// the legend, the details and the filters show, drawn from its shapes.
//
// Kept in its own module, free of the `sigma` import, so it can be unit-tested without pulling in
// Sigma's WebGL dependency (importing it crashes under jsdom). The icon a node draws comes from
// the shared names (deviceTypeIcon, serviceRoleIcon) through the shared registry (iconFor), so the
// canvas can't drift from the legend the way the old codepoint tables did (#495).
//
// One rule (#499): a node's icon is its Identity verdict's icon. The services it runs are a
// separate, smaller badge.
// ---------------------------------------------------------------------------
import {
  Braces,
  CircleHelp,
  Cpu,
  EthernetPort,
  Globe,
  HardDrive,
  Laptop,
  Layers,
  Lock,
  Network,
  Router,
  Server,
  Smartphone,
  AppWindow,
  Workflow,
  type IconNode,
} from 'lucide';
import { iconFor } from '@components/common/Icon/icons';
import { deviceTypeIcon } from '@/utils/deviceType';
import { SERVICE_ROLES, serviceRoleIcon } from '@/utils/serviceRoles';

/** The shapes of every icon a node can draw, by Lucide name. */
export const CANVAS_ICON_NODES: Record<string, IconNode> = {
  AppWindow,
  Braces,
  CircleHelp,
  Cpu,
  EthernetPort,
  Globe,
  HardDrive,
  Laptop,
  Layers,
  Lock,
  Network,
  Router,
  Server,
  Smartphone,
  Workflow,
};

const CLUSTER_ICON_NAME = 'diagram-3';

/** The Lucide name an app icon name draws as (the registry's component name). */
export function lucideName(appIcon: string): string {
  const C = iconFor(appIcon) as { displayName?: string };
  return C.displayName ?? 'CircleHelp';
}

function shapes(appIcon: string): IconNode {
  return CANVAS_ICON_NODES[lucideName(appIcon)] ?? CANVAS_ICON_NODES.CircleHelp;
}

/** The icon for a node's identity key (see nodeIdentityKey), or the cluster icon for a cluster. */
export function getNodeIcon(identityKey: string, isCluster = false): IconNode {
  return shapes(isCluster ? CLUSTER_ICON_NAME : deviceTypeIcon(identityKey as never));
}

/** The badge for a service a node runs (dns, web, api, tls), or none: other roles get no badge. */
export function getServiceIcon(role: string | undefined): IconNode | undefined {
  return role && (SERVICE_ROLES as readonly string[]).includes(role)
    ? shapes(serviceRoleIcon(role))
    : undefined;
}

function points(list: string): number[] {
  return list
    .trim()
    .split(/[\s,]+/)
    .map(Number);
}

/**
 * Strokes a Lucide icon, centred on (cx, cy), `size` pixels square, as Lucide draws it: a 24-unit
 * box, 2-unit round-capped strokes, no fill.
 */
export function drawIcon(
  ctx: CanvasRenderingContext2D,
  icon: IconNode,
  cx: number,
  cy: number,
  size: number,
  color: string
) {
  const k = size / 24;
  ctx.save();
  ctx.translate(cx - size / 2, cy - size / 2);
  ctx.scale(k, k);
  ctx.strokeStyle = color;
  ctx.lineWidth = 2;
  ctx.lineCap = 'round';
  ctx.lineJoin = 'round';
  for (const [tag, raw] of icon) {
    const a = raw as Record<string, string | number | undefined>;
    const n = (key: string) => Number(a[key] ?? 0);
    switch (tag) {
      case 'path':
        ctx.stroke(new Path2D(String(a.d)));
        break;
      case 'circle':
        ctx.beginPath();
        ctx.arc(n('cx'), n('cy'), n('r'), 0, Math.PI * 2);
        ctx.stroke();
        break;
      case 'ellipse':
        ctx.beginPath();
        ctx.ellipse(n('cx'), n('cy'), n('rx'), n('ry'), 0, 0, Math.PI * 2);
        ctx.stroke();
        break;
      case 'rect':
        ctx.beginPath();
        ctx.roundRect(n('x'), n('y'), n('width'), n('height'), n('rx'));
        ctx.stroke();
        break;
      case 'line':
        ctx.beginPath();
        ctx.moveTo(n('x1'), n('y1'));
        ctx.lineTo(n('x2'), n('y2'));
        ctx.stroke();
        break;
      case 'polyline':
      case 'polygon': {
        const p = points(String(a.points));
        ctx.beginPath();
        ctx.moveTo(p[0], p[1]);
        for (let i = 2; i < p.length; i += 2) ctx.lineTo(p[i], p[i + 1]);
        if (tag === 'polygon') ctx.closePath();
        ctx.stroke();
        break;
      }
    }
  }
  ctx.restore();
}
