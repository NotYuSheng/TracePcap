// ---------------------------------------------------------------------------
// Bootstrap Icons — unicode codepoints, for Sigma's canvas, which can't use CSS classes.
//
// Kept in its own module, free of the `sigma` import, so it can be unit-tested without pulling
// in Sigma's WebGL dependency (importing it crashes under jsdom) — see
// __tests__/iconCodepoints.test.ts. These tables drifted from the class names they were copied
// from once already (#495: IoT drew a lightbulb, Mobile a patch-minus).
//
// One rule (#499): a node's icon is its Identity verdict's icon, the same one the legend, the
// details and the filters show. The services it runs are a separate, smaller badge.
// ---------------------------------------------------------------------------

// Icons for identity keys — must stay in sync with deviceTypeIcon()'s class names.
export const DEVICE_TYPE_ICONS: Record<string, string> = {
  ROUTER:          '\uf6ec', // bi-router
  MOBILE:          '\uf4e7', // bi-phone
  LAPTOP_DESKTOP:  '\uf456', // bi-laptop
  SERVER:          '\uf52c', // bi-server
  IOT:             '\uf2d6', // bi-cpu
  DNS_SERVER:      '\uf40d', // bi-hdd-network
  WEB_SERVER:      '\uf3ee', // bi-globe
  API_SERVER:      '\uf411', // bi-hdd-stack
  L2_DEVICE:       '\uf6d5', // bi-ethernet
  VIRTUAL_ADDRESS: '\uf2ec', // bi-diagram-2
};

// Service badges — must stay in sync with serviceRoleIcon()'s class names.
export const SERVICE_ROLE_ICONS: Record<string, string> = {
  dns: '\uf3ef', // bi-globe2
  web: '\uf620', // bi-window
  api: '\uf1c9', // bi-braces
  tls: '\uf47a', // bi-lock-fill
};

export const CLUSTER_ICON = '\uf2ee'; // bi-diagram-3
export const FALLBACK_ICON = '\uf505'; // bi-question-circle

/** The icon for a node's identity key (see nodeIdentityKey), or the cluster icon for a cluster. */
export function getNodeIcon(identityKey: string, isCluster = false): string {
  if (isCluster) return CLUSTER_ICON;
  return DEVICE_TYPE_ICONS[identityKey] ?? FALLBACK_ICON;
}
