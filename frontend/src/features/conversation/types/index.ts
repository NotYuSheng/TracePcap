/** 'id' is for paging through everything in a stable order, not a column a user sorts by. */
export type SortField =
  | 'srcIp'
  | 'dstIp'
  | 'packets'
  | 'bytes'
  | 'bytesSrcToDst'
  | 'bytesDstToSrc'
  | 'duration'
  | 'startTime'
  | 'id'
  | '';

export type SortDir = 'asc' | 'desc';

/** Conversations per filter value for one file (GET /conversations/{fileId}/facet-counts).
 *  Whole-file counts; l7Protocols keys are upper-cased. */
export interface ConversationFacetCounts {
  protocols: Record<string, number>;
  l7Protocols: Record<string, number>;
  apps: Record<string, number>;
  categories: Record<string, number>;
  fileTypes: Record<string, number>;
  riskTypes: Record<string, number>;
  customSignatures: Record<string, number>;
  suricataAlerts: Record<string, number>;
  countries: Record<string, number>;
  deviceTypes: Record<string, number>;
  /** Connection outcomes (#1233): ANSWERED, NO_ANSWER, REJECTED, UNKNOWN. */
  outcomes?: Record<string, number>;
  /** Conversations whose packets arrived in IP fragments (#345). */
  fragmented?: number;
}

export interface ConversationFilters {
  /**
   * View in this network (#925 phase 3): its own detection rules' matches are added to
   * customSignatures, and count for that filter. Optional.
   */
  networkId?: string;
  ip: string;
  /**
   * Exact directional pair (#471): conversations where srcIp = this AND dstIp = `dstIp`. Unlike
   * `ip` (contains-match on either end), this pins one flow. Optional; set by deep links such as
   * the monitor Security tab's flow rows.
   */
  srcIp?: string;
  dstIp?: string;
  port: string;
  payloadContains: string;
  protocols: string[];
  l7Protocols: string[];
  apps: string[];
  categories: string[];
  hasRisks: boolean;
  fileTypes: string[];
  riskTypes: string[];
  customSignatures: string[];
  suricataAlerts: string[];
  deviceTypes: string[];
  countries: string[];
  /** Connection outcomes (#1233): ANSWERED, NO_ANSWER, REJECTED, UNKNOWN. */
  outcomes?: string[];
  /** Only conversations whose packets arrived in IP fragments (#345). */
  fragmented?: boolean;
  /** ATT&CK tactic or technique ids (#1480): conversations whose IDS alerts carry any of them. */
  attack?: string[];
  sortBy: SortField;
  sortDir: SortDir;
  page: number;
  pageSize: number;
}

/**
 * What a network device on a host announced about itself over LLDP or CDP (#1459). Mirrors
 * LinkAnnouncementResponse. Reported by the device; nothing checks it.
 */
/** An ATT&CK tactic or technique this capture's IDS alerts are tagged with (#1480). */
export interface AttackOption {
  id: string;
  name: string | null;
  kind: 'TACTIC' | 'TECHNIQUE';
  tacticId: string;
  /** IDS alerts that carry it. */
  alerts: number;
  /** Conversations your detection rules tagged with it matched (#1481). */
  ruleMatches?: number;
}

/** What a device advertised over one discovery protocol (#1458, #343, #1460). */
export interface ServiceAnnouncement {
  protocol: 'mDNS' | 'SSDP' | 'WS-Discovery' | string;
  /** Printer, Camera, Media device, Smart home, Phone or tablet, Computer, File sharing, Router; or null. */
  kind: string | null;
  model: string | null;
  name: string | null;
  services: string[];
  /** Its TXT keys, SSDP headers (server, location, usn) or ONVIF scopes. */
  details: Record<string, string>;
  seen: number;
}

export interface LinkAnnouncement {
  protocol: 'LLDP' | 'CDP' | 'STP' | string;
  /** management-address: the device gave this address. mac: this address's traffic came from the MAC that sent it. */
  matchedBy?: 'management-address' | 'mac' | string | null;
  mac: string;
  systemName?: string | null;
  /** LLDP's system description: often the model and software in one line. */
  description?: string | null;
  /** CDP's platform: the model. */
  platform?: string | null;
  /** CDP's software version. */
  software?: string | null;
  portId?: string | null;
  portDescription?: string | null;
  managementAddresses: string[];
  nativeVlan?: number | null;
  /** router, bridge, access-point, phone, repeater, cable-modem, station-only */
  capabilities: string[];
  firstSeen?: string | number[] | null;
  lastSeen?: string | number[] | null;
  seenCount: number;
  /** For STP (#1463): the root bridge its BPDUs name, priority/extension/MAC. */
  stpRoot?: string | null;
}

/** One Windows account seen on a host (#812). Mirrors WindowsLogonResponse. */
export interface WindowsLogon {
  username: string;
  /**
   * kerberos_as_req / ntlm_auth: signed in. ldap_dn: looked up in the directory. samr_user_info:
   * the domain controller gave this account's full name (username is the name, directoryEntry the
   * account).
   */
  evidence: 'kerberos_as_req' | 'ntlm_auth' | 'ldap_dn' | 'samr_user_info' | string;
  /** LDAP only: the full directory entry. */
  directoryEntry?: string | null;
  /** LDAP only: the folder in plain words, e.g. "Users" or "Staff / Sales". */
  folder?: string | null;
  /** LDAP only: USERS (Windows' default folder, normally people) or CUSTOM. */
  folderKind?: 'USERS' | 'CUSTOM' | null;
  domain?: string | null;
  firstSeen?: string | number[] | null;
  lastSeen?: string | number[] | null;
  seenCount: number;
  /** A custom-folder lookup: could be a person, a computer or a group. Never the default label. */
  candidateOnly: boolean;
}
