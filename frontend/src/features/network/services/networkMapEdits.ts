import { apiClient } from '@/services/api/client';
import { API_ENDPOINTS } from '@/services/api/endpoints';

/** The analyst's edits to a capture's network map (#649). Mirrors NetworkMapEdits. */
export interface NetworkMapEdits {
  /** Device (graph node id) → the group it was moved to. */
  placements: Record<string, string>;
  /** The analyst's own groups, each inside a group of the map. */
  groups: { id: string; name: string; parentId: string }[];
  /** Group id → the name the analyst gave it. */
  names: Record<string, string>;
  /** Group id → the analyst's note. */
  notes: Record<string, string>;
  /**
   * The devices on the map when it was last saved: one not among them is new since, and is listed
   * for the analyst to place. Empty in older documents, which list none.
   */
  known: string[];
}

export const EMPTY_MAP_EDITS: NetworkMapEdits = { placements: {}, groups: [], names: {}, notes: {}, known: [] };

/** Fills parts an older document doesn't have. */
export function normalizeMapEdits(e: Partial<NetworkMapEdits> | null | undefined): NetworkMapEdits {
  return {
    placements: e?.placements ?? {},
    groups: e?.groups ?? [],
    names: e?.names ?? {},
    notes: e?.notes ?? {},
    known: e?.known ?? [],
  };
}

/** The most devices a saved map remembers; past it, a capture lists no new devices. */
export const MAX_KNOWN_DEVICES = 20000;

/**
 * Devices on the map now that weren't when the arrangement was saved (#649): new since, so worth
 * placing. None when the arrangement never recorded its devices (older documents, or none saved).
 */
export function newSinceArranged(nodeIds: string[], edits: NetworkMapEdits): string[] {
  if (edits.known.length === 0) return [];
  const known = new Set(edits.known);
  return nodeIds.filter(id => !known.has(id));
}

/** The edits with the devices on the map now, to save; none past the cap. */
export function withKnown(edits: NetworkMapEdits, nodeIds: string[]): NetworkMapEdits {
  return { ...edits, known: nodeIds.length > MAX_KNOWN_DEVICES ? [] : [...nodeIds].sort() };
}

/** The grouping options for these edits. */
export function groupingEdits(e: NetworkMapEdits) {
  return { placements: e.placements, userGroups: e.groups, names: e.names, notes: e.notes };
}

/**
 * Where a capture's arrangement came from when it has none of its own (#649): an earlier snapshot
 * of its monitored network. The first save makes it this capture's own.
 */
export interface MapEditsCarriedFrom {
  fileId: string;
  fileName: string;
  snapshot: number;
}

/** A named, saved copy of the map's arrangement (#1685). `edits` only when one is fetched. */
export interface MapArrangement {
  id: string;
  name: string;
  savedAt: string;
  savedBy?: string | null;
  groups: number;
  placements: number;
  notes: number;
  edits?: NetworkMapEdits | null;
}

export const networkMapEditsService = {
  get: async (fileId: string): Promise<NetworkMapEdits> =>
    (await networkMapEditsService.load(fileId)).edits,
  /** The edits, and the snapshot they were carried from (null when they're this capture's own). */
  load: async (fileId: string): Promise<{ edits: NetworkMapEdits; carriedFrom: MapEditsCarriedFrom | null }> => {
    const { data } = await apiClient.get<{ edits: NetworkMapEdits; carriedFrom?: MapEditsCarriedFrom | null }>(
      API_ENDPOINTS.FILE_NETWORK_MAP_EDITS(fileId),
    );
    return { edits: normalizeMapEdits(data.edits), carriedFrom: data.carriedFrom ?? null };
  },
  save: async (fileId: string, edits: NetworkMapEdits): Promise<NetworkMapEdits> =>
    normalizeMapEdits((await apiClient.put<{ edits: NetworkMapEdits }>(API_ENDPOINTS.FILE_NETWORK_MAP_EDITS(fileId), edits)).data.edits),
  reset: async (fileId: string): Promise<void> => {
    await apiClient.delete(API_ENDPOINTS.FILE_NETWORK_MAP_EDITS(fileId));
  },
  /** The capture's named arrangements, by name. */
  arrangements: async (fileId: string): Promise<MapArrangement[]> =>
    (await apiClient.get<MapArrangement[]>(API_ENDPOINTS.FILE_NETWORK_MAP_ARRANGEMENTS(fileId))).data,
  /** One arrangement with its edits, ready to apply as the map. */
  arrangement: async (fileId: string, id: string): Promise<NetworkMapEdits> => {
    const { data } = await apiClient.get<MapArrangement>(
      API_ENDPOINTS.FILE_NETWORK_MAP_ARRANGEMENT(fileId, id)
    );
    return normalizeMapEdits(data.edits ?? undefined);
  },
  /** Saves the map as shown under a name; a name already used is replaced. */
  saveArrangement: async (fileId: string, name: string, edits: NetworkMapEdits): Promise<MapArrangement> =>
    (await apiClient.post<MapArrangement>(API_ENDPOINTS.FILE_NETWORK_MAP_ARRANGEMENTS(fileId), { name, edits })).data,
  deleteArrangement: async (fileId: string, id: string): Promise<void> => {
    await apiClient.delete(API_ENDPOINTS.FILE_NETWORK_MAP_ARRANGEMENT(fileId, id));
  },
};
