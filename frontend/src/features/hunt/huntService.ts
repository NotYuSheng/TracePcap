import { apiClient } from '@/services/api/client';
import { API_ENDPOINTS } from '@/services/api/endpoints';

/** A field's kind decides which comparisons it takes (#1491). */
export type HuntFieldKind = 'TEXT' | 'ADDRESS' | 'NUMBER' | 'BOOLEAN';

export interface HuntSource {
  key: string;
  label: string;
  description: string;
  fields: { key: string; label: string; kind: HuntFieldKind }[];
  measures: { key: string; label: string }[];
}

export interface HuntFilter {
  field: string;
  op: string;
  value?: string | null;
}

/** A hunt, by catalogue keys: never SQL. */
export interface HuntDefinition {
  source: string;
  filters: HuntFilter[];
  groupBy: string[];
  measures: string[];
  sortBy?: string | null;
  sortDir?: 'asc' | 'desc';
  limit?: number;
}

export interface HuntColumn {
  key: string;
  label: string;
  role: 'group' | 'measure';
  kind: HuntFieldKind;
}

export interface HuntResult {
  columns: HuntColumn[];
  rows: (string | number | boolean | null)[][];
  truncated: boolean;
}

export interface SavedHunt {
  id: string;
  name: string;
  definition: HuntDefinition;
  createdBy?: string | null;
  createdAt: string;
  updatedAt: string;
}

/** The comparisons each kind of field takes, as people read them. */
export const HUNT_OPS: Record<HuntFieldKind, { op: string; label: string }[]> = {
  TEXT: [
    { op: 'eq', label: 'is' },
    { op: 'ne', label: 'is not' },
    { op: 'contains', label: 'contains' },
    { op: 'notContains', label: 'doesn’t contain' },
    { op: 'notEmpty', label: 'is set' },
    { op: 'empty', label: 'is empty' },
  ],
  ADDRESS: [
    { op: 'eq', label: 'is' },
    { op: 'ne', label: 'is not' },
    { op: 'inCidr', label: 'is in network' },
    { op: 'notInCidr', label: 'is not in network' },
    { op: 'contains', label: 'contains' },
    { op: 'empty', label: 'is empty' },
  ],
  NUMBER: [
    { op: 'eq', label: '=' },
    { op: 'ne', label: '≠' },
    { op: 'gt', label: '>' },
    { op: 'gte', label: '≥' },
    { op: 'lt', label: '<' },
    { op: 'lte', label: '≤' },
    { op: 'empty', label: 'is empty' },
  ],
  BOOLEAN: [
    { op: 'eq', label: 'is' },
    { op: 'ne', label: 'is not' },
  ],
};

/** Whether a comparison takes a value (is set / is empty don't). */
export const takesValue = (op: string) => op !== 'empty' && op !== 'notEmpty';

export const huntService = {
  sources: async (): Promise<HuntSource[]> => (await apiClient.get<HuntSource[]>(API_ENDPOINTS.HUNT_SOURCES)).data,
  run: async (fileId: string, hunt: HuntDefinition): Promise<HuntResult> =>
    (await apiClient.post<HuntResult>(API_ENDPOINTS.HUNT_RESULTS(fileId), hunt)).data,
  saved: async (): Promise<SavedHunt[]> => (await apiClient.get<SavedHunt[]>(API_ENDPOINTS.SAVED_HUNTS)).data,
  save: async (name: string, definition: HuntDefinition): Promise<SavedHunt> =>
    (await apiClient.post<SavedHunt>(API_ENDPOINTS.SAVED_HUNTS, { name, definition })).data,
  update: async (id: string, name: string, definition: HuntDefinition): Promise<SavedHunt> =>
    (await apiClient.put<SavedHunt>(API_ENDPOINTS.SAVED_HUNT(id), { name, definition })).data,
  remove: async (id: string): Promise<void> => {
    await apiClient.delete(API_ENDPOINTS.SAVED_HUNT(id));
  },
};
