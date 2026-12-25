import { apiClient } from '@/services/api/client';
import { MONITOR_ENDPOINTS } from '@/services/api/endpoints';
import type { NetworkStory } from '../types/networkStory.types';

export const networkStoryService = {
  /**
   * The latest story over exactly this range, or the network's latest when no range is given;
   * null when there is none (204).
   */
  async latest(
    networkId: string,
    range?: { from: string; to: string }
  ): Promise<NetworkStory | null> {
    const r = await apiClient.get<NetworkStory | ''>(MONITOR_ENDPOINTS.STORY_LATEST(networkId), {
      params: range ? { fromSnapshotId: range.from, toSnapshotId: range.to } : undefined,
    });
    return r.status === 204 || !r.data ? null : r.data;
  },
};
