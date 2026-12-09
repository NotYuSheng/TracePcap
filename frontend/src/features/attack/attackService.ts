import { apiClient } from '@/services/api/client';
import { API_ENDPOINTS } from '@/services/api/endpoints';
import type { AttackFlow } from './types';

export const attackService = {
  /** Each host's part in an attack, earliest first, busiest hosts first (#1478). */
  getAttackFlow: async (fileId: string): Promise<AttackFlow> => {
    const response = await apiClient.get<AttackFlow>(API_ENDPOINTS.ATTACK_FLOW(fileId));
    return response.data;
  },
};
