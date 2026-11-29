import type { StateCreator } from 'zustand';
import { BROWSER_ZONE } from '@/utils/formatters/time';

export interface TimeZoneSlice {
  /** Which clock times are shown on: "browser" (this browser's zone), "UTC", or an IANA name (#1403). */
  displayTimeZone: string;
  setDisplayTimeZone: (zone: string) => void;
}

export const createTimeZoneSlice: StateCreator<TimeZoneSlice> = set => ({
  displayTimeZone: BROWSER_ZONE,
  setDisplayTimeZone: zone => set({ displayTimeZone: zone }),
});
