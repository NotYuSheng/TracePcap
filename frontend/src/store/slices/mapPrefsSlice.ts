import type { StateCreator } from 'zustand';

export interface MapPrefsSlice {
  /**
   * The Monitor timeline map fades a device by how long ago it was last seen (#367): on by
   * default; off, every device not in the latest capture is drawn equally faint.
   */
  timelineFadeByAge: boolean;
  setTimelineFadeByAge: (on: boolean) => void;
}

export const createMapPrefsSlice: StateCreator<MapPrefsSlice> = set => ({
  timelineFadeByAge: true,
  setTimelineFadeByAge: on => set({ timelineFadeByAge: on }),
});
