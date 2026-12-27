import { create } from 'zustand';
import { devtools, persist } from 'zustand/middleware';
import { createUploadSlice } from './slices/uploadSlice';
import type { UploadSlice } from './slices/uploadSlice';
import { createAnalysisSlice } from './slices/analysisSlice';
import type { AnalysisSlice } from './slices/analysisSlice';
import { createThemeSlice } from './slices/themeSlice';
import type { ThemeSlice, ThemeMode } from './slices/themeSlice';
import { createNodeLabelSlice, normalizeNodeLabelConfig } from './slices/nodeLabelSlice';
import type { NodeLabelSlice } from './slices/nodeLabelSlice';
import { createTimeZoneSlice } from './slices/timeZoneSlice';
import type { TimeZoneSlice } from './slices/timeZoneSlice';
import { createMapPrefsSlice } from './slices/mapPrefsSlice';
import type { MapPrefsSlice } from './slices/mapPrefsSlice';
import { setDisplayTimeZone } from '@/utils/formatters/time';

export type { ThemeMode };

type StoreState = UploadSlice &
  AnalysisSlice &
  ThemeSlice &
  NodeLabelSlice &
  TimeZoneSlice &
  MapPrefsSlice;

export const useStore = create<StoreState>()(
  devtools(
    persist(
      (...a) => ({
        ...createUploadSlice(...a),
        ...createAnalysisSlice(...a),
        ...createThemeSlice(...a),
        ...createNodeLabelSlice(...a),
        ...createTimeZoneSlice(...a),
        ...createMapPrefsSlice(...a),
      }),
      {
        name: 'tracepcap-storage',
        partialize: state => ({
          // Only persist certain parts of state
          recentFiles: state.recentFiles,
          analysisSummaries: state.analysisSummaries,
          themeMode: state.themeMode,
          nodeLabelConfig: state.nodeLabelConfig,
          displayTimeZone: state.displayTimeZone,
          timelineFadeByAge: state.timelineFadeByAge,
        }),
        // Coerce any legacy persisted shape (customText was a string; fields added since the
        // config was saved) into the current shape. Done in merge — which produces the hydrated
        // state — rather than by mutating the store afterwards, which would bypass subscribers.
        merge: (persisted, current) => {
          const p = (persisted ?? {}) as Partial<StoreState>;
          const merged = { ...current, ...p };
          if (p.nodeLabelConfig) {
            merged.nodeLabelConfig = normalizeNodeLabelConfig(p.nodeLabelConfig);
          }
          return merged;
        },
      }
    ),
    {
      name: 'TracePcap Store',
    }
  )
);

// The time formatters read the display zone from here, so they stay plain functions (#1403).
setDisplayTimeZone(useStore.getState().displayTimeZone);
useStore.subscribe((s, prev) => {
  if (s.displayTimeZone !== prev.displayTimeZone) setDisplayTimeZone(s.displayTimeZone);
});
