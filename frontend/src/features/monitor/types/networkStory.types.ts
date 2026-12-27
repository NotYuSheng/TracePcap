import type { Story } from '@/types';
import type { InsightAudience, InsightFocus } from '@/features/insights/types/insights.types';

/** An external event the analyst recorded, linked to the change it explains. */
export interface StoryCorrelation {
  externalEvent: string;
  networkChange: string;
  explanation: string;
}

/** The story's content: the Analysis story's format plus the network's correlations. */
export type NetworkStoryContent = Partial<Story> & {
  correlations?: StoryCorrelation[] | null;
};

/** A network's story over a range of its captures (GET …/stories/latest). */
export interface NetworkStory {
  id: string;
  networkId: string;
  /** The range's first and last capture; null when one has since been removed. */
  fromSnapshotId: string | null;
  toSnapshotId: string | null;
  /** Their numbers in the network today, from 1. */
  fromNumber: number | null;
  toNumber: number | null;
  /** How many captures the range held when it was written. */
  snapshotCount: number;
  generatedAt: string;
  status: 'COMPLETED' | 'FAILED';
  errorMessage?: string | null;
  modelUsed?: string | null;
  audience?: InsightAudience | null;
  focus?: InsightFocus | null;
  story: NetworkStoryContent | null;
}

export interface NetworkStoryRequest {
  fromSnapshotId?: string;
  toSnapshotId?: string;
  audience?: InsightAudience;
  focus?: InsightFocus;
}
