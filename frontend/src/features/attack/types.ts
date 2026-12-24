import type { AttackTag } from '@/types';

/** One step in a host's attack flow (#1478): a tactic, and its technique when known. */
export interface AttackFlowStep {
  first: string | number[] | null;
  last: string | number[] | null;
  tacticId: string;
  tacticName: string;
  techniqueId: string | null;
  techniqueName: string | null;
  source: AttackTag['source'];
  basis: string | null;
  /** The rule's signature or the check's headline. */
  what: string;
  /** The other side of an alert. */
  peer: string | null;
  /** The alerts or answers merged into it. */
  count: number;
}

export interface HostAttackFlow {
  ip: string;
  /** The tactic ids it took part in. */
  tactics: string[];
  steps: AttackFlowStep[];
}

export interface AttackFlow {
  hosts: HostAttackFlow[];
}
