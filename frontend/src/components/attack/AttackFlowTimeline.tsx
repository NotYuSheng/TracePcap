import { formatDateTime } from '@/utils/formatters/time';
import type { HostAttackFlow } from '@/features/attack/types';
import type { CategoryStatus } from '@/types';
import { AttackSourceBadge } from './AttackSourceBadge';
import './attack.css';
import { NativeSelect } from '@/components/ui/native-select';

interface Props {
  flows: HostAttackFlow[];
  host: string | null;
  onHost: (ip: string) => void;
  /** The tactics' statuses, to mark answered ones. */
  tactics: CategoryStatus[];
}

/** One host's part in the attack, earliest first: each step's tactic, technique and source (#1478). */
export function AttackFlowTimeline({ flows, host, onHost, tactics }: Props) {
  if (flows.length === 0) {
    return (
      <p className="text-sm text-muted-foreground mb-0">
        No host took part in a tagged tactic on this capture.
      </p>
    );
  }
  const flow = flows.find(f => f.ip === host) ?? flows[0];
  const answered = new Set(tactics.filter(t => t.status === 'ANSWERED').map(t => t.attackId));
  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-2">
        <label htmlFor="attack-flow-host" className="text-sm text-muted-foreground mb-0">
          Host
        </label>
        <NativeSelect
          id="attack-flow-host"
          className="w-auto"
          value={flow.ip}
          onChange={e => onHost(e.target.value)}
          size="sm"
        >
          {flows.map(f => (
            <option key={f.ip} value={f.ip}>
              {f.ip} · {f.tactics.length} {f.tactics.length === 1 ? 'tactic' : 'tactics'}
            </option>
          ))}
        </NativeSelect>
      </div>
      <ol className="attack-flow list-none pl-0 mb-0" data-testid="attack-flow">
        {flow.steps.map((s, i) => (
          <li key={i} className="attack-flow-step">
            <div className="attack-flow-rail flex items-center" aria-hidden="true">
              <span
                className={`attack-flow-dot${answered.has(s.tacticId) ? ' is-ANSWERED' : ''}`}
              />
              {i < flow.steps.length - 1 && (
                <span className="attack-flow-line flex-auto h-0.5 bg-[#d1d5db] dark:bg-(--border)" />
              )}
            </div>
            <div className="attack-flow-body pr-3.5 flex flex-col gap-[3px] text-[0.8rem]">
              <span
                className="text-muted-foreground"
                style={{ fontFamily: 'var(--font-mono)', fontSize: '0.72rem' }}
              >
                {s.first ? formatDateTime(s.first) : 'time not recorded'}
              </span>
              <span className="font-semibold">
                {s.tacticId} {s.tacticName}
              </span>
              <span className="attack-flow-what">{s.what}</span>
              <span className="text-muted-foreground" style={{ fontSize: '0.72rem' }}>
                {s.techniqueId
                  ? `${s.techniqueId} ${s.techniqueName ?? ''}`
                  : 'no technique claimed'}
                {s.peer ? ` · with ${s.peer}` : ''}
                {s.count > 1 ? ` · ${s.count}×` : ''}
              </span>
              <span>
                <AttackSourceBadge source={s.source} basis={s.basis} />
              </span>
            </div>
          </li>
        ))}
      </ol>
    </div>
  );
}
