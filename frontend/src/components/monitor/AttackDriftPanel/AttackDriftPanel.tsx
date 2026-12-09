import { useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { Spinner } from '@components/common/Spinner/Spinner';
import { apiClient } from '@/services/api/client';
import { MONITOR_ENDPOINTS } from '@/services/api/endpoints';
import type { NetworkSnapshot } from '@/features/monitor/types/monitor.types';
import { ATTACK_TACTICS } from '@/features/attack/tactics';
import { formatDate } from '@/utils/formatters';
import './AttackDriftPanel.css';

/** Mirrors SnapshotTechniquesDto. */
interface SnapshotTechniques {
  snapshotId: string;
  snapshotOrder: number;
  read: boolean;
  techniques: { techniqueId: string; techniqueName: string | null; tacticIds: string[]; firstSeen: boolean }[];
}

interface Props {
  networkId: string;
  snapshots: NetworkSnapshot[];
}

/**
 * ATT&CK across a network's snapshots (#1482): a tactic × snapshot grid, each cell the techniques
 * that capture showed under that tactic; a dot marks one new to the network. Click a cell for them.
 */
export function AttackDriftPanel({ networkId, snapshots }: Props) {
  const [data, setData] = useState<SnapshotTechniques[] | null>(null);
  const [failed, setFailed] = useState(false);
  const [picked, setPicked] = useState<{ tacticId: string; snapshotId: string } | null>(null);
  const snapshotKey = snapshots.map(s => s.id).join(',');

  useEffect(() => {
    let live = true;
    apiClient
      .get<SnapshotTechniques[]>(MONITOR_ENDPOINTS.ATTACK_TECHNIQUES(networkId))
      .then(r => live && setData(r.data))
      .catch(() => live && setFailed(true));
    return () => {
      live = false;
    };
  }, [networkId, snapshotKey]);

  const byId = useMemo(() => new Map(snapshots.map(s => [s.id, s])), [snapshots]);
  const tactics = useMemo(
    () => ATTACK_TACTICS.filter(t => data?.some(s => s.techniques.some(x => x.tacticIds.includes(t.id)))),
    [data]
  );

  if (failed) return <p className="text-danger small mb-0">Couldn&apos;t load the ATT&amp;CK techniques.</p>;
  if (!data) {
    return (
      <div className="text-muted small text-center py-3">
        <Spinner animation="border" size="sm" className="me-2" />
        Loading…
      </div>
    );
  }
  if (tactics.length === 0) {
    return (
      <p className="text-muted small mb-0" data-testid="attack-drift-empty">
        No capture of this network shows an ATT&amp;CK technique yet.
      </p>
    );
  }

  const cell = (tacticId: string, s: SnapshotTechniques) => s.techniques.filter(t => t.tacticIds.includes(tacticId));
  const pickedSnap = picked ? data.find(s => s.snapshotId === picked.snapshotId) : undefined;
  const pickedRows = picked && pickedSnap ? cell(picked.tacticId, pickedSnap) : [];
  const pickedFile = pickedSnap ? byId.get(pickedSnap.snapshotId) : undefined;
  const label = (s: SnapshotTechniques) => {
    const snap = byId.get(s.snapshotId);
    return snap?.startTime ? formatDate(snap.startTime) : `#${s.snapshotOrder + 1}`;
  };

  return (
    <div data-testid="attack-drift">
      <p className="small text-muted mb-2">
        Techniques each capture shows, by tactic. <span className="attack-drift-dot" aria-hidden="true" /> marks one no
        earlier capture of this network showed. Click a cell for its techniques.
      </p>
      <div className="attack-drift-scroll">
        <table className="attack-drift-grid">
          <thead>
            <tr>
              <th scope="col">Tactic</th>
              {data.map(s => (
                <th key={s.snapshotId} scope="col" className="text-nowrap">
                  {label(s)}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {tactics.map(t => (
              <tr key={t.id}>
                <th scope="row" className="text-nowrap">
                  {t.name} <span className="text-muted fw-normal">{t.id}</span>
                </th>
                {data.map(s => {
                  if (!s.read) {
                    return (
                      <td key={s.snapshotId} className="text-muted">
                        ?
                      </td>
                    );
                  }
                  const rows = cell(t.id, s);
                  const isNew = rows.some(r => r.firstSeen) && s.snapshotOrder > 0;
                  const active = picked?.tacticId === t.id && picked.snapshotId === s.snapshotId;
                  return (
                    <td key={s.snapshotId}>
                      {rows.length > 0 && (
                        <button
                          type="button"
                          className={`attack-drift-cell level-${Math.min(rows.length, 4)}${active ? ' active' : ''}`}
                          aria-label={`${t.name}, ${label(s)}: ${rows.length} technique${rows.length === 1 ? '' : 's'}${isNew ? ', new to the network' : ''}`}
                          aria-pressed={active}
                          onClick={() => setPicked(active ? null : { tacticId: t.id, snapshotId: s.snapshotId })}
                        >
                          {rows.length}
                          {isNew && <span className="attack-drift-dot" aria-hidden="true" />}
                        </button>
                      )}
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {data.some(s => !s.read) && (
        <p className="small text-muted mt-2 mb-0">? : that capture&apos;s techniques couldn&apos;t be read.</p>
      )}
      {picked && pickedSnap && (
        <section className="mt-3" data-testid="attack-drift-detail">
          <h3 className="h6 mb-2">
            {ATTACK_TACTICS.find(t => t.id === picked.tacticId)?.name} in {pickedFile?.fileName ?? label(pickedSnap)}
          </h3>
          <ul className="list-unstyled d-flex flex-column gap-1 small mb-2">
            {pickedRows.map(r => (
              <li key={r.techniqueId} className="d-flex flex-wrap gap-2 align-items-baseline">
                <code>{r.techniqueId}</code>
                {r.techniqueName && <span>{r.techniqueName}</span>}
                {r.firstSeen && pickedSnap.snapshotOrder > 0 && (
                  <span className="badge text-bg-warning">New to the network</span>
                )}
              </li>
            ))}
          </ul>
          {pickedFile && <Link to={`/analysis/${pickedFile.fileId}/attack`} className="small">Open its ATT&amp;CK tab</Link>}
        </section>
      )}
    </div>
  );
}
