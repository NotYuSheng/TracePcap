import { useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { Spinner } from '@components/common/Spinner/Spinner';
import { SideDrawer } from '@components/common/SideDrawer';
import { apiClient } from '@/services/api/client';
import { MONITOR_ENDPOINTS } from '@/services/api/endpoints';
import type { NetworkSnapshot } from '@/features/monitor/types/monitor.types';
import { ATTACK_TACTICS } from '@/features/attack/tactics';
import { formatDate, formatDateTime } from '@/utils/formatters';
import './AttackDriftPanel.css';
import { badgeVariants } from '@/components/ui/badge';
import { cn } from '@/lib/utils';

/** Mirrors SnapshotTechniquesDto. */
interface SnapshotTechniques {
  snapshotId: string;
  snapshotOrder: number;
  /** PENDING while its capture is being read in the background; FAILED when it couldn't be. */
  state: 'READ' | 'PENDING' | 'FAILED';
  /** firstSeen is null when unknown: an earlier capture's techniques aren't read. */
  techniques: {
    techniqueId: string;
    techniqueName: string | null;
    tacticIds: string[];
    firstSeen: boolean | null;
  }[];
}

interface Props {
  networkId: string;
  snapshots: NetworkSnapshot[];
}

/** How often to look again while a capture's techniques are being read. */
const POLL_MS = 3000;

/**
 * ATT&CK across a network's snapshots (#1482): a tactic × snapshot grid, each cell the techniques
 * that capture showed under that tactic; a dot marks one new to the network. A cell opens its
 * techniques in the side drawer.
 */
export function AttackDriftPanel({ networkId, snapshots }: Props) {
  const [data, setData] = useState<SnapshotTechniques[] | null>(null);
  const [failed, setFailed] = useState(false);
  const [picked, setPicked] = useState<{ tacticId: string; snapshotId: string } | null>(null);
  const snapshotKey = snapshots.map(s => s.id).join(',');

  // Reset when the network or its captures change, then load; poll while any capture is being read.
  const [loadKey, setLoadKey] = useState(`${networkId}|${snapshotKey}`);
  if (loadKey !== `${networkId}|${snapshotKey}`) {
    setLoadKey(`${networkId}|${snapshotKey}`);
    setData(null);
    setFailed(false);
    setPicked(null);
  }
  useEffect(() => {
    let live = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const load = () =>
      apiClient
        .get<SnapshotTechniques[]>(MONITOR_ENDPOINTS.ATTACK_TECHNIQUES(networkId))
        .then(r => {
          if (!live) return;
          setData(r.data);
          setFailed(false);
          if (r.data.some(s => s.state === 'PENDING')) timer = setTimeout(load, POLL_MS);
        })
        .catch(() => live && setFailed(true));
    void load();
    return () => {
      live = false;
      if (timer) clearTimeout(timer);
    };
  }, [networkId, snapshotKey]);

  const byId = useMemo(() => new Map(snapshots.map(s => [s.id, s])), [snapshots]);
  const tactics = useMemo(
    () =>
      ATTACK_TACTICS.filter(t =>
        data?.some(s => s.techniques.some(x => x.tacticIds.includes(t.id)))
      ),
    [data]
  );

  if (failed)
    return (
      <p className="text-destructive text-sm mb-0">Couldn&apos;t load the ATT&amp;CK techniques.</p>
    );
  if (!data) {
    return (
      <div className="text-muted-foreground text-sm text-center py-4">
        <Spinner animation="border" size="sm" className="mr-2" />
        Loading…
      </div>
    );
  }
  const reading = data.some(s => s.state === 'PENDING');
  if (tactics.length === 0) {
    if (reading) {
      return (
        <div className="text-muted-foreground text-sm text-center py-4">
          <Spinner animation="border" size="sm" className="mr-2" />
          Reading the captures&apos; ATT&amp;CK techniques…
        </div>
      );
    }
    return (
      <p className="text-muted-foreground text-sm mb-0" data-testid="attack-drift-empty">
        No capture of this network shows an ATT&amp;CK technique yet.
      </p>
    );
  }

  const cell = (tacticId: string, s: SnapshotTechniques) =>
    s.techniques.filter(t => t.tacticIds.includes(tacticId));
  const pickedSnap = picked ? data.find(s => s.snapshotId === picked.snapshotId) : undefined;
  const pickedRows = picked && pickedSnap ? cell(picked.tacticId, pickedSnap) : [];
  const pickedFile = pickedSnap ? byId.get(pickedSnap.snapshotId) : undefined;
  // A date, or the time too when two captures share a day, so no two columns read the same.
  const days = data
    .map(s => byId.get(s.snapshotId)?.startTime)
    .filter(Boolean)
    .map(t => formatDate(t!));
  const sameDay = new Set(days).size < days.length;
  const label = (s: SnapshotTechniques) => {
    const snap = byId.get(s.snapshotId);
    if (!snap?.startTime) return `#${s.snapshotOrder + 1}`;
    return sameDay ? formatDateTime(snap.startTime) : formatDate(snap.startTime);
  };

  return (
    <div data-testid="attack-drift">
      <p className="text-sm text-muted-foreground mb-2">
        Techniques each capture shows, by tactic.{' '}
        <span className="attack-drift-dot" aria-hidden="true" /> marks one no earlier capture of
        this network showed. Click a cell for its techniques.
      </p>
      <div className="attack-drift-scroll overflow-x-auto">
        <table className="attack-drift-grid">
          <thead>
            <tr>
              <th scope="col">Tactic</th>
              {data.map(s => (
                <th key={s.snapshotId} scope="col" className="whitespace-nowrap">
                  {label(s)}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {tactics.map(t => (
              <tr key={t.id}>
                <th scope="row" className="whitespace-nowrap">
                  {t.name} <span className="text-muted-foreground font-normal">{t.id}</span>
                </th>
                {data.map(s => {
                  if (s.state !== 'READ') {
                    return (
                      <td key={s.snapshotId} className="text-muted-foreground">
                        {s.state === 'PENDING' ? '…' : '?'}
                      </td>
                    );
                  }
                  const rows = cell(t.id, s);
                  const isNew = rows.some(r => r.firstSeen === true) && s.snapshotOrder > 0;
                  const active = picked?.tacticId === t.id && picked.snapshotId === s.snapshotId;
                  return (
                    <td key={s.snapshotId}>
                      {rows.length > 0 && (
                        <button
                          type="button"
                          className={`attack-drift-cell level-${Math.min(rows.length, 4)}${active ? ' active' : ''}`}
                          aria-label={`${t.name}, ${label(s)}: ${rows.length} technique${rows.length === 1 ? '' : 's'}${isNew ? ', new to the network' : ''}`}
                          aria-pressed={active}
                          onClick={() =>
                            setPicked(active ? null : { tacticId: t.id, snapshotId: s.snapshotId })
                          }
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
      {reading && (
        <p className="text-sm text-muted-foreground mt-2 mb-0">
          … : still reading that capture&apos;s techniques.
        </p>
      )}
      {data.some(s => s.state === 'FAILED') && (
        <p className="text-sm text-muted-foreground mt-2 mb-0">
          ? : that capture&apos;s techniques couldn&apos;t be read, so nothing after it is marked
          new.
        </p>
      )}
      <SideDrawer
        show={picked != null && pickedSnap != null}
        onHide={() => setPicked(null)}
        titleId="attack-drift-title"
        title={
          picked && pickedSnap
            ? `${ATTACK_TACTICS.find(t => t.id === picked.tacticId)?.name ?? picked.tacticId} in ${pickedFile?.fileName ?? label(pickedSnap)}`
            : ''
        }
      >
        <section data-testid="attack-drift-detail">
          <ul className="list-none pl-0 flex flex-col gap-1 text-sm mb-2">
            {pickedRows.map(r => (
              <li key={r.techniqueId} className="flex flex-wrap gap-2 items-baseline">
                <code>{r.techniqueId}</code>
                {r.techniqueName && <span>{r.techniqueName}</span>}
                {r.firstSeen === true && pickedSnap && pickedSnap.snapshotOrder > 0 && (
                  <span
                    className={cn(badgeVariants({ variant: 'default' }), 'bg-warning text-black')}
                  >
                    New to the network
                  </span>
                )}
              </li>
            ))}
          </ul>
          {pickedFile && (
            <Link to={`/analysis/${pickedFile.fileId}/attack`} className="text-sm">
              Open its ATT&amp;CK tab
            </Link>
          )}
        </section>
      </SideDrawer>
    </div>
  );
}
