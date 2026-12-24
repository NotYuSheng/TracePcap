import { useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Alert } from '@components/common/Alert';
import type { ServiceTabConfig, ServiceLogCellContext } from '@/features/network/serviceTabs';
import './ServiceLogTab.css';
import { Spinner } from '@components/common/Spinner/Spinner';
import { ShieldAlertIcon } from 'lucide-react';

interface ServiceLogTabProps {
  fileId: string;
  ip: string;
  config: ServiceTabConfig<unknown, unknown>;
}

/**
 * Renders one service-role tab inside the node-details modal: lazy-loads the host's per-role detail
 * and shows a suspicious banner, a one-line summary, and a config-driven table. Generic across roles
 * — DNS today, web/API servers later — by swapping the {@link ServiceTabConfig}.
 */
export function ServiceLogTab({ fileId, ip, config }: ServiceLogTabProps) {
  const navigate = useNavigate();
  const [detail, setDetail] = useState<unknown | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Cell context: lets columns render "view packet" links that jump to the Conversations tab.
  const cellCtx = useMemo<ServiceLogCellContext>(
    () => ({
      fileId,
      openPacket: frame => navigate(`/analysis/${fileId}/conversations?packet=${frame}`),
    }),
    [fileId, navigate]
  );

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    config
      .fetchDetail(fileId, ip)
      .then(d => {
        if (active) setDetail(d);
      })
      .catch(e => {
        if (active) setError(e instanceof Error ? e.message : 'Failed to load');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [fileId, ip, config]);

  if (loading) {
    return (
      <div className="text-center py-6">
        <Spinner size="sm" className="text-primary" />
        <p className="text-muted-foreground mt-2 text-sm">Loading {config.label} activity…</p>
      </div>
    );
  }
  if (error) {
    return (
      <Alert variant="warning" className="py-2 text-sm mb-0">
        {error}
      </Alert>
    );
  }
  if (!detail) return null;

  const rows = config.getRows(detail);
  const banner = config.getBanner(detail);
  const infoFields = config.getInfoFields?.(detail) ?? [];
  // Fields by where they sit in an entry; a column with no slot is the title if it comes first.
  const slotOf = (i: number) => config.columns[i].slot ?? (i === 0 ? 'title' : 'meta');
  const bySlot = (slot: string) => config.columns.filter((_, i) => slotOf(i) === slot);
  const lead = bySlot('lead');
  const title = bySlot('title');
  const aside = bySlot('aside');
  const meta = bySlot('meta');

  return (
    <div>
      {banner && (
        <Alert variant="danger" className="py-2">
          <ShieldAlertIcon className="mr-2" aria-hidden="true" />
          {banner}
        </Alert>
      )}
      {infoFields.length > 0 && (
        <dl className="grid grid-cols-12 gap-x-6 mb-2 text-sm">
          {infoFields.map(field => (
            <div className="col-span-12 flex gap-2 mb-1" key={field.label}>
              <dt className="text-muted-foreground" style={{ minWidth: 130, flexShrink: 0 }}>
                {field.label}
              </dt>
              <dd className="mb-0">{field.value}</dd>
            </div>
          ))}
        </dl>
      )}
      <p className="text-muted-foreground text-sm mb-2">{config.getSummary(detail)}</p>
      {rows.length > 0 && (
        <ul className="svc-list" aria-label={`${config.label} activity`}>
          {rows.map((row, i) => (
            <li
              key={i}
              className={`svc-item py-2 px-3 border-t border-t-(--tp-border) text-[0.82rem] first:[border-top:0]${config.rowTone?.(row) === 'danger' ? ' svc-item-danger [box-shadow:inset_3px_0_0_#dc2626] bg-[rgb(220_38_38_/_5%)]' : ''}`}
            >
              <div className="svc-item-head flex items-baseline gap-2">
                {lead.map(col => (
                  <span key={col.header} className="svc-lead shrink-0">
                    {col.cell(row, cellCtx)}
                  </span>
                ))}
                <span className="svc-title flex-1 min-w-0 wrap-anywhere">
                  {title.map(col => (
                    <span key={col.header}>{col.cell(row, cellCtx)}</span>
                  ))}
                </span>
                {aside.map(col => (
                  <span
                    key={col.header}
                    className="svc-aside shrink-0 text-(--tp-text-muted) tabular-nums"
                  >
                    {col.cell(row, cellCtx)}
                  </span>
                ))}
              </div>
              {meta.length > 0 && (
                <div className="svc-item-meta flex flex-wrap gap-y-0.5 gap-x-3.5 mt-[3px] text-[0.76rem] text-(--tp-text-muted)">
                  {meta.map(col => (
                    <span key={col.header} className="svc-meta">
                      <span className="svc-meta-label font-semibold text-(--tp-text-muted) uppercase text-[0.66rem] tracking-[0.04em]">
                        {col.header}
                      </span>{' '}
                      {col.cell(row, cellCtx)}
                    </span>
                  ))}
                </div>
              )}
            </li>
          ))}
        </ul>
      )}
      {rows.length === 0 && (
        <p className="text-muted-foreground text-sm italic mt-2 mb-0">
          No {config.label} activity recorded.
        </p>
      )}
    </div>
  );
}
