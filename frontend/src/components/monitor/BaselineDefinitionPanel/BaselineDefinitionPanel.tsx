import { Spinner } from '@components/common/Spinner/Spinner';
import { useEffect, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Label } from '@/components/ui/label';
import { Input } from '@/components/ui/input';
import { NativeSelect } from '@/components/ui/native-select';
import { Alert } from '@components/common/Alert';
import { Pagination } from '@components/common/Pagination/Pagination';
import type { BaselineDefinition, BaselineEntryType } from '@/features/monitor/types/monitor.types';
import { PlusIcon, Trash2Icon } from 'lucide-react';

const ENTRY_TYPES: BaselineEntryType[] = [
  'DEVICE',
  'IP_MAC_BINDING',
  'GATEWAY',
  'PROTOCOL',
  'APP',
  'VPN_FINGERPRINT',
];

const ENTRY_TYPE_LABELS: Record<BaselineEntryType, string> = {
  DEVICE: 'Device (MAC)',
  IP_MAC_BINDING: 'IP ↔ MAC Binding',
  GATEWAY: 'Gateway IP',
  PROTOCOL: 'Protocol',
  APP: 'Application',
  VPN_FINGERPRINT: 'VPN Fingerprint',
};

// Per-type field config: what to label/placeholder the key and value fields,
// and whether the value field is used at all.
const FIELD_CONFIG: Record<
  BaselineEntryType,
  {
    keyLabel: string;
    keyPlaceholder: string;
    valueLabel?: string;
    valuePlaceholder?: string;
  }
> = {
  DEVICE: {
    keyLabel: 'MAC Address',
    keyPlaceholder: 'e.g. aa:bb:cc:dd:ee:ff',
    valueLabel: 'Expected IP (optional)',
    valuePlaceholder: 'e.g. 192.168.1.10',
  },
  IP_MAC_BINDING: {
    keyLabel: 'IP Address',
    keyPlaceholder: 'e.g. 192.168.1.1',
    valueLabel: 'Expected MAC',
    valuePlaceholder: 'e.g. aa:bb:cc:dd:ee:ff',
  },
  GATEWAY: {
    keyLabel: 'Gateway IP',
    keyPlaceholder: 'e.g. 192.168.1.1',
  },
  PROTOCOL: {
    keyLabel: 'Protocol Name',
    keyPlaceholder: 'e.g. HTTP, DNS, TLS',
  },
  APP: {
    keyLabel: 'Application Name',
    keyPlaceholder: 'e.g. Zoom, Teams, Spotify',
  },
  VPN_FINGERPRINT: {
    keyLabel: 'VPN Risk String',
    keyPlaceholder: 'e.g. VPN, OpenVPN, WireGuard',
  },
};

interface BaselineDefinitionPanelProps {
  networkId: string;
  definitions: BaselineDefinition[];
  onAdd: (
    entryType: BaselineEntryType,
    entityKey: string,
    entityValue?: string,
    notes?: string
  ) => Promise<void>;
  onDelete: (id: string) => Promise<void>;
}

export const BaselineDefinitionPanel = ({
  definitions,
  onAdd,
  onDelete,
}: BaselineDefinitionPanelProps) => {
  const [showForm, setShowForm] = useState(false);
  const [entryType, setEntryType] = useState<BaselineEntryType>('DEVICE');
  const [entityKey, setEntityKey] = useState('');
  const [entityValue, setEntityValue] = useState('');
  const [notes, setNotes] = useState('');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [page, setPage] = useState(1);

  const PAGE_SIZE = 10;
  const totalPages = Math.ceil(definitions.length / PAGE_SIZE);
  const visibleDefinitions = definitions.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE);

  // Keep the current page in range as entries are added/removed.
  useEffect(() => {
    if (page > totalPages && totalPages > 0) setPage(totalPages);
  }, [page, totalPages]);

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!entityKey.trim()) return;
    setSaving(true);
    setError(null);
    try {
      await onAdd(
        entryType,
        entityKey.trim(),
        entityValue.trim() || undefined,
        notes.trim() || undefined
      );
      setEntityKey('');
      setEntityValue('');
      setNotes('');
      setShowForm(false);
    } catch {
      setError('Failed to add entry. Please try again.');
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async (id: string) => {
    setDeletingId(id);
    try {
      await onDelete(id);
    } finally {
      setDeletingId(null);
    }
  };

  return (
    <div>
      {definitions.length === 0 && !showForm && (
        <div className="text-muted-foreground text-sm mb-4">
          No manual baseline entries yet. Add expected devices, protocols, or services for this
          network.
        </div>
      )}

      {definitions.length > 0 && (
        <div className="overflow-x-auto mb-4">
          <table className="data-table data-table-sm mb-0">
            <thead>
              <tr>
                <th>Type</th>
                <th>Value</th>
                <th>Notes</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {visibleDefinitions.map(def => (
                <tr key={def.id}>
                  <td>
                    <Badge variant="light" className="border">
                      {ENTRY_TYPE_LABELS[def.entryType] ?? def.entryType}
                    </Badge>
                  </td>
                  <td>
                    <code>{def.entityKey}</code>
                    {def.entityValue && (
                      <span className="text-muted-foreground ml-2">
                        → <code>{def.entityValue}</code>
                      </span>
                    )}
                  </td>
                  <td>
                    <small className="text-muted-foreground">{def.notes ?? '—'}</small>
                  </td>
                  <td>
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => handleDelete(def.id)}
                      disabled={deletingId === def.id}
                      className="text-destructive"
                    >
                      {deletingId === def.id ? (
                        <Spinner animation="border" size="sm" />
                      ) : (
                        <Trash2Icon aria-hidden="true" />
                      )}
                    </Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {totalPages > 1 && (
            <Pagination
              currentPage={page}
              totalPages={totalPages}
              totalItems={definitions.length}
              pageSize={PAGE_SIZE}
              onPageChange={setPage}
              showPageSizeSelector={false}
            />
          )}
        </div>
      )}

      {showForm ? (
        <form onSubmit={handleAdd} className="border rounded p-4 bg-muted">
          {error && (
            <Alert variant="danger" className="py-2 text-sm">
              {error}
            </Alert>
          )}
          <div className="grid grid-cols-12 gap-2">
            <div className="col-span-12 sm:col-span-3">
              <Label className="text-sm font-semibold">Type</Label>
              <NativeSelect
                size="sm"
                value={entryType}
                onChange={e => {
                  setEntryType(e.target.value as BaselineEntryType);
                  setEntityKey('');
                  setEntityValue('');
                }}
              >
                {ENTRY_TYPES.map(t => (
                  <option key={t} value={t}>
                    {ENTRY_TYPE_LABELS[t]}
                  </option>
                ))}
              </NativeSelect>
            </div>
            <div
              className={
                FIELD_CONFIG[entryType].valueLabel
                  ? 'col-span-12 sm:col-span-3'
                  : 'col-span-12 sm:col-span-5'
              }
            >
              <Label className="text-sm font-semibold">
                {FIELD_CONFIG[entryType].keyLabel} <span className="text-destructive">*</span>
              </Label>
              <Input
                type="text"
                placeholder={FIELD_CONFIG[entryType].keyPlaceholder}
                value={entityKey}
                onChange={e => setEntityKey(e.target.value)}
                required
                className="h-8 text-sm"
              />
            </div>
            {FIELD_CONFIG[entryType].valueLabel && (
              <div className="col-span-12 sm:col-span-3">
                <Label className="text-sm font-semibold">
                  {FIELD_CONFIG[entryType].valueLabel}
                </Label>
                <Input
                  type="text"
                  placeholder={FIELD_CONFIG[entryType].valuePlaceholder}
                  value={entityValue}
                  onChange={e => setEntityValue(e.target.value)}
                  className="h-8 text-sm"
                />
              </div>
            )}
            <div
              className={
                FIELD_CONFIG[entryType].valueLabel
                  ? 'col-span-12 sm:col-span-3'
                  : 'col-span-12 sm:col-span-4'
              }
            >
              <Label className="text-sm font-semibold">Notes</Label>
              <Input
                type="text"
                placeholder="Optional"
                value={notes}
                onChange={e => setNotes(e.target.value)}
                className="h-8 text-sm"
              />
            </div>
          </div>
          <div className="flex gap-2 mt-4">
            <Button size="sm" type="submit" disabled={saving || !entityKey.trim()}>
              {saving ? <Spinner animation="border" size="sm" className="mr-1" /> : null}
              Add Entry
            </Button>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => setShowForm(false)}
              disabled={saving}
            >
              Cancel
            </Button>
          </div>
        </form>
      ) : (
        <Button variant="outline" size="sm" onClick={() => setShowForm(true)}>
          <PlusIcon className="mr-1" aria-hidden="true" />
          Add Entry
        </Button>
      )}
    </div>
  );
};
