import { formatDateTime, fromZonedInputValue, toZonedInputValue } from '@/utils/formatters/time';
import { useEffect, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { Alert } from '@components/common/Alert';
import { Spinner } from '@components/common/Spinner/Spinner';
import { Pagination } from '@components/common/Pagination/Pagination';
import { apiClient } from '@/services/api/client';
import { API_ENDPOINTS } from '@/services/api/endpoints';
import type { NetworkExternalEvent } from '@/features/insights/types/insights.types';
import { PencilIcon, PlusIcon, Trash2Icon } from 'lucide-react';

interface ExternalEventsPanelProps {
  events: NetworkExternalEvent[];
  onAdd: (eventTime: string, title: string, description?: string) => Promise<void>;
  onUpdate: (
    eventId: string,
    eventTime: string,
    title: string,
    description?: string
  ) => Promise<void>;
  onDelete: (eventId: string) => Promise<void>;
}

/** A time as the value of an <input type="datetime-local">, on the display zone's clock. */
const toInputValue = (value: string): string => toZonedInputValue(value, { seconds: false });

export const ExternalEventsPanel = ({
  events,
  onAdd,
  onUpdate,
  onDelete,
}: ExternalEventsPanelProps) => {
  const [showForm, setShowForm] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [eventTime, setEventTime] = useState('');
  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [page, setPage] = useState(1);

  const PAGE_SIZE = 10;
  const totalPages = Math.ceil(events.length / PAGE_SIZE);
  const visibleEvents = events.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE);

  // Keep the current page in range as events are added/removed.
  useEffect(() => {
    if (page > totalPages && totalPages > 0) setPage(totalPages);
  }, [page, totalPages]);

  const resetForm = () => {
    setEditingId(null);
    setEventTime('');
    setTitle('');
    setDescription('');
    setError(null);
    setShowForm(false);
  };

  const openAddForm = async () => {
    setEditingId(null);
    setTitle('');
    setDescription('');
    setError(null);
    // Pre-fill with the server's time (it may differ from this machine's clock)
    try {
      const res = await apiClient.get<{ now: string }>(API_ENDPOINTS.SYSTEM_TIME);
      setEventTime(toInputValue(res.data.now));
    } catch {
      setEventTime(toInputValue(new Date().toISOString()));
    }
    setShowForm(true);
  };

  const openEditForm = (ev: NetworkExternalEvent) => {
    setEditingId(ev.id);
    setEventTime(toInputValue(ev.eventTime));
    setTitle(ev.title);
    setDescription(ev.description ?? '');
    setError(null);
    setShowForm(true);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!title.trim() || !eventTime) return;
    setSaving(true);
    setError(null);
    try {
      if (editingId) {
        await onUpdate(
          editingId,
          fromZonedInputValue(eventTime),
          title.trim(),
          description.trim() || undefined
        );
      } else {
        await onAdd(fromZonedInputValue(eventTime), title.trim(), description.trim() || undefined);
      }
      resetForm();
    } catch {
      setError(`Failed to ${editingId ? 'update' : 'add'} event. Please try again.`);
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
      {events.length === 0 && !showForm && (
        <p className="text-muted-foreground text-sm mb-4">
          No external events recorded. Add real-world events (maintenance windows, incidents, policy
          changes, etc.) to give the AI context when generating insights.
        </p>
      )}

      {events.length > 0 && (
        <div className="overflow-x-auto mb-4">
          <table className="data-table data-table-sm mb-0">
            <thead>
              <tr>
                <th>Time</th>
                <th>Event</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {visibleEvents.map(ev => (
                <tr key={ev.id}>
                  <td className="whitespace-nowrap text-sm text-muted-foreground">
                    {formatDateTime(ev.eventTime)}
                  </td>
                  <td>
                    <div className="text-sm font-semibold">{ev.title}</div>
                    {ev.description && (
                      <div className="text-muted-foreground" style={{ fontSize: '0.75rem' }}>
                        {ev.description}
                      </div>
                    )}
                  </td>
                  <td>
                    <div className="flex gap-1 justify-end">
                      <Button
                        variant="outline"
                        size="sm"
                        title="Edit event"
                        onClick={() => openEditForm(ev)}
                        disabled={deletingId === ev.id}
                      >
                        <PencilIcon aria-hidden="true" />
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        title="Delete event"
                        onClick={() => handleDelete(ev.id)}
                        disabled={deletingId === ev.id}
                        className="text-destructive"
                      >
                        {deletingId === ev.id ? (
                          <Spinner animation="border" size="sm" />
                        ) : (
                          <Trash2Icon aria-hidden="true" />
                        )}
                      </Button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {totalPages > 1 && (
            <Pagination
              currentPage={page}
              totalPages={totalPages}
              totalItems={events.length}
              pageSize={PAGE_SIZE}
              onPageChange={setPage}
              showPageSizeSelector={false}
            />
          )}
        </div>
      )}

      {showForm ? (
        <form onSubmit={handleSubmit} className="border rounded p-4 bg-muted">
          {error && (
            <Alert variant="danger" className="py-2 text-sm">
              {error}
            </Alert>
          )}
          <p className="text-muted-foreground text-sm mb-4">
            Record a real-world event that could explain a change in the network's behaviour (e.g.
            an audit notice, a policy rollout, a maintenance window, or an incident). The AI uses
            these to correlate observed traffic shifts with known activity.
          </p>
          <div className="grid grid-cols-12 gap-2">
            <div className="col-span-12 sm:col-span-4">
              <Label className="text-sm font-semibold">
                Date &amp; Time <span className="text-destructive">*</span>
              </Label>
              <Input
                type="datetime-local"
                value={eventTime}
                onChange={e => setEventTime(e.target.value)}
                required
                className="h-8 text-sm"
              />
              <p
                className="mt-1 block text-xs text-muted-foreground text-muted-foreground"
                style={{ fontSize: '0.7rem' }}
              >
                When the event actually happened (not when you logged it).
              </p>
            </div>
            <div className="col-span-12 sm:col-span-8">
              <Label className="text-sm font-semibold">
                Title <span className="text-destructive">*</span>
              </Label>
              <Input
                type="text"
                placeholder="e.g. Audit notice issued to staff — policy violations flagged for remediation"
                value={title}
                onChange={e => setTitle(e.target.value)}
                required
                className="h-8 text-sm"
              />
              <p
                className="mt-1 block text-xs text-muted-foreground text-muted-foreground"
                style={{ fontSize: '0.7rem' }}
              >
                A short, scannable summary of what happened.
              </p>
            </div>
            <div className="col-span-12">
              <Label className="text-sm font-semibold">Description (optional)</Label>
              <Textarea
                rows={2}
                placeholder="Additional context — who/what was affected, expected impact, follow-up actions…"
                value={description}
                onChange={e => setDescription(e.target.value)}
              />
            </div>
          </div>
          <div className="flex gap-2 mt-4">
            <Button size="sm" type="submit" disabled={saving || !title.trim() || !eventTime}>
              {saving ? <Spinner animation="border" size="sm" className="mr-1" /> : null}
              {editingId ? 'Save Changes' : 'Add Event'}
            </Button>
            <Button variant="secondary" size="sm" onClick={resetForm} disabled={saving}>
              Cancel
            </Button>
          </div>
        </form>
      ) : (
        <Button variant="outline" size="sm" onClick={openAddForm}>
          <PlusIcon className="mr-1" aria-hidden="true" />
          Add Event
        </Button>
      )}
    </div>
  );
};
