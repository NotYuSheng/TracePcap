import { formatDateTime } from '@/utils/formatters/time';
import { useEffect, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Alert } from '@components/common/Alert';
import { Spinner } from '@components/common/Spinner/Spinner';
import { Pagination } from '@components/common/Pagination/Pagination';
import type { NetworkAnnotation } from '@/features/insights/types/insights.types';
import { Textarea } from '@/components/ui/textarea';
import { PencilIcon, Trash2Icon } from 'lucide-react';

interface NetworkAnnotationsPanelProps {
  annotations: NetworkAnnotation[];
  onAdd: (body: string) => Promise<void>;
  onUpdate: (annotationId: string, body: string) => Promise<void>;
  onDelete: (annotationId: string) => Promise<void>;
}

function AnnotationRow({
  annotation,
  onUpdate,
  onDelete,
}: {
  annotation: NetworkAnnotation;
  onUpdate: (id: string, body: string) => Promise<void>;
  onDelete: (id: string) => Promise<void>;
}) {
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState(annotation.body);
  const [saving, setSaving] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const handleSave = async () => {
    if (!draft.trim()) return;
    setSaving(true);
    try {
      await onUpdate(annotation.id, draft.trim());
      setEditing(false);
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async () => {
    setDeleting(true);
    try {
      await onDelete(annotation.id);
    } finally {
      setDeleting(false);
    }
  };

  if (editing) {
    return (
      <div className="border rounded p-2 mb-2 bg-muted">
        <Textarea
          className="h-8 text-sm mb-2"
          rows={3}
          value={draft}
          onChange={e => setDraft(e.target.value)}
          autoFocus
        />
        <div className="flex gap-2">
          <Button size="sm" onClick={handleSave} disabled={saving || !draft.trim()}>
            {saving ? <Spinner animation="border" size="sm" className="mr-1" /> : null}
            Save
          </Button>
          <Button
            variant="outline"
            size="sm"
            onClick={() => {
              setEditing(false);
              setDraft(annotation.body);
            }}
            disabled={saving}
          >
            Cancel
          </Button>
        </div>
      </div>
    );
  }

  return (
    <div className="flex justify-between items-start border rounded p-2 mb-2 bg-muted">
      <div style={{ flex: 1 }}>
        <div className="text-sm" style={{ whiteSpace: 'pre-wrap' }}>
          {annotation.body}
        </div>
        <div className="text-muted-foreground mt-1" style={{ fontSize: '0.7rem' }}>
          {formatDateTime(annotation.createdAt)}
          {annotation.updatedAt !== annotation.createdAt && ' (edited)'}
        </div>
      </div>
      <div className="flex gap-1 ml-2 shrink-0">
        <Button variant="outline" size="sm" onClick={() => setEditing(true)}>
          <PencilIcon aria-hidden="true" />
        </Button>
        <Button
          variant="outline"
          size="sm"
          onClick={handleDelete}
          disabled={deleting}
          className="text-destructive"
        >
          {deleting ? <Spinner animation="border" size="sm" /> : <Trash2Icon aria-hidden="true" />}
        </Button>
      </div>
    </div>
  );
}

export const NetworkAnnotationsPanel = ({
  annotations,
  onAdd,
  onUpdate,
  onDelete,
}: NetworkAnnotationsPanelProps) => {
  const [body, setBody] = useState('');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [page, setPage] = useState(1);

  const PAGE_SIZE = 10;
  const totalPages = Math.ceil(annotations.length / PAGE_SIZE);
  const visibleAnnotations = annotations.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE);

  // Keep the current page in range as annotations are added/removed.
  useEffect(() => {
    if (page > totalPages && totalPages > 0) setPage(totalPages);
  }, [page, totalPages]);

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!body.trim()) return;
    setSaving(true);
    setError(null);
    try {
      await onAdd(body.trim());
      setBody('');
    } catch {
      setError('Failed to save annotation. Please try again.');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div>
      {annotations.length === 0 && (
        <p className="text-muted-foreground text-sm mb-4">
          No annotations yet. Add analyst notes — they will be fed to the AI as context when
          generating insights.
        </p>
      )}

      {annotations.length > 0 && (
        <div className="mb-4">
          {visibleAnnotations.map(a => (
            <AnnotationRow key={a.id} annotation={a} onUpdate={onUpdate} onDelete={onDelete} />
          ))}
          {totalPages > 1 && (
            <Pagination
              currentPage={page}
              totalPages={totalPages}
              totalItems={annotations.length}
              pageSize={PAGE_SIZE}
              onPageChange={setPage}
              showPageSizeSelector={false}
            />
          )}
        </div>
      )}

      <form onSubmit={handleAdd}>
        {error && (
          <Alert variant="danger" className="py-2 text-sm">
            {error}
          </Alert>
        )}
        <Textarea
          className="h-8 text-sm mb-2"
          rows={3}
          placeholder="Write an analyst annotation… (e.g. 'New PLC installed on 192.168.1.45 during maintenance window')"
          value={body}
          onChange={e => setBody(e.target.value)}
        />
        <Button variant="outline" size="sm" type="submit" disabled={saving || !body.trim()}>
          {saving ? <Spinner animation="border" size="sm" className="mr-1" /> : null}
          Add Annotation
        </Button>
      </form>
    </div>
  );
};
