import { SideDrawer } from '@components/common/SideDrawer';
import { Spinner } from '@components/common/Spinner/Spinner';
import { useState, useEffect } from 'react';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { staleEditMessage } from '@/features/monitor/utils/staleEdit';
import { Alert } from '@components/common/Alert';

interface EditNetworkModalProps {
  show: boolean;
  onHide: () => void;
  initialName: string;
  initialDescription: string | null;
  onSave: (name: string, description: string) => Promise<void>;
}

export const EditNetworkModal = ({
  show,
  onHide,
  initialName,
  initialDescription,
  onSave,
}: EditNetworkModalProps) => {
  const [name, setName] = useState(initialName);
  const [description, setDescription] = useState(initialDescription ?? '');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (show) {
      setName(initialName);
      setDescription(initialDescription ?? '');
      setError(null);
    }
  }, [show, initialName, initialDescription]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;
    setSaving(true);
    setError(null);
    try {
      await onSave(name.trim(), description.trim());
      onHide();
    } catch (err) {
      setError(staleEditMessage(err) ?? 'Failed to save changes. Please try again.');
    } finally {
      setSaving(false);
    }
  };

  const handleHide = () => {
    if (saving) return;
    onHide();
  };

  return (
    <SideDrawer
      show={show}
      onHide={handleHide}
      title="Edit Network"
      titleId="edit-network-title"
      footer={
        <>
          <Button variant="secondary" onClick={handleHide} disabled={saving}>
            Cancel
          </Button>
          <Button type="submit" form="edit-network-form" disabled={saving || !name.trim()}>
            {saving ? (
              <>
                <Spinner animation="border" size="sm" className="mr-2" />
                Saving…
              </>
            ) : (
              'Save Changes'
            )}
          </Button>
        </>
      }
    >
      <form onSubmit={handleSubmit} id="edit-network-form">
        {error && (
          <Alert variant="danger" className="py-2">
            {error}
          </Alert>
        )}
        <div className="mb-4">
          <Label className="font-semibold" htmlFor="edit-network-name">
            Name <span className="text-destructive">*</span>
          </Label>
          <Input
            id="edit-network-name"
            type="text"
            value={name}
            onChange={e => setName(e.target.value)}
            maxLength={255}
            required
            autoFocus
          />
        </div>
        <div className="mb-4">
          <Label className="font-semibold" htmlFor="edit-network-desc">
            Description
          </Label>
          <Textarea
            id="edit-network-desc"
            rows={3}
            placeholder="Optional description of this network segment"
            value={description}
            onChange={e => setDescription(e.target.value)}
          />
        </div>
      </form>
    </SideDrawer>
  );
};
