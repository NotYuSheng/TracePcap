import { Spinner } from '@components/common/Spinner/Spinner';
import { SideDrawer } from '@components/common/SideDrawer';
import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { Alert } from '@components/common/Alert';

interface CreateNetworkModalProps {
  show: boolean;
  onHide: () => void;
  onCreate: (name: string, description: string) => Promise<void>;
}

export const CreateNetworkModal = ({ show, onHide, onCreate }: CreateNetworkModalProps) => {
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;
    setSaving(true);
    setError(null);
    try {
      await onCreate(name.trim(), description.trim());
      setName('');
      setDescription('');
      onHide();
    } catch {
      setError('Failed to create network. Please try again.');
    } finally {
      setSaving(false);
    }
  };

  const handleHide = () => {
    if (saving) return;
    setName('');
    setDescription('');
    setError(null);
    onHide();
  };

  return (
    <SideDrawer
      show={show}
      onHide={handleHide}
      title="New network"
      titleId="create-network-title"
      footer={
        <>
          <Button variant="secondary" onClick={handleHide} disabled={saving}>
            Cancel
          </Button>
          <Button type="submit" form="create-network-form" disabled={saving || !name.trim()}>
            {saving ? (
              <>
                <Spinner animation="border" size="sm" className="mr-2" />
                Creating…
              </>
            ) : (
              'Create network'
            )}
          </Button>
        </>
      }
    >
      <form id="create-network-form" onSubmit={handleSubmit}>
        <div>
          {error && (
            <Alert variant="danger" className="py-2">
              {error}
            </Alert>
          )}
          <div className="mb-4">
            <Label className="font-semibold" htmlFor="network-name">
              Name <span className="text-destructive">*</span>
            </Label>
            <Input
              id="network-name"
              type="text"
              placeholder="e.g. Office LAN, OT Segment A"
              value={name}
              onChange={e => setName(e.target.value)}
              maxLength={255}
              required
              autoFocus
            />
          </div>
          <div className="mb-4">
            <Label className="font-semibold" htmlFor="network-desc">
              Description
            </Label>
            <Textarea
              id="network-desc"
              rows={3}
              placeholder="Optional description of this network segment"
              value={description}
              onChange={e => setDescription(e.target.value)}
            />
          </div>
        </div>
      </form>
    </SideDrawer>
  );
};
