import { useState } from 'react';
import { Button, Form } from '@govtechsg/sgds-react';
import { SideDrawer } from '@components/common/SideDrawer';
import { Alert } from '@components/common/Alert';
import { monitorService, type NetworkBundleImport } from '@/features/monitor/services/monitorService';

interface ImportNetworkDrawerProps {
  show: boolean;
  onHide: () => void;
  /** After a network was made from the bundle. */
  onImported: (result: NetworkBundleImport) => void;
}

/**
 * Makes a new monitored network from a bundle exported on another deployment (#482). Nothing
 * existing changes; a name already in use gets "(imported)".
 */
export function ImportNetworkDrawer({ show, onHide, onImported }: ImportNetworkDrawerProps) {
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const close = () => {
    setFile(null);
    setError(null);
    onHide();
  };

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!file) return;
    setBusy(true);
    setError(null);
    try {
      let bundle: unknown;
      try {
        bundle = JSON.parse(await file.text());
      } catch {
        throw new Error("That file isn't a network bundle: it isn't JSON.");
      }
      const result = await monitorService.importNetwork(bundle);
      setFile(null);
      onImported(result);
    } catch (err) {
      // The backend says why it refused (not a bundle, a newer format); else the parse error's own words.
      const fromApi = (err as { response?: { data?: { message?: string } } }).response?.data?.message;
      setError(fromApi || (err instanceof Error ? err.message : null) || "The network couldn't be imported.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <SideDrawer
      show={show}
      onHide={close}
      title="Import a network"
      titleId="import-network-title"
      footer={
        <>
          <Button type="button" variant="outline-secondary" onClick={close} disabled={busy}>
            Cancel
          </Button>
          <Button type="submit" form="import-network-form" variant="primary" disabled={!file || busy}>
            {busy ? 'Importing…' : 'Import'}
          </Button>
        </>
      }
    >
      <form id="import-network-form" onSubmit={submit}>
        <p className="small text-muted">
          Choose a bundle exported from a network on another TracePcap (<strong>Export bundle</strong> in the network's ··· menu).
          It comes in as a new network with its settings, baseline, subnet labels, address ranges, organisation rules,
          detection rules, device links, timeline events and notes. Captures aren't in bundles yet: add them to the
          new network afterwards.
        </p>
        <Form.Group controlId="import-network-file">
          <Form.Label>Bundle file</Form.Label>
          <Form.Control
            type="file"
            accept=".json,application/json"
            onChange={(e: React.ChangeEvent<HTMLInputElement>) => setFile(e.target.files?.[0] ?? null)}
          />
        </Form.Group>
        {error && (
          <Alert variant="danger" className="mt-3 mb-0">
            {error}
          </Alert>
        )}
      </form>
    </SideDrawer>
  );
}
