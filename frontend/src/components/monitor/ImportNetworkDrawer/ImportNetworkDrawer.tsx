import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { Input } from '@/components/ui/input';
import { SideDrawer } from '@components/common/SideDrawer';
import { Alert } from '@components/common/Alert';
import {
  monitorService,
  type NetworkBundleImport,
} from '@/features/monitor/services/monitorService';
import { readTar } from '@/features/monitor/services/bundleTar';
import { uploadService } from '@/features/upload/services/uploadService';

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
  const [step, setStep] = useState<string | null>(null);

  const close = () => {
    if (busy) return; // captures are uploading; closing would leave them half done
    setFile(null);
    setError(null);
    setStep(null);
    onHide();
  };

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!file) return;
    setBusy(true);
    setError(null);
    try {
      const bundle = file.name.toLowerCase().endsWith('.tar')
        ? await withCaptures(file, setStep)
        : await jsonBundle(file);
      setStep('Making the network…');
      const result = await monitorService.importNetwork(bundle);
      setFile(null);
      onImported(result);
    } catch (err) {
      // The backend says why it refused (not a bundle, a newer format); else the parse error's own words.
      const fromApi = (err as { response?: { data?: { message?: string } } }).response?.data
        ?.message;
      setError(
        fromApi ||
          (err instanceof Error ? err.message : null) ||
          "The network couldn't be imported."
      );
    } finally {
      setBusy(false);
      setStep(null);
    }
  };

  return (
    <SideDrawer
      show={show}
      onHide={close}
      title="Import a network"
      titleId="import-network-title"
      closable={!busy}
      footer={
        <>
          <Button variant="outline" type="button" onClick={close} disabled={busy}>
            Cancel
          </Button>
          <Button type="submit" form="import-network-form" disabled={!file || busy}>
            {busy ? 'Importing…' : 'Import'}
          </Button>
        </>
      }
    >
      <form id="import-network-form" onSubmit={submit}>
        <p className="text-sm text-muted-foreground">
          Choose a bundle exported from a network on another TracePcap (
          <strong>Export bundle</strong> in the network's ··· menu). It comes in as a new network
          with its settings, baseline, subnet labels, address ranges, organisation rules, detection
          rules, device links, timeline events and notes. A bundle <strong>with captures</strong> (a
          .tar) also brings each capture: they're uploaded and analysed here first, then added with
          their reviews, notes and role labels. That takes as long as analysing them would.
        </p>
        <div>
          <Label htmlFor="import-network-file">Bundle file</Label>
          <Input
            id="import-network-file"
            type="file"
            accept=".json,.tar,application/json,application/x-tar"
            disabled={busy}
            onChange={(e: React.ChangeEvent<HTMLInputElement>) =>
              setFile(e.target.files?.[0] ?? null)
            }
          />
        </div>
        {step && (
          <p className="text-sm mt-4 mb-0" role="status">
            {step}
          </p>
        )}
        {error && (
          <Alert variant="danger" className="mt-4 mb-0">
            {error}
          </Alert>
        )}
      </form>
    </SideDrawer>
  );
}

async function jsonBundle(file: Blob): Promise<unknown> {
  try {
    return JSON.parse(await file.text());
  } catch {
    throw new Error("That file isn't a network bundle: it isn't JSON.");
  }
}

interface BundleSnapshot {
  fileName?: string;
  capture?: string;
  fileId?: string;
}

const POLL_MS = 3000;

/**
 * A bundle with captures: uploads each one (a capture already here is used as it is), waits until
 * they're all analysed, and names each snapshot's capture in the bundle for the import.
 */
async function withCaptures(archive: File, setStep: (s: string) => void): Promise<unknown> {
  setStep('Reading the bundle…');
  const entries = await readTar(archive);
  const json = entries.find(e => e.name === 'network.json');
  if (!json) throw new Error("That .tar isn't a network bundle: it has no network.json.");
  const bundle = (await jsonBundle(json.blob)) as { snapshots?: BundleSnapshot[] };
  const snaps = bundle.snapshots ?? [];
  for (const [i, snap] of snaps.entries()) {
    const entry = entries.find(e => e.name === snap.capture);
    const name = snap.fileName ?? `capture ${i + 1}`;
    if (!entry) throw new Error(`The bundle is missing ${name}.`);
    const label = `Uploading ${name} (${i + 1} of ${snaps.length})`;
    setStep(`${label}…`);
    try {
      const result = await uploadService.uploadPcap(
        new File([entry.blob], name),
        p => setStep(`${label} · ${p}%`),
        {
          enableNdpi: true,
          enableSuricata: true,
          enableFileExtraction: true,
          source: 'MONITOR',
          expires: false,
        }
      );
      snap.fileId = result.fileId;
    } catch (err) {
      const existing = (
        err as { response?: { status?: number; data?: { existingFileId?: string } } }
      ).response;
      if (existing?.status === 409 && existing.data?.existingFileId)
        snap.fileId = existing.data.existingFileId;
      else throw err;
    }
  }
  // Every capture analysed before the network is made.
  for (;;) {
    const statuses = await Promise.all(snaps.map(s => uploadService.getUploadStatus(s.fileId!)));
    const failed = statuses.findIndex(st => String(st.status).toLowerCase() === 'failed');
    if (failed >= 0)
      throw new Error(
        `${snaps[failed].fileName ?? 'A capture'} couldn't be analysed, so the network wasn't made.`
      );
    const done = statuses.filter(st => String(st.status).toLowerCase() === 'completed').length;
    if (done === snaps.length) break;
    setStep(`Analysing the captures: ${done} of ${snaps.length} done…`);
    await new Promise(res => setTimeout(res, POLL_MS));
  }
  return bundle;
}
