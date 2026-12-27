import { SideDrawer } from '@components/common/SideDrawer';
import { Spinner } from '@components/common/Spinner/Spinner';
import { useEffect, useRef, useState } from 'react';
import { Button, buttonVariants } from '@/components/ui/button';
import { Badge, badgeVariants } from '@/components/ui/badge';
import { Alert } from '@components/common/Alert';
import { useDropzone } from 'react-dropzone';
import { apiClient } from '@/services/api/client';
import { API_ENDPOINTS } from '@/services/api/endpoints';
import { uploadService } from '@/features/upload/services/uploadService';
import { subnetService } from '@/features/subnets/services/subnetService';
import type { SubnetOverrideInput } from '@/features/monitor/types/monitor.types';
import type { SubnetDefinition } from '@/features/subnets/types/subnet.types';
import { cn } from '@/lib/utils';
import { Input } from '@/components/ui/input';
import { CHECK_BOX_CLASS } from '@components/common/Check';
import {
  CircleCheckIcon,
  CloudUploadIcon,
  HistoryIcon,
  NetworkIcon,
  PlusIcon,
  SlidersHorizontalIcon,
  Trash2Icon,
  UploadIcon,
} from 'lucide-react';
import { Icon } from '@components/common/Icon';

interface AddSnapshotModalProps {
  show: boolean;
  onHide: () => void;
  existingFileIds: string[];
  /** The network the snapshot goes into: its subnets (own entries layered on the default) prefill the list. */
  networkId?: string;
  onAdd: (fileId: string, subnetOverrides?: SubnetOverrideInput[]) => Promise<void>;
}

async function pollUntilComplete(fileId: string, signal: AbortSignal): Promise<void> {
  while (!signal.aborted) {
    const res = await apiClient.get(API_ENDPOINTS.FILE_METADATA(fileId));
    const status: string = (res.data?.status ?? '').toUpperCase();
    if (status === 'COMPLETED') return;
    if (status === 'ERROR' || status === 'FAILED') throw new Error('Analysis failed');
    await new Promise(r => setTimeout(r, 2000));
  }
}

function globalToInput(s: SubnetDefinition): SubnetOverrideInput {
  return {
    cidr: s.cidr,
    label: s.label ?? null,
    description: s.description ?? null,
    inherited: true,
  };
}

export const AddSnapshotModal = ({ show, onHide, networkId, onAdd }: AddSnapshotModalProps) => {
  const [uploadFiles, setUploadFiles] = useState<File[]>([]);
  const [uploadProgress, setUploadProgress] = useState(0);
  const [uploadPhase, setUploadPhase] = useState<
    'idle' | 'uploading' | 'analyzing' | 'adding' | 'done' | 'error'
  >('idle');
  const [uploadCurrent, setUploadCurrent] = useState(0);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  // Analysis options (mirrors the upload page): file extraction on by default (nDPI always runs, ADR 0001),
  // Suricata IDS off by default because it adds significant processing time.
  const [showAnalysisOptions, setShowAnalysisOptions] = useState(false);
  const [enableSuricata, setEnableSuricata] = useState(false);
  const [enableFileExtraction, setEnableFileExtraction] = useState(true);

  // Subnet override state
  const [showSubnets, setShowSubnets] = useState(false);
  const [subnetOverrides, setSubnetOverrides] = useState<SubnetOverrideInput[]>([]);
  const [subnetOverridesActive, setSubnetOverridesActive] = useState(false);
  const [loadingSubnets, setLoadingSubnets] = useState(false);
  const [newCidr, setNewCidr] = useState('');
  const [newLabel, setNewLabel] = useState('');

  useEffect(() => {
    if (!show) return;
    setUploadFiles([]);
    setUploadProgress(0);
    setUploadPhase('idle');
    setUploadCurrent(0);
    setUploadError(null);
    setShowAnalysisOptions(false);
    setEnableSuricata(false);
    setEnableFileExtraction(true);
    setShowSubnets(false);
    setSubnetOverrides([]);
    setSubnetOverridesActive(false);
    setNewCidr('');
    setNewLabel('');
  }, [show]);

  const handleToggleSubnets = async () => {
    const next = !showSubnets;
    setShowSubnets(next);
    // Load globals for display but do NOT set subnetOverridesActive — overrides are only
    // sent if the user explicitly edits the list (add/remove/modify a row).
    if (next && !subnetOverridesActive && subnetOverrides.length === 0) {
      setLoadingSubnets(true);
      try {
        const globals = await subnetService.list(networkId);
        setSubnetOverrides(globals.map(globalToInput));
      } catch {
        // fetch failed — user can still add CIDRs manually
      } finally {
        setLoadingSubnets(false);
      }
    }
  };

  const updateOverride = (index: number, field: 'cidr' | 'label', value: string | null) => {
    if (field === 'cidr') {
      const nextCidr = (value ?? '').trim().toLowerCase();
      if (
        nextCidr &&
        subnetOverrides.some((o, i) => i !== index && o.cidr.trim().toLowerCase() === nextCidr)
      )
        return;
    }
    setSubnetOverridesActive(true);
    setSubnetOverrides(prev =>
      prev.map((o, i) => (i === index ? { ...o, [field]: value, inherited: false } : o))
    );
  };

  const removeOverride = (index: number) => {
    setSubnetOverridesActive(true);
    setSubnetOverrides(prev => prev.filter((_, i) => i !== index));
  };

  const addOverride = () => {
    const cidr = newCidr.trim();
    if (!cidr) return;
    const normalized = cidr.toLowerCase();
    if (subnetOverrides.some(o => o.cidr.trim().toLowerCase() === normalized)) return;
    setSubnetOverridesActive(true);
    setSubnetOverrides(prev => [
      ...prev,
      { cidr, label: newLabel.trim() || null, description: null, inherited: false },
    ]);
    setNewCidr('');
    setNewLabel('');
  };

  // Warn before discarding unsaved work (selected files, edited subnet overrides, or analysis
  // options changed away from their defaults).
  const analysisOptionsChanged = enableSuricata || !enableFileExtraction;
  const hasUnsavedChanges =
    uploadFiles.length > 0 ||
    subnetOverridesActive ||
    analysisOptionsChanged ||
    newCidr.trim().length > 0 ||
    newLabel.trim().length > 0;

  const handleClose = () => {
    if (isBusy) return;
    if (
      hasUnsavedChanges &&
      !window.confirm(
        'Discard unsaved changes? Your selected file and subnet overrides will be lost.'
      )
    ) {
      return;
    }
    onHide();
  };

  const { getRootProps, getInputProps, isDragActive } = useDropzone({
    accept: { 'application/vnd.tcpdump.pcap': ['.pcap', '.pcapng', '.cap'] },
    multiple: true,
    disabled: uploadPhase !== 'idle',
    onDrop: accepted => {
      if (accepted.length > 0) setUploadFiles(accepted);
    },
  });

  const handleUploadAndAdd = async () => {
    if (uploadFiles.length === 0) return;
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setUploadError(null);

    const overridesToSend = subnetOverridesActive ? subnetOverrides : undefined;

    try {
      for (let i = 0; i < uploadFiles.length; i++) {
        const file = uploadFiles[i];
        setUploadCurrent(i + 1);
        setUploadPhase('uploading');
        setUploadProgress(0);

        let fileId: string;
        try {
          const result = await uploadService.uploadPcap(file, p => setUploadProgress(p), {
            enableNdpi: true,
            enableSuricata,
            enableFileExtraction,
            source: 'MONITOR',
          });
          fileId = result.fileId;
        } catch (uploadErr: any) {
          if (uploadErr?.response?.status === 409 && uploadErr.response.data?.existingFileId) {
            fileId = uploadErr.response.data.existingFileId;
          } else {
            throw uploadErr;
          }
        }

        setUploadPhase('analyzing');
        await pollUntilComplete(fileId, ctrl.signal);

        setUploadPhase('adding');
        await onAdd(fileId, overridesToSend);
      }

      setUploadPhase('done');
      setTimeout(onHide, 800);
    } catch (err: any) {
      if (ctrl.signal.aborted) return;
      const msg = err?.response?.data?.message ?? err?.message ?? 'Upload failed.';
      setUploadError(msg);
      setUploadPhase('error');
    }
  };

  const isBusy =
    uploadPhase === 'uploading' || uploadPhase === 'analyzing' || uploadPhase === 'adding';
  const totalFiles = uploadFiles.length;

  const phaseLabel: Record<typeof uploadPhase, string> = {
    idle: '',
    uploading: `Uploading… ${uploadProgress}%`,
    analyzing: 'Analysing PCAP…',
    adding: 'Adding to network…',
    done: 'Done!',
    error: '',
  };

  return (
    <SideDrawer
      show={show}
      onHide={() => !isBusy && handleClose()}
      title="Add PCAP Snapshot"
      titleId="add-snapshot-title"
      wide
      closable={!isBusy}
      footer={
        uploadPhase === 'idle' || uploadPhase === 'error' ? (
          <>
            <Button variant="outline" onClick={handleClose}>
              Cancel
            </Button>
            <Button disabled={uploadFiles.length === 0} onClick={handleUploadAndAdd}>
              <UploadIcon className="mr-1" aria-hidden="true" />
              {uploadFiles.length > 1
                ? `Upload ${uploadFiles.length} files & add to network`
                : 'Upload & add to network'}
            </Button>
          </>
        ) : undefined
      }
    >
      {uploadPhase === 'idle' || uploadPhase === 'error' ? (
        <>
          <div
            {...getRootProps()}
            className={`border rounded p-6 text-center mb-4 ${isDragActive ? 'border-primary bg-primary/10' : ''}`}
            style={{ cursor: 'pointer', borderStyle: 'dashed' }}
          >
            <input {...getInputProps()} />
            <CloudUploadIcon
              className="text-3xl text-primary block mx-auto mb-2"
              aria-hidden="true"
            />
            {uploadFiles.length > 0 ? (
              uploadFiles.length === 1 ? (
                <>
                  <div className="font-semibold">{uploadFiles[0].name}</div>
                  <small className="text-muted-foreground">
                    {uploadFiles[0].size >= 1024 * 1024
                      ? `${(uploadFiles[0].size / 1024 / 1024).toFixed(1)} MB`
                      : `${(uploadFiles[0].size / 1024).toFixed(1)} KB`}{' '}
                    — click to change
                  </small>
                </>
              ) : (
                <>
                  <div className="font-semibold">{uploadFiles.length} files selected</div>
                  <small className="text-muted-foreground">
                    {uploadFiles.map(f => f.name).join(', ')}
                  </small>
                </>
              )
            ) : isDragActive ? (
              <p className="mb-0 font-semibold text-primary">Drop here</p>
            ) : (
              <>
                <p className="mb-1">
                  <strong>Click to browse</strong> or drag &amp; drop
                </p>
                <small className="text-muted-foreground">.pcap / .pcapng / .cap</small>
              </>
            )}
          </div>

          {/* Analysis options collapsible */}
          <div className="border rounded mb-4">
            <button
              type="button"
              className={cn(
                buttonVariants({ variant: 'outline' }),
                'text-foreground w-full text-left flex items-center justify-between px-4 py-2'
              )}
              onClick={() => setShowAnalysisOptions(v => !v)}
            >
              <span className="flex items-center gap-2">
                <SlidersHorizontalIcon className="text-muted-foreground" aria-hidden="true" />
                <span className="font-semibold text-sm">Analysis options</span>
                <span className="text-muted-foreground" style={{ fontSize: '0.75rem' }}>
                  optional
                </span>
                {enableSuricata && (
                  <Badge variant="warning" style={{ fontSize: '0.65rem' }}>
                    Suricata on
                  </Badge>
                )}
              </span>
              <Icon
                name={showAnalysisOptions ? 'chevron-up' : 'chevron-down'}
                className="text-muted-foreground"
                style={{ fontSize: '0.75rem' }}
                aria-hidden="true"
              />
            </button>

            {showAnalysisOptions && (
              <div className="px-4 pb-4 border-t">
                <p className="text-muted-foreground mb-2 mt-2" style={{ fontSize: '0.8rem' }}>
                  Choose which stages to run for this snapshot. Disabling stages reduces processing
                  time. <strong>Suricata IDS is off by default</strong> — enable it for deeper
                  threat detection at the cost of extra processing time.
                </p>

                <div className="flex flex-col gap-2">
                  <label
                    className="tp-suricata-option flex items-start gap-2 p-2 rounded border"
                    style={{ cursor: 'pointer' }}
                  >
                    <input
                      type="checkbox"
                      className={cn(CHECK_BOX_CLASS, 'mt-1 shrink-0')}
                      checked={enableSuricata}
                      onChange={e => setEnableSuricata(e.target.checked)}
                    />
                    <span>
                      <span className="font-semibold text-sm block">
                        Suricata IDS threat detection
                        <span
                          className={cn(
                            badgeVariants({ variant: 'default' }),
                            'bg-secondary ml-2 text-secondary-foreground'
                          )}
                          style={{ fontSize: '0.6rem' }}
                        >
                          Optional
                        </span>
                      </span>
                      <span className="text-muted-foreground block" style={{ fontSize: '0.78rem' }}>
                        Flags known malware, exploits, and suspicious activity as IDS alerts.
                      </span>
                      <span className="tp-suricata-warning block" style={{ fontSize: '0.78rem' }}>
                        <HistoryIcon className="mr-1" aria-hidden="true" />
                        Significantly increases processing time.
                      </span>
                    </span>
                  </label>

                  <label className="flex items-start gap-2" style={{ cursor: 'pointer' }}>
                    <input
                      type="checkbox"
                      className={cn(CHECK_BOX_CLASS, 'mt-1 shrink-0')}
                      checked={enableFileExtraction}
                      onChange={e => setEnableFileExtraction(e.target.checked)}
                    />
                    <span>
                      <span className="font-semibold text-sm block">Embedded file extraction</span>
                      <span className="text-muted-foreground" style={{ fontSize: '0.78rem' }}>
                        Extracts files transferred over HTTP and raw TCP/UDP streams.
                      </span>
                    </span>
                  </label>
                </div>
              </div>
            )}
          </div>

          {/* Subnet Overrides collapsible */}
          <div className="border rounded mb-4">
            <button
              type="button"
              className={cn(
                buttonVariants({ variant: 'outline' }),
                'text-foreground w-full text-left flex items-center justify-between px-4 py-2'
              )}
              onClick={handleToggleSubnets}
            >
              <span className="flex items-center gap-2">
                <NetworkIcon className="text-muted-foreground" aria-hidden="true" />
                <span className="font-semibold text-sm">Subnet Overrides</span>
                <span className="text-muted-foreground" style={{ fontSize: '0.75rem' }}>
                  optional
                </span>
                {subnetOverridesActive && (
                  <Badge
                    variant={subnetOverrides.length > 0 ? 'primary' : 'secondary'}
                    style={{ fontSize: '0.65rem' }}
                  >
                    {subnetOverrides.length > 0
                      ? `${subnetOverrides.length} ranges`
                      : 'empty — no subnets'}
                  </Badge>
                )}
              </span>
              <Icon
                name={showSubnets ? 'chevron-up' : 'chevron-down'}
                className="text-muted-foreground"
                style={{ fontSize: '0.75rem' }}
                aria-hidden="true"
              />
            </button>

            {showSubnets && (
              <div className="px-4 pb-4 border-t">
                {loadingSubnets ? (
                  <div className="text-center py-4">
                    <Spinner animation="border" size="sm" className="text-primary" />
                    <span className="ml-2 text-muted-foreground text-sm">
                      Loading global subnets…
                    </span>
                  </div>
                ) : (
                  <>
                    <p className="text-muted-foreground mb-2 mt-2" style={{ fontSize: '0.8rem' }}>
                      Pre-populated from global subnet definitions. Modify to override
                      internal/external classification for this snapshot only.
                      <strong className="block mt-1">Inherited</strong> ranges came from the global
                      config; you can remove or edit them.
                    </p>

                    {subnetOverrides.length > 0 ? (
                      <div className="overflow-x-auto mb-2">
                        <table
                          className="data-table data-table-sm data-table-bordered mb-0"
                          style={{ fontSize: '0.8rem' }}
                        >
                          <thead className="bg-muted/50">
                            <tr>
                              <th style={{ width: '38%' }}>CIDR</th>
                              <th>Label</th>
                              <th style={{ width: '5rem' }}></th>
                            </tr>
                          </thead>
                          <tbody>
                            {subnetOverrides.map((o, i) => (
                              <tr key={i}>
                                <td>
                                  <Input
                                    className="h-8 text-sm font-mono"
                                    value={o.cidr}
                                    onChange={e => updateOverride(i, 'cidr', e.target.value)}
                                    style={{ fontSize: '0.78rem' }}
                                  />
                                </td>
                                <td>
                                  <Input
                                    className="h-8 text-sm"
                                    value={o.label ?? ''}
                                    onChange={e =>
                                      updateOverride(i, 'label', e.target.value || null)
                                    }
                                    placeholder="Optional"
                                    style={{ fontSize: '0.78rem' }}
                                  />
                                </td>
                                <td className="text-center align-middle">
                                  {o.inherited && (
                                    <span
                                      className={cn(
                                        badgeVariants({ variant: 'default' }),
                                        'bg-secondary mr-1 text-secondary-foreground'
                                      )}
                                      style={{ fontSize: '0.6rem' }}
                                    >
                                      Inherited
                                    </span>
                                  )}
                                  <button
                                    type="button"
                                    className={cn(
                                      buttonVariants({ variant: 'outline', size: 'sm' }),
                                      'text-destructive p-0'
                                    )}
                                    style={{ width: 22, height: 22, lineHeight: 1 }}
                                    onClick={() => removeOverride(i)}
                                    title="Remove"
                                  >
                                    <Trash2Icon style={{ fontSize: '0.7rem' }} aria-hidden="true" />
                                  </button>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    ) : (
                      <p className="text-muted-foreground text-center text-sm py-2 mb-2">
                        No ranges configured. If left empty, global subnet definitions will be used.
                      </p>
                    )}

                    <div className="flex gap-2 items-center flex-wrap">
                      <Input
                        className="h-8 text-sm font-mono"
                        placeholder="e.g. 192.168.1.0/24"
                        value={newCidr}
                        onChange={e => setNewCidr(e.target.value)}
                        onKeyDown={e => {
                          if (e.key === 'Enter') {
                            e.preventDefault();
                            addOverride();
                          }
                        }}
                        style={{ maxWidth: 200, fontSize: '0.8rem' }}
                      />
                      <Input
                        className="h-8 text-sm"
                        placeholder="Label (optional)"
                        value={newLabel}
                        onChange={e => setNewLabel(e.target.value)}
                        onKeyDown={e => {
                          if (e.key === 'Enter') {
                            e.preventDefault();
                            addOverride();
                          }
                        }}
                        style={{ maxWidth: 200, fontSize: '0.8rem' }}
                      />
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={addOverride}
                        disabled={!newCidr.trim()}
                      >
                        <PlusIcon className="mr-1" aria-hidden="true" />
                        Add CIDR
                      </Button>
                    </div>
                  </>
                )}
              </div>
            )}
          </div>

          {uploadError && (
            <Alert variant="danger" className="py-2">
              {uploadError}
            </Alert>
          )}
        </>
      ) : (
        <div className="text-center py-6">
          {uploadPhase === 'done' ? (
            <div className="text-success font-semibold text-lg">
              <CircleCheckIcon className="mr-2" aria-hidden="true" />
              Added!
            </div>
          ) : (
            <>
              <Spinner animation="border" className="text-primary mb-4" role="status" />
              <div className="font-semibold">
                {totalFiles > 1 && `File ${uploadCurrent} of ${totalFiles} — `}
                {phaseLabel[uploadPhase]}
              </div>
              {uploadPhase === 'uploading' && (
                <div
                  className="flex overflow-hidden rounded-full bg-primary/15 mt-2"
                  style={{ height: 6 }}
                >
                  <div
                    className="flex h-full items-center justify-center bg-primary text-xs text-primary-foreground transition-[width] duration-300"
                    style={{ width: `${uploadProgress}%` }}
                  />
                </div>
              )}
              {uploadPhase === 'analyzing' && (
                <small className="text-muted-foreground block mt-1">
                  This may take a minute for large captures.
                </small>
              )}
            </>
          )}
        </div>
      )}
    </SideDrawer>
  );
};
