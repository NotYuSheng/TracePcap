import { SideDrawer } from '@components/common/SideDrawer';
import { Spinner } from '@components/common/Spinner/Spinner';
import { useEffect, useRef, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Alert } from '@components/common/Alert';
import { useDropzone } from 'react-dropzone';
import { apiClient } from '@/services/api/client';
import { API_ENDPOINTS } from '@/services/api/endpoints';
import { uploadService } from '@/features/upload/services/uploadService';
import { subnetService } from '@/features/subnets/services/subnetService';
import type { SubnetOverrideInput } from '@/features/monitor/types/monitor.types';
import type { SubnetDefinition } from '@/features/subnets/types/subnet.types';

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
              <i className="bi bi-upload me-1"></i>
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
            className={`border rounded p-4 text-center mb-3 ${isDragActive ? 'border-primary bg-primary-subtle' : ''}`}
            style={{ cursor: 'pointer', borderStyle: 'dashed' }}
          >
            <input {...getInputProps()} />
            <i className="bi bi-cloud-upload fs-2 text-primary d-block mb-2"></i>
            {uploadFiles.length > 0 ? (
              uploadFiles.length === 1 ? (
                <>
                  <div className="fw-semibold">{uploadFiles[0].name}</div>
                  <small className="text-muted">
                    {uploadFiles[0].size >= 1024 * 1024
                      ? `${(uploadFiles[0].size / 1024 / 1024).toFixed(1)} MB`
                      : `${(uploadFiles[0].size / 1024).toFixed(1)} KB`}{' '}
                    — click to change
                  </small>
                </>
              ) : (
                <>
                  <div className="fw-semibold">{uploadFiles.length} files selected</div>
                  <small className="text-muted">{uploadFiles.map(f => f.name).join(', ')}</small>
                </>
              )
            ) : isDragActive ? (
              <p className="mb-0 fw-semibold text-primary">Drop here</p>
            ) : (
              <>
                <p className="mb-1">
                  <strong>Click to browse</strong> or drag &amp; drop
                </p>
                <small className="text-muted">.pcap / .pcapng / .cap</small>
              </>
            )}
          </div>

          {/* Analysis options collapsible */}
          <div className="border rounded mb-3">
            <button
              type="button"
              className="btn text-body w-100 text-start d-flex align-items-center justify-content-between px-3 py-2"
              onClick={() => setShowAnalysisOptions(v => !v)}
            >
              <span className="d-flex align-items-center gap-2">
                <i className="bi bi-sliders text-secondary" />
                <span className="fw-semibold small">Analysis options</span>
                <span className="text-muted" style={{ fontSize: '0.75rem' }}>
                  optional
                </span>
                {enableSuricata && (
                  <Badge variant="warning" style={{ fontSize: '0.65rem' }}>
                    Suricata on
                  </Badge>
                )}
              </span>
              <i
                className={`bi bi-chevron-${showAnalysisOptions ? 'up' : 'down'} text-muted`}
                style={{ fontSize: '0.75rem' }}
              />
            </button>

            {showAnalysisOptions && (
              <div className="px-3 pb-3 border-top">
                <p className="text-muted mb-2 mt-2" style={{ fontSize: '0.8rem' }}>
                  Choose which stages to run for this snapshot. Disabling stages reduces processing
                  time. <strong>Suricata IDS is off by default</strong> — enable it for deeper
                  threat detection at the cost of extra processing time.
                </p>

                <div className="d-flex flex-column gap-2">
                  <label
                    className="tp-suricata-option d-flex align-items-start gap-2 p-2 rounded border"
                    style={{ cursor: 'pointer' }}
                  >
                    <input
                      type="checkbox"
                      className="form-check-input mt-1 flex-shrink-0"
                      checked={enableSuricata}
                      onChange={e => setEnableSuricata(e.target.checked)}
                    />
                    <span>
                      <span className="fw-semibold small d-block">
                        Suricata IDS threat detection
                        <span className="badge bg-secondary ms-2" style={{ fontSize: '0.6rem' }}>
                          Optional
                        </span>
                      </span>
                      <span className="text-muted d-block" style={{ fontSize: '0.78rem' }}>
                        Flags known malware, exploits, and suspicious activity as IDS alerts.
                      </span>
                      <span className="tp-suricata-warning d-block" style={{ fontSize: '0.78rem' }}>
                        <i className="bi bi-clock-history me-1" />
                        Significantly increases processing time.
                      </span>
                    </span>
                  </label>

                  <label className="d-flex align-items-start gap-2" style={{ cursor: 'pointer' }}>
                    <input
                      type="checkbox"
                      className="form-check-input mt-1 flex-shrink-0"
                      checked={enableFileExtraction}
                      onChange={e => setEnableFileExtraction(e.target.checked)}
                    />
                    <span>
                      <span className="fw-semibold small d-block">Embedded file extraction</span>
                      <span className="text-muted" style={{ fontSize: '0.78rem' }}>
                        Extracts files transferred over HTTP and raw TCP/UDP streams.
                      </span>
                    </span>
                  </label>
                </div>
              </div>
            )}
          </div>

          {/* Subnet Overrides collapsible */}
          <div className="border rounded mb-3">
            <button
              type="button"
              className="btn text-body w-100 text-start d-flex align-items-center justify-content-between px-3 py-2"
              onClick={handleToggleSubnets}
            >
              <span className="d-flex align-items-center gap-2">
                <i className="bi bi-diagram-2 text-secondary" />
                <span className="fw-semibold small">Subnet Overrides</span>
                <span className="text-muted" style={{ fontSize: '0.75rem' }}>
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
              <i
                className={`bi bi-chevron-${showSubnets ? 'up' : 'down'} text-muted`}
                style={{ fontSize: '0.75rem' }}
              />
            </button>

            {showSubnets && (
              <div className="px-3 pb-3 border-top">
                {loadingSubnets ? (
                  <div className="text-center py-3">
                    <Spinner animation="border" size="sm" className="text-primary" />
                    <span className="ms-2 text-muted small">Loading global subnets…</span>
                  </div>
                ) : (
                  <>
                    <p className="text-muted mb-2 mt-2" style={{ fontSize: '0.8rem' }}>
                      Pre-populated from global subnet definitions. Modify to override
                      internal/external classification for this snapshot only.
                      <strong className="d-block mt-1">Inherited</strong> ranges came from the
                      global config; you can remove or edit them.
                    </p>

                    {subnetOverrides.length > 0 ? (
                      <div className="table-responsive mb-2">
                        <table
                          className="table table-sm table-bordered mb-0"
                          style={{ fontSize: '0.8rem' }}
                        >
                          <thead className="table-light">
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
                                  <input
                                    className="form-control form-control-sm font-monospace"
                                    value={o.cidr}
                                    onChange={e => updateOverride(i, 'cidr', e.target.value)}
                                    style={{ fontSize: '0.78rem' }}
                                  />
                                </td>
                                <td>
                                  <input
                                    className="form-control form-control-sm"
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
                                      className="badge bg-secondary me-1"
                                      style={{ fontSize: '0.6rem' }}
                                    >
                                      Inherited
                                    </span>
                                  )}
                                  <button
                                    type="button"
                                    className="btn btn-sm btn-outline-danger p-0"
                                    style={{ width: 22, height: 22, lineHeight: 1 }}
                                    onClick={() => removeOverride(i)}
                                    title="Remove"
                                  >
                                    <i className="bi bi-trash" style={{ fontSize: '0.7rem' }} />
                                  </button>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    ) : (
                      <p className="text-muted text-center small py-2 mb-2">
                        No ranges configured. If left empty, global subnet definitions will be used.
                      </p>
                    )}

                    <div className="d-flex gap-2 align-items-center flex-wrap">
                      <input
                        className="form-control form-control-sm font-monospace"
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
                      <input
                        className="form-control form-control-sm"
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
                        <i className="bi bi-plus me-1" />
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
        <div className="text-center py-4">
          {uploadPhase === 'done' ? (
            <div className="text-success fw-semibold fs-5">
              <i className="bi bi-check-circle-fill me-2"></i>Added!
            </div>
          ) : (
            <>
              <Spinner animation="border" className="text-primary mb-3" role="status" />
              <div className="fw-semibold">
                {totalFiles > 1 && `File ${uploadCurrent} of ${totalFiles} — `}
                {phaseLabel[uploadPhase]}
              </div>
              {uploadPhase === 'uploading' && (
                <div className="progress mt-2" style={{ height: 6 }}>
                  <div className="progress-bar" style={{ width: `${uploadProgress}%` }} />
                </div>
              )}
              {uploadPhase === 'analyzing' && (
                <small className="text-muted d-block mt-1">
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
