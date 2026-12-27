import { useState, type ReactNode } from 'react';
import { useDropzone } from 'react-dropzone';
import { Link } from 'react-router-dom';
import type { UploadEntry } from '@features/upload/hooks/useFileUpload';
import { UploadQueue, type Rejected } from './UploadQueue';
import { PermissionLock } from '@components/common/PermissionLock';
import { asSentence, usePermission } from '@/features/me/useMe';
import type { AnalysisOptions } from '@features/upload/services/uploadService';
import { CHECK_BOX_CLASS } from '@components/common/Check';
import { UploadIcon } from 'lucide-react';

const STAGES: {
  key: 'enableSuricata' | 'enableFileExtraction';
  name: string;
  what: string;
}[] = [
  // nDPI and tshark always run: too cheap to be worth a switch (docs ADR 0001).
  {
    key: 'enableSuricata',
    name: 'Intrusion alerts (Suricata)',
    what: 'Checks traffic against known attack signatures. The slowest step: about 30 to 60 seconds more per capture.',
  },
  {
    key: 'enableFileExtraction',
    name: 'Files in the traffic',
    what: 'Pulls out files sent over HTTP and raw TCP/UDP streams.',
  },
];

interface Props {
  onFiles: (files: File[]) => void;
  options: AnalysisOptions;
  onOptionsChange: (o: AnalysisOptions) => void;
  maxBytes: number;
  maxPackets: number;
  /** Hours a capture is kept; 0 means forever. */
  retentionHours: number | null;
  /** An LLM is set up, so the story can be written after analysis. */
  llmConfigured?: boolean;
  acceptedTypes: string[];
  /** The files on their way, shown as rows in the panel. */
  uploads: UploadEntry[];
  onClearUploads: () => void;
  /** The panel's own heading, inside the drop target. */
  heading?: ReactNode;
  className?: string;
  labelledBy?: string;
  label?: string;
}

/** Retention in words: "12 hours", "2 days". */
export function retentionText(hours: number): string {
  if (hours % 24 === 0) return `${hours / 24} day${hours === 24 ? '' : 's'}`;
  return `${hours} hour${hours === 1 ? '' : 's'}`;
}

/** What the analysis will add to the standard pass, in a few words: "Suricata and file extraction". */
export function stagesText(o: AnalysisOptions): string {
  const on = [o.enableSuricata && 'Suricata', o.enableFileExtraction && 'file extraction'].filter(
    (x): x is string => !!x
  );
  if (on.length === 0) return 'the standard analysis';
  return on.length === 1 ? on[0] : `${on.slice(0, -1).join(', ')} and ${on[on.length - 1]}`;
}

/**
 * Start here: drop or choose captures, with the stages to run in view beforehand. The whole panel
 * is the drop target, and each file then shows as a row in it until it is ready to open.
 */
export function StartPanel({
  onFiles,
  options,
  onOptionsChange,
  maxBytes,
  maxPackets,
  retentionHours,
  llmConfigured = false,
  acceptedTypes,
  uploads,
  onClearUploads,
  heading,
  className,
  labelledBy,
  label,
}: Props) {
  const [dragCount, setDragCount] = useState(0);
  const [rejected, setRejected] = useState<Rejected[]>([]);
  const mb = Math.round(maxBytes / 1024 / 1024);
  // Roles (#915): someone whose roles don't allow uploading sees the panel, greyed out, and why.
  const upload = usePermission('UPLOAD_CAPTURES');
  const { getRootProps, getInputProps, isDragActive, open } = useDropzone({
    onDragEnter: e => setDragCount(e.dataTransfer?.items?.length ?? 0),
    onDrop: (files, rejections) => {
      setRejected(
        rejections.map(({ file, errors }) => ({
          name: file.name,
          reason: errors.some(e => e.code === 'file-too-large')
            ? `Too big: the limit is ${mb} MB. Split it with editcap -c and upload the parts.`
            : errors.some(e => e.code === 'file-invalid-type')
              ? `Not a capture. Only ${acceptedTypes.join(', ')} files can be analysed.`
              : errors.map(e => e.message).join('; '),
        }))
      );
      if (files.length > 0) onFiles(files);
    },
    accept: { 'application/vnd.tcpdump.pcap': acceptedTypes },
    maxSize: maxBytes,
    multiple: true,
    noClick: true,
    noKeyboard: true,
    disabled: !upload.allowed,
  });

  return (
    <section
      {...getRootProps({
        className: `${className ?? ''} home-drop-target${isDragActive ? ' drag-active' : ''}`,
      })}
      aria-labelledby={labelledBy}
      aria-label={label}
      data-testid="home-drop"
    >
      <input {...getInputProps()} />
      {heading}
      {isDragActive && (
        <div className="home-drop-overlay" aria-hidden="true">
          <b>Drop to analyse {dragCount > 1 ? `${dragCount} captures` : 'the capture'}</b>
          <span>with {stagesText(options)}</span>
        </div>
      )}
      {/* The drop box is the button: click it to choose files, or drop them anywhere on the panel. */}
      <button type="button" className="home-drop" onClick={open} disabled={!upload.allowed}>
        <span
          className="home-drop-icon w-12 h-12 flex-none rounded-[12px] bg-[#5925dc] text-white flex items-center justify-center text-[1.4rem]"
          aria-hidden="true"
        >
          <UploadIcon aria-hidden="true" />
        </span>
        <span className="home-drop-text flex flex-col gap-0.5">
          <span className="home-drop-title text-[1rem] font-bold">
            {!upload.allowed
              ? "Your roles don't allow uploading"
              : uploads.length > 0
                ? 'Add more captures'
                : 'Drop captures here, or click to choose'}
          </span>
          <span className="home-drop-hint text-[0.78rem] text-[#5b4a86] dark:text-[#c4b5fd]">
            {acceptedTypes.join(', ')} · {mb} MB
            {maxPackets > 0 ? ` and ${maxPackets.toLocaleString()} packets` : ''} each
          </span>
        </span>
      </button>

      {!upload.allowed && (
        <p className="text-sm text-muted-foreground mb-2" data-testid="upload-locked">
          {upload.reason
            ? asSentence(upload.reason)
            : "Your roles don't include uploading captures."}
          <PermissionLock action="UPLOAD_CAPTURES" />
        </p>
      )}

      <UploadQueue
        uploads={uploads}
        rejected={rejected}
        onClear={() => {
          setRejected([]);
          onClearUploads();
        }}
      />

      <fieldset className="home-stages">
        <legend>Analyse with</legend>
        {STAGES.map(s => (
          <label key={s.key} className="home-stage">
            <input
              type="checkbox"
              className={CHECK_BOX_CLASS}
              checked={options[s.key]}
              onChange={e => onOptionsChange({ ...options, [s.key]: e.target.checked })}
            />
            <span>
              <span className="font-semibold">{s.name}</span>
              <br />
              <span className="text-muted-foreground">{s.what}</span>
            </span>
          </label>
        ))}
        {llmConfigured && (
          <label className="home-stage home-stage-story">
            <input
              type="checkbox"
              className={CHECK_BOX_CLASS}
              checked={options.generateStory ?? false}
              onChange={e => onOptionsChange({ ...options, generateStory: e.target.checked })}
            />
            <span>
              <span className="font-semibold">Write the story when analysis finishes</span>
              <br />
              <span className="text-muted-foreground">
                The LLM writes it in the background, one capture at a time, so it is ready when you
                open Story.
              </span>
            </span>
          </label>
        )}
      </fieldset>

      {retentionHours != null &&
        (retentionHours > 0 ? (
          <label className="home-stage home-retention-option">
            <input
              type="checkbox"
              className={CHECK_BOX_CLASS}
              checked={options.expires ?? true}
              onChange={e => onOptionsChange({ ...options, expires: e.target.checked })}
            />
            <span>
              <span className="font-semibold">Delete after {retentionText(retentionHours)}</span>
              <br />
              <span className="text-muted-foreground">
                Untick to keep it until you delete it. Adding it to a{' '}
                <Link to="/monitor">monitored network</Link> also keeps it.
              </span>
            </span>
          </label>
        ) : (
          <p className="home-retention m-0 pt-3.5 border-t border-t-(--tp-border) text-[0.82rem] text-(--tp-text-muted)">
            Captures are kept until you delete them.
          </p>
        ))}
    </section>
  );
}
