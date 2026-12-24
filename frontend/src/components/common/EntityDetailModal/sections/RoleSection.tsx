import { useState } from 'react';
import { Button, buttonVariants } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Alert } from '@components/common/Alert';
import { Spinner } from '@components/common/Spinner/Spinner';
import { staleTooltip } from '@/features/insights/utils/nodeRoleStaleness';
import { AiJobStatus } from '@components/common/AiJobStatus/AiJobStatus';
import type { useEntityRole } from '../hooks/useEntityRole';
import { cn } from '@/lib/utils';
import {
  CheckIcon,
  InfoIcon,
  PencilIcon,
  SaveIcon,
  SparklesIcon,
  TagIcon,
  Trash2Icon,
  TriangleAlertIcon,
  XIcon,
} from 'lucide-react';

interface RoleSectionProps {
  fileId: string;
  role: ReturnType<typeof useEntityRole>;
  /**
   * Read-only "present-day" summary (no editing). Used in the multi-snapshot drift-panel modal,
   * where roles are edited per-snapshot in the Snapshot History table below (#369).
   */
  readOnly?: boolean;
}

/** Role panel for IP/DEVICE entities — view, AI-suggest, accept/discard, manual edit. */
export function RoleSection({ fileId, role: r, readOnly }: RoleSectionProps) {
  const [showRoleHelp, setShowRoleHelp] = useState(false);
  if (readOnly) {
    return (
      <div className="mb-6">
        <h6 className="border-b pb-1 mb-2">
          Role{' '}
          <span className="text-muted-foreground font-normal" style={{ fontSize: '0.75rem' }}>
            · present-day (latest snapshot)
          </span>
        </h6>
        {r.roleLoading && <div className="text-muted-foreground text-sm italic">Loading role…</div>}
        {!r.roleLoading && !r.role && (
          <p className="text-muted-foreground text-sm italic mb-0">
            No role assigned. Set one per snapshot in the history below.
          </p>
        )}
        {!r.roleLoading && r.role && (
          <div
            className={`p-2 rounded text-sm ${r.role.confirmedByHuman && r.role.staleSince ? 'bg-warning-subtle border border-warning' : 'bg-light'}`}
          >
            <div className="font-semibold">
              {r.role.roleLabel || <span className="text-muted-foreground italic">No label</span>}
              {r.role.llmSuggested && !r.role.confirmedByHuman && (
                <Badge variant="warning" className="ml-2" style={{ fontSize: '0.65rem' }}>
                  <SparklesIcon className="mr-1" aria-hidden="true" />
                  AI suggested
                </Badge>
              )}
              {r.role.confirmedByHuman && (
                <Badge variant="secondary" className="ml-2" style={{ fontSize: '0.65rem' }}>
                  <TagIcon className="mr-1" aria-hidden="true" />
                  Manual label
                </Badge>
              )}
              {r.role.confirmedByHuman && r.role.staleSince && (
                <Badge
                  variant="warning"
                  className="ml-2"
                  style={{ fontSize: '0.65rem' }}
                  title={staleTooltip(r.role)}
                >
                  <TriangleAlertIcon className="mr-1" aria-hidden="true" />
                  Stale
                </Badge>
              )}
            </div>
            {r.role.roleDescription && (
              <div className="text-muted-foreground mt-1">{r.role.roleDescription}</div>
            )}
          </div>
        )}
      </div>
    );
  }
  return (
    <div className="mb-6">
      <h6 className="border-b pb-1 mb-2 role-heading">
        <span>
          Role{' '}
          <span className="text-muted-foreground font-normal" style={{ fontSize: '0.75rem' }}>
            · analyst-assigned name
          </span>
          <button
            type="button"
            aria-label="What is a role label?"
            className={cn(buttonVariants({ variant: 'link' }), 'p-0 ml-1 text-muted-foreground')}
            style={{ fontSize: '0.72rem', lineHeight: 1 }}
            onClick={() => setShowRoleHelp(v => !v)}
          >
            <InfoIcon aria-hidden="true" />
          </button>
        </span>
        {!r.roleEditing && !r.roleLoading && (
          <div className="role-actions">
            <Button variant="outline" size="sm" className="role-action-btn" onClick={r.openEdit}>
              <PencilIcon aria-hidden="true" />
              Edit
            </Button>
            {/* Removal for a confirmed role — AI suggestions already have their own Discard. */}
            {r.role?.confirmedByHuman && (
              <Button
                variant="outline"
                size="sm"
                className="text-destructive role-action-btn"
                onClick={r.discard}
                disabled={r.roleSaving}
                title="Delete this role label and description"
              >
                <Trash2Icon aria-hidden="true" />
                Remove
              </Button>
            )}
            {fileId && (
              <>
                <Button
                  variant="outline"
                  size="sm"
                  className="role-action-btn"
                  onClick={r.suggest}
                  disabled={r.roleSuggesting}
                >
                  {r.roleSuggesting ? (
                    <>
                      <Spinner size="sm" />
                      Suggesting…
                    </>
                  ) : (
                    <>
                      <SparklesIcon aria-hidden="true" />
                      Suggest with AI
                    </>
                  )}
                </Button>
              </>
            )}
          </div>
        )}
      </h6>

      <Dialog
        open={showRoleHelp}
        onOpenChange={open => {
          if (!open) setShowRoleHelp(false);
        }}
      >
        <DialogContent aria-describedby={undefined}>
          <DialogHeader>
            <DialogTitle style={{ fontSize: '1rem' }}>What is a role?</DialogTitle>
          </DialogHeader>
          <div style={{ fontSize: '0.85rem' }}>
            <p className="mb-0">
              A <strong>role</strong> is a name you assign this host (e.g. <em>Finance DB</em>,{' '}
              <em>Guest Wi-Fi AP</em>, <em>Domain Controller</em>) — not a measured classification.
              It persists across captures and feeds Monitor change-detection, independent of the
              measured Identity above.
            </p>
          </div>
        </DialogContent>
      </Dialog>

      {r.roleInfoOpen && (
        <Alert variant="info" className="p-2 mb-2 text-sm">
          <strong>How it works:</strong> The AI analyses traffic signals for this entity —
          manufacturer OUI, device type, TTL, observed applications and protocols — and suggests an
          operational role label. If the signals are too sparse or generic to make a meaningful
          assessment, it will decline rather than guess.
        </Alert>
      )}

      {r.roleLoading && <div className="text-muted-foreground text-sm italic">Loading role…</div>}

      {r.roleJob && (
        <div className="mb-2">
          <AiJobStatus
            compact
            job={r.roleJob}
            doing="Suggesting a role"
            whenDone="You can close this card; the suggestion waits here for you."
            onCancel={() => {
              r.cancelSuggestion().catch(() => {});
            }}
          />
        </div>
      )}

      {r.roleSuggestError && (
        <Alert variant="warning" className="flex items-start gap-2 p-2 mb-2 text-sm">
          <TriangleAlertIcon className="mt-1 shrink-0" aria-hidden="true" />
          <span>{r.roleSuggestError}</span>
        </Alert>
      )}

      {!r.roleLoading && !r.role && !r.roleEditing && (
        <p className="text-muted-foreground text-sm italic mb-0">No role assigned.</p>
      )}

      {!r.roleLoading && r.role && !r.roleEditing && (
        <div
          className={`p-2 rounded text-sm ${
            r.role.confirmedByHuman && r.role.staleSince
              ? 'bg-amber-500/15 border border-warning'
              : r.role.llmSuggested && !r.role.confirmedByHuman
                ? 'bg-amber-500/15 border border-amber-500/40'
                : 'bg-muted'
          }`}
        >
          <div className="font-semibold">
            {r.role.roleLabel || <span className="text-muted-foreground italic">No label</span>}
            {r.role.llmSuggested && !r.role.confirmedByHuman && (
              <Badge variant="warning" className="ml-2" style={{ fontSize: '0.65rem' }}>
                <SparklesIcon className="mr-1" aria-hidden="true" />
                AI suggested
              </Badge>
            )}
            {r.role.confirmedByHuman && (
              <Badge
                variant="secondary"
                className="ml-2"
                style={{ fontSize: '0.65rem' }}
                title={
                  r.role.confirmedBy && r.role.confirmedBy !== 'system'
                    ? `Manually labelled by ${r.role.confirmedBy}. Future deviating behaviour can still be flagged.`
                    : 'Manually labelled by an analyst. Future deviating behaviour can still be flagged.'
                }
              >
                <TagIcon className="mr-1" aria-hidden="true" />
                Manual label
                {r.role.confirmedBy && r.role.confirmedBy !== 'system' && (
                  <span className="ml-1 font-normal">· {r.role.confirmedBy}</span>
                )}
              </Badge>
            )}
            {r.role.confirmedByHuman && r.role.staleSince && (
              <Badge
                variant="warning"
                className="ml-2"
                style={{ fontSize: '0.65rem' }}
                title={staleTooltip(r.role)}
              >
                <TriangleAlertIcon className="mr-1" aria-hidden="true" />
                Stale
              </Badge>
            )}
          </div>
          {r.role.roleDescription && (
            <div className="text-muted-foreground mt-1">{r.role.roleDescription}</div>
          )}
          {r.role.confirmedByHuman && r.role.staleSince && (
            <Alert variant="warning" className="flex flex-col gap-2 p-2 mt-2 mb-0 text-sm">
              <div className="flex items-start gap-2">
                <TriangleAlertIcon className="mt-1 shrink-0" aria-hidden="true" />
                <span title={staleTooltip(r.role)}>{staleTooltip(r.role)}</span>
              </div>
              <div className="flex flex-wrap gap-2">
                <Button
                  size="sm"
                  className="py-0"
                  style={{ fontSize: '0.75rem' }}
                  onClick={r.openEdit}
                  disabled={r.roleSaving}
                >
                  <PencilIcon className="mr-1" aria-hidden="true" />
                  Update label
                </Button>
                {fileId && (
                  <Button
                    variant="outline"
                    size="sm"
                    className="py-0"
                    style={{ fontSize: '0.75rem' }}
                    onClick={r.suggestUpdate}
                    disabled={r.roleSaving || r.roleSuggesting}
                    title="Ask the AI to re-classify this node from its current traffic and pre-fill the editor"
                  >
                    {r.roleSuggesting ? (
                      <>
                        <Spinner size="sm" className="mr-1" />
                        Suggesting…
                      </>
                    ) : (
                      <>
                        <SparklesIcon className="mr-1" aria-hidden="true" />
                        Suggest updated label
                      </>
                    )}
                  </Button>
                )}
                <Button
                  variant="outline"
                  size="sm"
                  className="py-0"
                  style={{ fontSize: '0.75rem' }}
                  onClick={r.dismissStaleness}
                  disabled={r.roleSaving || !fileId}
                  title={
                    !fileId
                      ? 'Open from a file context to dismiss'
                      : 'Mark the label as still correct and reset the baseline'
                  }
                >
                  <CheckIcon className="mr-1" aria-hidden="true" />
                  Dismiss — label is still correct
                </Button>
              </div>
            </Alert>
          )}
          {r.role.llmSuggested && !r.role.confirmedByHuman && (
            <div className="flex gap-2 mt-2">
              <Button
                size="sm"
                className="bg-success text-white hover:bg-success/90 py-0"
                style={{ fontSize: '0.75rem' }}
                onClick={r.accept}
                disabled={r.roleSaving}
              >
                <CheckIcon className="mr-1" aria-hidden="true" />
                Accept
              </Button>
              <Button
                variant="outline"
                size="sm"
                className="py-0"
                style={{ fontSize: '0.75rem' }}
                onClick={r.discard}
                disabled={r.roleSaving}
              >
                <XIcon className="mr-1" aria-hidden="true" />
                Discard
              </Button>
            </div>
          )}
        </div>
      )}

      {r.roleEditing && (
        <div>
          <Input
            className="h-8 text-sm mb-2"
            placeholder="Role label (e.g. Finance DB, Domain Controller, Guest Wi-Fi AP, SCADA Controller)"
            value={r.roleLabelDraft}
            onChange={e => r.setRoleLabelDraft(e.target.value)}
          />
          <Textarea
            className="mb-2"
            rows={2}
            placeholder="Description (optional)"
            value={r.roleDescDraft}
            onChange={e => r.setRoleDescDraft(e.target.value)}
          />
          <div className="flex gap-2">
            <Button
              size="sm"
              className="py-0"
              style={{ fontSize: '0.75rem' }}
              onClick={r.save}
              disabled={r.roleSaving || !r.roleLabelDraft.trim()}
            >
              {r.roleSaving ? (
                <>
                  <Spinner size="sm" className="mr-1" />
                  Saving…
                </>
              ) : (
                <>
                  <SaveIcon className="mr-1" aria-hidden="true" />
                  Save
                </>
              )}
            </Button>
            <Button
              variant="outline"
              size="sm"
              className="py-0"
              style={{ fontSize: '0.75rem' }}
              onClick={() => r.setRoleEditing(false)}
              disabled={r.roleSaving}
            >
              Cancel
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}
