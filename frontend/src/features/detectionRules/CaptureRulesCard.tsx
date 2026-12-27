import { Link } from 'react-router-dom';
import { useCallback, useEffect, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { Check } from '@components/common/Check';
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogFooter,
} from '@/components/ui/dialog';
import { Alert } from '@components/common/Alert';
import { usePermission } from '@/features/me/useMe';
import { RuleEditorModal } from '@/pages/System/RuleEditorModal';
import { describeCriteria } from './describeCriteria';
import { RuleSyncBanner } from './RuleSyncBanner';
import {
  detectionRulesService,
  errorMessage,
  toInput,
  type DetectionRule,
} from './detectionRulesService';
import { CircleArrowUpIcon, PlusIcon, ShieldCheckIcon, Trash2Icon } from 'lucide-react';
import { Icon } from '@components/common/Icon';

interface CaptureRulesCardProps {
  fileId: string;
  /** Called after any change, so the page can reload the matches it shows. */
  onChanged?: () => void;
}

/**
 * This capture's own detection rules (#925 phase 3). They flag conversations in this capture only,
 * straight away, wherever it's viewed; a useful one can be promoted to a global rule.
 */
export function CaptureRulesCard({ fileId, onChanged }: CaptureRulesCardProps) {
  const capturePerm = usePermission('DETECTION_RULES_CAPTURE');
  const globalPerm = usePermission('DETECTION_RULES_GLOBAL');
  const [rules, setRules] = useState<DetectionRule[]>([]);
  const [reload, setReload] = useState(0);
  const [editing, setEditing] = useState<DetectionRule | null>(null);
  const [showEditor, setShowEditor] = useState(false);
  const [promoting, setPromoting] = useState<DetectionRule | null>(null);
  const [keepOriginal, setKeepOriginal] = useState(true);
  const [deleting, setDeleting] = useState<DetectionRule | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    detectionRulesService
      .listCapture(fileId)
      .then(setRules)
      .catch(() => setRules([]));
  }, [fileId, reload]);

  const changed = useCallback(
    (message?: string) => {
      setReload(n => n + 1);
      if (message) setNotice(message);
      onChanged?.();
    },
    [onChanged]
  );

  const run = async (action: () => Promise<unknown>, message: string) => {
    setBusy(true);
    setError(null);
    try {
      await action();
      changed(message);
    } catch (e) {
      setError(errorMessage(e, "Couldn't save the change."));
    } finally {
      setBusy(false);
    }
  };

  const canEdit = capturePerm.allowed;

  return (
    <Card className="mb-6" data-testid="capture-rules-card">
      <CardContent className="py-4">
        <div className="flex items-center gap-2 mb-1">
          <h6 className="mb-0 mr-auto">
            <ShieldCheckIcon aria-hidden="true" className="mr-2" />
            Rules for this capture{' '}
            {rules.length > 0 && <span className="text-muted-foreground">({rules.length})</span>}
          </h6>
          <Button
            variant="outline"
            size="sm"
            disabled={!canEdit}
            onClick={() => {
              setEditing(null);
              setShowEditor(true);
            }}
          >
            <PlusIcon aria-hidden="true" className="mr-1" />
            Add rule
          </Button>
        </div>
        <p className="text-sm text-muted-foreground mb-2">
          Flag conversations in this capture only, straight away. Rules for every capture are in{' '}
          <Link to="/settings?tab=rules">Settings › Detection rules</Link>.
          {!canEdit && capturePerm.reason && <> You can't add rules here: {capturePerm.reason}</>}
        </p>
        {error && (
          <Alert variant="danger" className="py-2 text-sm">
            {error}
          </Alert>
        )}
        {notice && (
          <Alert
            variant="success"
            className="py-2 text-sm"
            dismissible
            onClose={() => setNotice(null)}
          >
            {notice}
          </Alert>
        )}
        {/* A saved rule is checked against the capture in the background (#1377): its progress. */}
        <RuleSyncBanner
          fileId={fileId}
          canReapply={globalPerm.allowed}
          reason={globalPerm.reason}
          refreshKey={reload}
          onReapplied={onChanged}
        />
        {rules.length > 0 && (
          <ul className="list-none pl-0 mb-0 text-sm">
            {rules.map(r => (
              <li key={r.id} className="flex items-center gap-2 border-t py-2">
                <Check
                  type="switch"
                  id={`cap-rule-on-${r.id}`}
                  aria-label={`${r.enabled ? 'Disable' : 'Enable'} ${r.name}`}
                  checked={r.enabled}
                  disabled={!canEdit || busy}
                  onChange={() =>
                    run(
                      () =>
                        detectionRulesService.update(r.id, { ...toInput(r), enabled: !r.enabled }),
                      r.enabled
                        ? `${r.name} switched off.`
                        : `${r.name} switched on; checking it against this capture…`
                    )
                  }
                />
                <span className="mr-auto">
                  <span className="font-mono font-semibold">{r.name}</span>{' '}
                  <span className="text-muted-foreground font-mono">{describeCriteria(r)}</span>
                </span>
                <Button
                  variant="outline"
                  size="sm"
                  aria-label={`Promote ${r.name} to a global rule`}
                  disabled={!globalPerm.allowed || busy}
                  title={globalPerm.allowed ? undefined : (globalPerm.reason ?? undefined)}
                  onClick={() => {
                    setKeepOriginal(true);
                    setPromoting(r);
                  }}
                >
                  <CircleArrowUpIcon aria-hidden="true" className="mr-1" />
                  Promote
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  aria-label={`${canEdit ? 'Edit' : 'View'} ${r.name}`}
                  onClick={() => {
                    setEditing(r);
                    setShowEditor(true);
                  }}
                >
                  <Icon name={canEdit ? 'bi-pencil' : 'bi-eye'} aria-hidden="true" />
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  aria-label={`Delete ${r.name}`}
                  disabled={!canEdit || busy}
                  onClick={() => setDeleting(r)}
                  className="text-destructive"
                >
                  <Trash2Icon aria-hidden="true" />
                </Button>
              </li>
            ))}
          </ul>
        )}
      </CardContent>

      <RuleEditorModal
        show={showEditor}
        rule={editing}
        fileId={fileId}
        readOnly={!canEdit}
        onHide={() => setShowEditor(false)}
        onSaved={() =>
          changed(
            editing
              ? 'Rule saved; checking it against this capture…'
              : 'Rule added; checking it against this capture…'
          )
        }
      />

      <Dialog
        open={promoting !== null}
        onOpenChange={open => {
          if (!open && !busy) setPromoting(null);
        }}
      >
        <DialogContent aria-describedby={undefined}>
          <DialogHeader>
            <DialogTitle>Promote to a global rule</DialogTitle>
          </DialogHeader>
          <div className="text-sm">
            <p>
              Makes a global copy of <strong className="font-mono">{promoting?.name}</strong>, so it
              flags matching conversations in every capture. Other captures show as out of date
              until the rules are re-applied to them.
            </p>
            <Check
              id="promote-keep"
              label="Keep this capture's rule as well"
              checked={keepOriginal}
              onChange={e => setKeepOriginal(e.target.checked)}
              disabled={busy}
            />
          </div>
          <DialogFooter>
            <Button variant="secondary" onClick={() => setPromoting(null)} disabled={busy}>
              Cancel
            </Button>
            <Button
              disabled={busy}
              onClick={async () => {
                const r = promoting;
                setPromoting(null);
                if (r)
                  await run(
                    () => detectionRulesService.promote(r.id, keepOriginal),
                    `${r.name} is now a global rule. Re-apply in Settings › Detection rules to check other captures.`
                  );
              }}
            >
              Promote
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog
        open={deleting !== null}
        onOpenChange={open => {
          if (!open && !busy) setDeleting(null);
        }}
      >
        <DialogContent aria-describedby={undefined}>
          <DialogHeader>
            <DialogTitle>Delete rule</DialogTitle>
          </DialogHeader>
          <div className="text-sm">
            Delete <strong className="font-mono">{deleting?.name}</strong>? Its matches in this
            capture go with it. The deletion is recorded in the audit log.
          </div>
          <DialogFooter>
            <Button variant="secondary" onClick={() => setDeleting(null)} disabled={busy}>
              Cancel
            </Button>
            <Button
              variant="destructive"
              disabled={busy}
              onClick={async () => {
                const r = deleting;
                setDeleting(null);
                if (r) await run(() => detectionRulesService.remove(r.id), `${r.name} deleted.`);
              }}
            >
              Delete
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Card>
  );
}
