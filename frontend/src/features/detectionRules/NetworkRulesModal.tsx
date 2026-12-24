import { SideDrawer } from '@components/common/SideDrawer';
import { useEffect, useState } from 'react';
import { Button } from '@/components/ui/button';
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
import {
  detectionRulesService,
  errorMessage,
  toInput,
  type DetectionRule,
} from './detectionRulesService';
import { RuleSyncBanner } from './RuleSyncBanner';
import { badgeVariants } from '@/components/ui/badge';
import { cn } from '@/lib/utils';
import { LockIcon, PlusIcon, Trash2Icon } from 'lucide-react';
import { Icon } from '@components/common/Icon';

interface NetworkRulesModalProps {
  show: boolean;
  networkId: string;
  networkName: string;
  onHide: () => void;
}

/**
 * One network's own detection rules (#925 phase 3). Their matches show when the network's
 * captures are viewed in this network. Opening the editor stacks a second dialog; each closes
 * on its own Escape.
 */
export function NetworkRulesModal({
  show,
  networkId,
  networkName,
  onHide,
}: NetworkRulesModalProps) {
  const perm = usePermission('DETECTION_RULES_NETWORK');
  const globalPerm = usePermission('DETECTION_RULES_GLOBAL');
  const [rules, setRules] = useState<DetectionRule[] | null>(null);
  const [reload, setReload] = useState(0);
  const [editing, setEditing] = useState<DetectionRule | null>(null);
  const [showEditor, setShowEditor] = useState(false);
  const [deleting, setDeleting] = useState<DetectionRule | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [globalRules, setGlobalRules] = useState<DetectionRule[]>([]);
  const [suppressed, setSuppressed] = useState<Set<string>>(new Set());

  useEffect(() => {
    if (!show) return;
    detectionRulesService
      .listNetwork(networkId)
      .then(setRules)
      .catch(() => setRules([]));
    // Global rules, and which this network has switched off in its views (#925 phase 4).
    Promise.all([detectionRulesService.list(), detectionRulesService.suppressedIn(networkId)])
      .then(([globals, off]) => {
        setGlobalRules(globals);
        setSuppressed(new Set(off));
      })
      .catch(() => setGlobalRules([]));
  }, [show, networkId, reload]);

  const run = async (action: () => Promise<unknown>) => {
    setBusy(true);
    setError(null);
    try {
      await action();
      setReload(n => n + 1);
    } catch (e) {
      setError(errorMessage(e, "Couldn't save the change."));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <SideDrawer
        show={show && !showEditor && deleting === null}
        onHide={onHide}
        title={<>Detection rules for {networkName}</>}
        titleId="network-rules-title"
        wide
        footer={
          <>
            <Button variant="secondary" onClick={onHide}>
              Close
            </Button>
          </>
        }
      >
        <p className="text-sm text-muted-foreground">
          These rules flag conversations in this network's captures, and show when you view them
          here (snapshots, the Security tab). Each capture that joins the network is checked against
          them. Rules for every capture are in Settings › Detection rules.
        </p>
        {!perm.allowed && (
          <Alert variant="info" className="py-2 text-sm">
            <LockIcon aria-hidden="true" className="mr-2" />
            You can view these rules but not change them:{' '}
            {perm.reason ?? 'only admins can change them.'}
          </Alert>
        )}
        {error && (
          <Alert variant="danger" className="py-2 text-sm">
            {error}
          </Alert>
        )}
        <RuleSyncBanner
          canReapply={globalPerm.allowed}
          reason={globalPerm.reason}
          refreshKey={reload}
        />
        <div className="flex mb-2">
          <Button
            size="sm"
            className="ml-auto"
            disabled={!perm.allowed}
            onClick={() => {
              setEditing(null);
              setShowEditor(true);
            }}
          >
            <PlusIcon aria-hidden="true" className="mr-1" />
            Add rule
          </Button>
        </div>
        {rules && rules.length === 0 && (
          <p className="text-sm text-muted-foreground mb-0">No rules for this network yet.</p>
        )}
        {rules && rules.length > 0 && (
          <ul className="list-none pl-0 text-sm mb-0">
            {rules.map(r => (
              <li key={r.id} className="flex items-center gap-2 border-t py-2">
                <Check
                  type="switch"
                  id={`net-rule-on-${r.id}`}
                  aria-label={`${r.enabled ? 'Disable' : 'Enable'} ${r.name}`}
                  checked={r.enabled}
                  disabled={!perm.allowed || busy}
                  onChange={() =>
                    run(() =>
                      detectionRulesService.update(r.id, { ...toInput(r), enabled: !r.enabled })
                    )
                  }
                />
                <span className="mr-auto">
                  <span className="font-mono font-semibold">{r.name}</span>{' '}
                  <span className="text-muted-foreground font-mono">{describeCriteria(r)}</span>
                  <div className="text-muted-foreground">
                    {r.updatedBy} · v{r.version}
                  </div>
                </span>
                <Button
                  variant="outline"
                  size="sm"
                  aria-label={`${perm.allowed ? 'Edit' : 'View'} ${r.name}`}
                  onClick={() => {
                    setEditing(r);
                    setShowEditor(true);
                  }}
                >
                  <Icon name={perm.allowed ? 'bi-pencil' : 'bi-eye'} aria-hidden="true" />
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  aria-label={`Delete ${r.name}`}
                  disabled={!perm.allowed || busy}
                  onClick={() => setDeleting(r)}
                  className="text-destructive"
                >
                  <Trash2Icon aria-hidden="true" />
                </Button>
              </li>
            ))}
          </ul>
        )}
        {globalRules.length > 0 && (
          <section className="mt-6" data-testid="global-rules-here">
            <h6 className="mb-1">Global rules in this network</h6>
            <p className="text-sm text-muted-foreground mb-1">
              Switch a global rule off here to hide its matches when this network's captures are
              viewed in this network. It keeps applying everywhere else.
            </p>
            <ul className="list-none pl-0 text-sm mb-0">
              {globalRules.map(g => {
                const applies = !suppressed.has(g.id);
                return (
                  <li key={g.id} className="flex items-center gap-2 border-t py-1">
                    <Check
                      type="switch"
                      id={`global-here-${g.id}`}
                      aria-label={`${g.name} applies in this network`}
                      checked={applies}
                      disabled={!perm.allowed || busy}
                      onChange={() =>
                        run(() => detectionRulesService.setSuppressed(networkId, g.id, applies))
                      }
                    />
                    <span className={applies ? '' : 'text-muted-foreground line-through'}>
                      <span className="font-mono">{g.name}</span>{' '}
                      <span className="text-muted-foreground font-mono">{describeCriteria(g)}</span>
                    </span>
                    {!applies && (
                      <span
                        className={cn(
                          badgeVariants({ variant: 'default' }),
                          'bg-muted text-muted-foreground ml-auto'
                        )}
                      >
                        off here
                      </span>
                    )}
                  </li>
                );
              })}
            </ul>
          </section>
        )}
      </SideDrawer>

      <RuleEditorModal
        show={show && showEditor}
        rule={editing}
        networkId={networkId}
        readOnly={!perm.allowed}
        onHide={() => setShowEditor(false)}
        onSaved={() => setReload(n => n + 1)}
      />

      <Dialog
        open={show && deleting !== null}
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
            network go with it. The deletion is recorded in the audit log.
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
                if (r) await run(() => detectionRulesService.remove(r.id));
              }}
            >
              Delete
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}
