import { useEffect, useState } from 'react';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { Button, buttonVariants } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { NativeSelect } from '@/components/ui/native-select';
import { Check } from '@components/common/Check';
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogFooter,
} from '@/components/ui/dialog';
import { Alert } from '@components/common/Alert';
import { Spinner } from '@components/common/Spinner/Spinner';
import { env } from '@/config/env';
import {
  meService,
  type Me,
  type Permission,
  type PermissionAction,
  type Role,
  type RoleChange,
} from '@/features/me/meService';
import { RoleFormModal, type RoleFormValues } from './RoleFormModal';
import { signInTime } from './signInTime';
import './PermissionsPanel.css';
import { cn } from '@/lib/utils';
import {
  CircleAlertIcon,
  CircleCheckIcon,
  LockIcon,
  PencilIcon,
  PlusIcon,
  Trash2Icon,
} from 'lucide-react';
import { Icon } from '@components/common/Icon';

/** The catalogue's rows, grouped under their headings, in the server's order. */
function grouped(permissions: Permission[]): { label: string; items: Permission[] }[] {
  const out: { label: string; items: Permission[] }[] = [];
  for (const p of permissions) {
    const last = out[out.length - 1];
    if (last && last.label === p.groupLabel) last.items.push(p);
    else out.push({ label: p.groupLabel, items: [p] });
  }
  return out;
}

/**
 * Settings › Roles: the roles down the left, and what the selected one may do on the right.
 * Everyone can see it; only the admin role can change it. Who has a role isn't set here: it's the
 * Keycloak client role of the same key, assigned in Keycloak to groups or people.
 */
export function PermissionsPanel() {
  const [me, setMe] = useState<Me | null>(null);
  const [roles, setRoles] = useState<Role[] | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [loadError, setLoadError] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [form, setForm] = useState<'new' | 'edit' | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const load = () =>
    Promise.all([meService.getMe(), meService.getRoles()])
      .then(([m, r]) => {
        setMe(m);
        setRoles(r);
        // Open on one of the caller's own roles, so "what may I do" is the first answer.
        setSelected(cur => cur ?? (r.find(x => m.roles.includes(x.key)) ?? r[0])?.key ?? null);
      })
      .catch(() => setLoadError(true));

  useEffect(() => {
    load();
  }, []);

  if (loadError) return <p className="text-destructive text-sm">Couldn't load the roles.</p>;
  if (!me || !roles) {
    return (
      <div className="text-muted-foreground text-sm py-4">
        <Spinner animation="border" size="sm" className="mr-2" />
        Loading…
      </div>
    );
  }

  const total = me.permissions.length;
  const canManage = me.canManagePermissions;
  const manageReason = me.authEnabled
    ? 'Only the admin role can change what roles may do. Ask an admin, or for the admin role in Keycloak.'
    : 'Only admins can change what roles may do. With login off that needs SYSTEM_SETTINGS_EDITABLE=true on the server.';
  const mine = roles.filter(r => me.roles.includes(r.key)).map(r => r.label);
  const defaultRole = roles.find(r => r.defaultRole);
  const role = roles.find(r => r.key === selected) ?? roles[0];

  const save = async (key: string, change: RoleChange) => {
    setSaving(true);
    setError(null);
    try {
      await meService.updateRole(key, change);
      await load();
    } catch (err) {
      const msg = (err as { response?: { data?: { message?: string } } })?.response?.data?.message;
      setError(msg ?? "Couldn't save the change. Please try again.");
    } finally {
      setSaving(false);
    }
  };

  const toggle = (r: Role, action: PermissionAction, on: boolean) =>
    save(r.key, {
      permissions: on ? [...r.permissions, action] : r.permissions.filter(a => a !== action),
    });

  /** Replaces the role's permissions with another role's (the admin role's: everything it can hold). */
  const startFrom = (source: Role) =>
    save(role.key, {
      permissions: source.editable
        ? source.permissions
        : source.permissions.filter(a => !me.permissions.find(p => p.action === a)?.fixed),
    });

  const submitForm = async (v: RoleFormValues) => {
    if (form === 'edit') {
      await meService.updateRole(role.key, { label: v.label, description: v.description });
    } else {
      await meService.createRole({
        key: v.key,
        label: v.label,
        description: v.description || undefined,
        copyFrom: v.copyFrom || undefined,
      });
      setSelected(v.key);
    }
    await load();
  };

  const remove = async () => {
    setDeleting(true);
    setError(null);
    try {
      await meService.deleteRole(role.key);
      setConfirmDelete(false);
      setSelected(null);
      await load();
    } catch (err) {
      const msg = (err as { response?: { data?: { message?: string } } })?.response?.data?.message;
      setConfirmDelete(false);
      setError(msg ?? "Couldn't delete the role. Please try again.");
    } finally {
      setDeleting(false);
    }
  };

  const copyKey = async () => {
    try {
      await navigator.clipboard.writeText(role.key);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      /* clipboard blocked: the name is on screen to copy by hand */
    }
  };

  return (
    <div className="roles-layout">
      <Card className="roles-list-card">
        <CardContent>
          {canManage && (
            <Button
              variant="outline"
              type="button"
              size="sm"
              className="w-full mb-4"
              onClick={() => setForm('new')}
            >
              <PlusIcon aria-hidden="true" className="mr-1" />
              New role
            </Button>
          )}
          <p className="text-sm text-muted-foreground mb-2">
            What each role may do.{' '}
            {me.authEnabled
              ? 'Who has a role is set in Keycloak.'
              : 'Login is off, so there are no accounts: everyone has every role but admin.'}
          </p>
          <div className="roles-list flex flex-col gap-0.5" role="listbox" aria-label="Roles">
            {roles.map(r => {
              const active = r.key === role.key;
              return (
                <button
                  key={r.key}
                  type="button"
                  role="option"
                  aria-selected={active}
                  className={`roles-list-item${active ? ' active' : ''}`}
                  onClick={() => setSelected(r.key)}
                >
                  <span className="roles-list-name flex-1 min-w-0 flex flex-col">
                    <span className="font-semibold">
                      {r.label}
                      {!r.editable && (
                        <LockIcon aria-label="can't be changed" className="ml-1 text-sm" />
                      )}
                    </span>
                    {r.description && <span className="roles-list-desc">{r.description}</span>}
                  </span>
                  {r.defaultRole && me.authEnabled && (
                    <span className="roles-tag roles-tag-default">default</span>
                  )}
                  <span
                    className="roles-list-count text-[0.75rem] text-(--tp-text-muted) tabular-nums"
                    aria-label={`${r.permissions.length} of ${total} permissions`}
                  >
                    {r.permissions.length}
                  </span>
                </button>
              );
            })}
          </div>
          {me.authEnabled && (
            <div className="roles-default mt-3 py-[9px] px-[11px] rounded-[9px] bg-(--tp-bg-subtle) text-[0.8rem]">
              <label htmlFor="default-role" className="mb-1">
                Someone whose sign-in carries none of these roles is a
              </label>
              <NativeSelect
                id="default-role"
                size="sm"
                value={defaultRole?.key ?? ''}
                disabled={!canManage || saving}
                onChange={e => save(e.target.value, { defaultRole: true })}
              >
                {roles
                  .filter(r => r.editable)
                  .map(r => (
                    <option key={r.key} value={r.key}>
                      {r.label}
                    </option>
                  ))}
              </NativeSelect>
            </div>
          )}
          <p className="text-sm text-muted-foreground mt-4 mb-0" data-testid="my-roles">
            You:{' '}
            <strong className="text-foreground">{mine.length ? mine.join(', ') : 'no role'}</strong>
          </p>
        </CardContent>
      </Card>

      <Card className="roles-detail-card">
        <CardContent>
          <div className="flex items-center flex-wrap gap-2">
            <h3 className="h5 mb-0">{role.label}</h3>
            <span className="roles-tag">{role.builtIn ? 'built-in' : 'custom'}</span>
            <span className="text-sm text-muted-foreground">
              {role.editable
                ? `${role.permissions.length} of ${total} permissions`
                : `all ${total} permissions, always`}
            </span>
            <span className="ml-auto flex items-center gap-2">
              {saving && <Spinner animation="border" size="sm" />}
              {canManage && role.editable && (
                <DropdownMenu>
                  <DropdownMenuTrigger asChild>
                    <Button variant="outline" size="sm" id="role-start-from" disabled={saving}>
                      Start from…
                    </Button>
                  </DropdownMenuTrigger>
                  <DropdownMenuContent align="end">
                    <DropdownMenuLabel>Replace these permissions with</DropdownMenuLabel>
                    {roles
                      .filter(r => r.key !== role.key)
                      .map(r => (
                        <DropdownMenuItem key={r.key} onSelect={() => startFrom(r)}>
                          {r.label}'s ({r.editable ? r.permissions.length : total - 1})
                        </DropdownMenuItem>
                      ))}
                  </DropdownMenuContent>
                </DropdownMenu>
              )}
              {canManage && !role.builtIn && (
                <>
                  <Button variant="outline" type="button" size="sm" onClick={() => setForm('edit')}>
                    <PencilIcon aria-hidden="true" className="mr-1" />
                    Edit
                  </Button>
                  <Button
                    variant="outline"
                    type="button"
                    size="sm"
                    onClick={() => setConfirmDelete(true)}
                    className="text-destructive"
                  >
                    <Trash2Icon aria-hidden="true" className="mr-1" />
                    Delete role
                  </Button>
                </>
              )}
            </span>
          </div>
          {role.description && (
            <p className="text-sm text-muted-foreground mt-1 mb-0">{role.description}</p>
          )}

          {me.authEnabled && (
            <div className="roles-keycloak mt-3 py-[11px] px-[13px] border border-(--tp-border) rounded-[10px] bg-(--tp-bg-subtle) text-[0.8125rem] leading-[1.5]">
              <div>
                <strong>Given by the Keycloak client role</strong>{' '}
                <code className="roles-chip py-[1px] px-[7px] border border-(--tp-border) rounded-[6px] bg-(--tp-surface)">
                  {role.key}
                </code>{' '}
                on TracePcap's Keycloak client, <code>{env.OIDC_CLIENT_ID}</code>
              </div>
              <div className="text-muted-foreground mt-1">
                TracePcap doesn't create it or give it to anyone. In Keycloak:{' '}
                {!role.builtIn && (
                  <>
                    <strong>Clients › {env.OIDC_CLIENT_ID} › Roles › Create role</strong> with this
                    name, then{' '}
                  </>
                )}
                assign it to a group (Groups › the group › Role mapping › Assign role › Filter by
                clients).
              </div>
              <div className="roles-signin mt-2" data-testid="role-signin">
                {role.lastSignInAt ? (
                  <>
                    <CircleCheckIcon aria-hidden="true" className="text-success mr-1" />
                    Last carried by a sign-in: {signInTime(role.lastSignInAt)}.
                  </>
                ) : (
                  <>
                    <CircleAlertIcon aria-hidden="true" className="text-warning mr-1" />
                    No sign-in has carried this role yet.
                    {role.defaultRole &&
                      ' People with no role in Keycloak still get it, as the default.'}
                  </>
                )}
              </div>
              <button
                type="button"
                className={cn(buttonVariants({ variant: 'outline', size: 'sm' }), 'mt-2')}
                onClick={copyKey}
              >
                <Icon
                  name={copied ? 'bi-check2' : 'bi-clipboard'}
                  aria-hidden="true"
                  className="mr-1"
                />
                {copied ? 'Copied' : 'Copy role name'}
              </button>
            </div>
          )}

          {!canManage && (
            <Alert
              variant="info"
              className="py-2 mt-4 mb-0 text-sm"
              data-testid="permissions-locked"
            >
              <LockIcon aria-hidden="true" className="mr-2" />
              {manageReason}
            </Alert>
          )}
          {canManage && !role.editable && (
            <Alert variant="info" className="py-2 mt-4 mb-0 text-sm">
              <LockIcon aria-hidden="true" className="mr-2" />
              The admin role always has every permission, so no one can lock the admins out.
            </Alert>
          )}
          {error && (
            <Alert variant="danger" className="py-2 mt-4 mb-0">
              {error}
            </Alert>
          )}

          <div className="roles-perms [columns:2_320px] gap-x-8 mt-2">
            {grouped(me.permissions).map(g => (
              <section key={g.label} className="roles-perm-group [break-inside:avoid] pt-3">
                <h4 className="roles-perm-heading mt-0 mx-0 mb-1 text-[0.7rem] font-semibold tracking-[0.05em] uppercase text-(--tp-text-muted)">
                  {g.label}
                </h4>
                {g.items.map(p => {
                  const id = `perm-${role.key}-${p.action}`;
                  return (
                    <div key={p.action} className="roles-perm">
                      <Check
                        type="checkbox"
                        id={id}
                        checked={role.permissions.includes(p.action)}
                        disabled={!canManage || !role.editable || p.fixed || saving}
                        aria-label={`${role.label}: ${p.label}`}
                        onChange={e => toggle(role, p.action, e.target.checked)}
                      />
                      <label htmlFor={id} className="roles-perm-text m-0 leading-[1.35]">
                        <span>{p.label}</span>
                        <span className="text-sm text-muted-foreground block">{p.description}</span>
                      </label>
                    </div>
                  );
                })}
              </section>
            ))}
          </div>
        </CardContent>
      </Card>

      <RoleFormModal
        show={form !== null}
        editing={form === 'edit' ? role : undefined}
        roles={roles}
        onHide={() => setForm(null)}
        onSubmit={submitForm}
      />
      <Dialog
        open={confirmDelete}
        onOpenChange={open => {
          if (!open && !deleting) setConfirmDelete(false);
        }}
      >
        <DialogContent aria-describedby={undefined}>
          <DialogHeader>
            <DialogTitle>Delete {role.label}?</DialogTitle>
          </DialogHeader>
          <div>
            <p className="mb-2">
              Anyone Keycloak gives <code>{role.key}</code> stops getting anything from it at their
              next request. If that leaves them with no TracePcap role, they get the default role (
              {defaultRole?.label ?? 'none'}).
            </p>
            <p className="text-sm text-muted-foreground mb-0">
              The client role stays in Keycloak; remove it there too if no other app uses it. The
              deletion is recorded in the audit log.
            </p>
          </div>
          <DialogFooter>
            <Button
              variant="outline"
              type="button"
              onClick={() => setConfirmDelete(false)}
              disabled={deleting}
            >
              Cancel
            </Button>
            <Button
              variant="outline"
              type="button"
              onClick={remove}
              disabled={deleting}
              className="text-destructive"
            >
              {deleting && <Spinner animation="border" size="sm" className="mr-1" />}
              Delete role
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
