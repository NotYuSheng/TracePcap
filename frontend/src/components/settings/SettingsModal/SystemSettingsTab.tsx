import { useEffect, useMemo, useState } from 'react';
import { Button, buttonVariants } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { SuricataRulesetNote } from '@components/common/SuricataRulesetNote';
import { Spinner } from '@components/common/Spinner/Spinner';
import { settingsService, type SystemSetting } from '@/features/settings';
import { EditSystemSettingModal } from './EditSystemSettingModal';
import { LlmTestPanel } from './LlmTestPanel';
import { LlmConnectionDrawer } from './LlmConnectionDrawer';
import { LLM_CONNECTION_KEYS } from './llmConnection';
import { badgeVariants } from '@/components/ui/badge';
import { cn } from '@/lib/utils';
import { HardDriveIcon, LockIcon } from 'lucide-react';

const GROUPS: { key: SystemSetting['group']; title: string; blurb: string }[] = [
  {
    key: 'POLICY',
    title: 'Analysis policy',
    blurb: 'How captures are analysed and kept: detection thresholds, retention, display limits.',
  },
  {
    key: 'LLM',
    title: 'LLM',
    blurb:
      "The server Story and Insights send captures' details to. Changes apply to the next call; test them first.",
  },
  {
    key: 'MEMORY',
    title: 'Memory and capacity',
    blurb: 'Limits tied to how much memory the backend has.',
  },
  {
    key: 'INFRASTRUCTURE',
    title: 'Infrastructure',
    blurb: 'How this install is wired up: servers, storage, login, the LLM.',
  },
];

function shownValue(s: SystemSetting): string {
  if (s.secret) return s.set ? 'Set (hidden)' : 'Not set';
  if (s.value === null || s.value === undefined || s.value === '') return 'Not set';
  return s.value;
}

/**
 * One setting. Greyed out when it can't be changed here; clicking it says why (#915). An editable
 * one offers Change…, which opens a modal.
 */
function SettingRow({
  setting,
  onEdit,
}: {
  setting: SystemSetting;
  onEdit: (s: SystemSetting) => void;
}) {
  const [open, setOpen] = useState(false);
  const detailId = `setting-detail-${setting.key}`;
  return (
    <li className="border-b py-1">
      <button
        type="button"
        className={cn(
          buttonVariants({ variant: 'link' }),
          'text-left no-underline w-full p-1 flex justify-between gap-4'
        )}
        style={{ opacity: setting.editable ? 1 : 0.6, color: 'inherit' }}
        aria-expanded={open}
        aria-controls={detailId}
        onClick={() => setOpen(o => !o)}
      >
        <span>
          {!setting.editable && (
            <LockIcon aria-hidden="true" className="mr-1 text-muted-foreground" />
          )}
          {setting.label}
          {setting.overridden && (
            <span
              className={cn(
                badgeVariants({ variant: 'default' }),
                'bg-sky-500/10 text-sky-700 dark:text-sky-300 ml-2'
              )}
            >
              changed in the app
            </span>
          )}
        </span>
        <span className="font-mono text-sm truncate" style={{ maxWidth: '45%' }}>
          {shownValue(setting)}
        </span>
      </button>
      {open && (
        <div id={detailId} className="text-sm pl-6 pr-2 pb-2">
          {setting.lockedReason && (
            <p className="mb-1">
              <strong>Why you can't change it here:</strong> {setting.lockedReason}
            </p>
          )}
          {setting.description && (
            <p className="text-muted-foreground mb-1">{setting.description}</p>
          )}
          {setting.inAppEditable && (
            <p className="mb-1">
              The deployment sets <span className="font-mono">{setting.deployValue}</span>
              {setting.overridden ? '; the value above was changed in the app.' : '.'}
              {setting.takesEffect && <> Takes effect: {setting.takesEffect}</>}
            </p>
          )}
          {setting.editable && (
            <Button variant="outline" size="sm" className="mb-2" onClick={() => onEdit(setting)}>
              Change…
            </Button>
          )}
          <div className="text-muted-foreground">
            <span className="font-mono">{setting.key}</span>
            {setting.defaultValue && (
              <>
                {' '}
                · default <span className="font-mono">{setting.defaultValue}</span>
              </>
            )}
          </div>
        </div>
      )}
    </li>
  );
}

/**
 * Every deploy-time setting with its effective value (#915). Retention and detection thresholds
 * can be changed here by whoever has the permission (phase 5); everything else is greyed out and
 * explains, when clicked, why and where it's set instead.
 */
export function SystemSettingsTab() {
  const [settings, setSettings] = useState<SystemSetting[] | null>(null);
  const [error, setError] = useState(false);
  const [search, setSearch] = useState('');
  const [editing, setEditing] = useState<SystemSetting | null>(null);
  const [connecting, setConnecting] = useState(false);
  // The URL, key and model change together, in one form; the rest one at a time.
  const edit = (s: SystemSetting) =>
    (LLM_CONNECTION_KEYS as readonly string[]).includes(s.key)
      ? setConnecting(true)
      : setEditing(s);
  const canConnect =
    settings?.some(s => (LLM_CONNECTION_KEYS as readonly string[]).includes(s.key) && s.editable) ??
    false;
  const [reload, setReload] = useState(0);

  useEffect(() => {
    settingsService
      .getSystemSettings()
      .then(setSettings)
      .catch(() => setError(true));
  }, [reload]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!settings) return [];
    if (!q) return settings;
    return settings.filter(
      s =>
        s.label.toLowerCase().includes(q) ||
        s.key.toLowerCase().includes(q) ||
        (s.description ?? '').toLowerCase().includes(q)
    );
  }, [settings, search]);

  if (error) return <p className="text-destructive text-sm">Couldn't load the system settings.</p>;
  if (!settings) {
    return (
      <div className="text-muted-foreground text-sm py-4">
        <Spinner animation="border" size="sm" className="mr-2" />
        Loading…
      </div>
    );
  }

  return (
    <div>
      <p className="text-sm text-muted-foreground">
        These apply to everyone using this install. Most are set when TracePcap is deployed;
        retention, detection thresholds and the LLM connection can also be changed here, if you have
        permission. Click any setting to see more.
      </p>
      <SuricataRulesetNote className="mb-4" />
      <Input
        type="search"
        className="h-8 text-sm mb-4"
        placeholder="Search settings…"
        aria-label="Search settings"
        value={search}
        onChange={e => setSearch(e.target.value)}
      />
      {GROUPS.map(g => {
        const rows = filtered.filter(s => s.group === g.key);
        if (rows.length === 0) return null;
        return (
          <section key={g.key} className="mb-4">
            <h6 className="mb-0">{g.title}</h6>
            <p className="text-sm text-muted-foreground mb-1">{g.blurb}</p>
            {g.key === 'LLM' && (
              <div className="mb-2 flex flex-wrap gap-2 items-start">
                {canConnect && (
                  <Button size="sm" onClick={() => setConnecting(true)}>
                    <HardDriveIcon aria-hidden="true" className="mr-1" />
                    Change connection…
                  </Button>
                )}
                <LlmTestPanel
                  onPickModel={
                    rows.find(s => s.key === 'LLM_MODEL')?.editable
                      ? model =>
                          settingsService
                            .setSystemSetting('LLM_MODEL', model)
                            .then(() => setReload(n => n + 1))
                            .catch(() => {})
                      : null
                  }
                />
              </div>
            )}
            <ul className="list-none pl-0 mb-0">
              {rows.map(s => (
                <SettingRow key={s.key} setting={s} onEdit={edit} />
              ))}
            </ul>
          </section>
        );
      })}
      {filtered.length === 0 && (
        <p className="text-sm text-muted-foreground">No settings match "{search}".</p>
      )}
      {connecting && (
        <LlmConnectionDrawer
          settings={settings}
          onHide={() => setConnecting(false)}
          onSaved={() => setReload(n => n + 1)}
        />
      )}
      <EditSystemSettingModal
        setting={editing}
        onHide={() => setEditing(null)}
        onSaved={() => setReload(n => n + 1)}
      />
    </div>
  );
}
