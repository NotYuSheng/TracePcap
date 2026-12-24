import { useEffect, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { Input } from '@/components/ui/input';
import { NativeSelect } from '@/components/ui/native-select';
import { Alert } from '@components/common/Alert';
import { SideDrawer } from '@components/common/SideDrawer';
import { Spinner } from '@components/common/Spinner/Spinner';
import { settingsService, type SystemSetting } from '@/features/settings';

interface EditSystemSettingModalProps {
  setting: SystemSetting | null;
  onHide: () => void;
  /** Called with the updated list once a change is saved. */
  onSaved: () => void;
}

function apiMessage(err: unknown): string | null {
  return (err as { response?: { data?: { message?: string } } })?.response?.data?.message ?? null;
}

/**
 * Changes one editable policy setting (#915 phase 5). The server validates, checks the permission
 * and records the change in the audit log; its message is shown as is when it refuses.
 */
export function EditSystemSettingModal({ setting, onHide, onSaved }: EditSystemSettingModalProps) {
  const [value, setValue] = useState('');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (setting) {
      // A secret is never sent to the page: its field starts empty, for a new value.
      setValue(setting.secret ? '' : (setting.value ?? ''));
      setError(null);
    }
  }, [setting]);

  if (!setting) return null;

  const run = async (action: () => Promise<unknown>) => {
    setSaving(true);
    setError(null);
    try {
      await action();
      onSaved();
      onHide();
    } catch (err) {
      setError(apiMessage(err) ?? "Couldn't save the change. Please try again.");
    } finally {
      setSaving(false);
    }
  };

  const inputId = `edit-setting-${setting.key}`;
  const unchanged = !setting.secret && value.trim() === (setting.value ?? '');

  return (
    <SideDrawer
      show
      onHide={() => !saving && onHide()}
      title={setting.label}
      titleId="edit-setting-title"
      footer={
        <>
          {setting.overridden && (
            <Button
              variant="link"
              type="button"
              className="mr-auto"
              disabled={saving}
              onClick={() => run(() => settingsService.resetSystemSetting(setting.key))}
            >
              Reset to the deployment's value
            </Button>
          )}
          <Button variant="outline" type="button" onClick={onHide} disabled={saving}>
            Cancel
          </Button>
          <Button
            type="submit"
            form="edit-setting-form"
            disabled={saving || unchanged || value.trim() === ''}
          >
            {saving ? (
              <>
                <Spinner animation="border" size="sm" className="mr-2" />
                Saving…
              </>
            ) : (
              'Save'
            )}
          </Button>
        </>
      }
    >
      <form
        id="edit-setting-form"
        onSubmit={e => {
          e.preventDefault();
          if (!unchanged) run(() => settingsService.setSystemSetting(setting.key, value));
        }}
      >
        {error && (
          <Alert variant="danger" className="py-2">
            {error}
          </Alert>
        )}
        {setting.description && (
          <p className="text-sm text-muted-foreground">{setting.description}</p>
        )}
        <div className="mb-4">
          <Label htmlFor={inputId}>Value</Label>
          {setting.type === 'CHOICE' ? (
            <NativeSelect
              id={inputId}
              value={value}
              onChange={e => setValue(e.target.value)}
              disabled={saving}
            >
              {(setting.choices ?? []).map(c => (
                <option key={c} value={c}>
                  {c}
                </option>
              ))}
            </NativeSelect>
          ) : (
            <Input
              id={inputId}
              value={value}
              type={setting.secret ? 'password' : setting.type === 'URL' ? 'url' : 'text'}
              autoComplete={setting.secret ? 'new-password' : 'off'}
              placeholder={
                setting.secret
                  ? setting.set
                    ? 'Enter a new key to replace the current one'
                    : 'Enter the key'
                  : undefined
              }
              inputMode={
                setting.type === 'INT' || setting.type === 'RATIO' || setting.type === 'DECIMAL'
                  ? 'decimal'
                  : undefined
              }
              onChange={e => setValue(e.target.value)}
              disabled={saving}
              autoFocus
            />
          )}
          <p className="mt-1 block text-xs text-muted-foreground">
            {setting.secret ? (
              <>A secret: it's never shown again once saved. </>
            ) : (
              <>
                The deployment sets <span className="font-mono">{setting.deployValue}</span>{' '}
              </>
            )}
            (<span className="font-mono">{setting.key}</span>).
            {setting.takesEffect && <> Takes effect: {setting.takesEffect}</>}
          </p>
        </div>
        <p className="text-sm mb-0">
          Applies to everyone using this install, and is recorded in the audit log
          {setting.secret ? ' (that it changed, not the key)' : ''}.
        </p>
      </form>
    </SideDrawer>
  );
}
