import { useEffect, useMemo, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { NativeSelect } from '@/components/ui/native-select';
import { Alert } from '@components/common/Alert';
import { useStore, type ThemeMode } from '@/store';
import { NodeLabelSettingsModal } from '@components/network/NodeLabelSettingsModal';
import { preferencesService } from '@/features/preferences/preferencesService';
import { BROWSER_ZONE, formatDateTime, isTimeZone, knownTimeZones } from '@/utils/formatters/time';
import { UsersIcon } from 'lucide-react';

const THEMES: { value: ThemeMode; label: string }[] = [
  { value: 'system', label: 'Match my device' },
  { value: 'light', label: 'Light' },
  { value: 'dark', label: 'Dark' },
];

/**
 * Personal preferences (#915 phase 2): look and layout only, never results. Saved per account with
 * login on, and shared by everyone using the install with login off, which this tab says plainly.
 */
export function PersonalSettingsTab() {
  const themeMode = useStore(s => s.themeMode);
  const setThemeMode = useStore(s => s.setThemeMode);
  const nodeLabelCount = useStore(s => s.nodeLabelConfig.fields.filter(f => f.enabled).length);
  const displayTimeZone = useStore(s => s.displayTimeZone);
  const setDisplayTimeZone = useStore(s => s.setDisplayTimeZone);
  const browserZone = Intl.DateTimeFormat().resolvedOptions().timeZone;
  // A saved zone this browser doesn't list (an alias such as Asia/Calcutta) is still offered, so the
  // picker shows what times are actually in.
  const zones = useMemo(() => {
    const known = knownTimeZones().filter(z => z !== 'UTC');
    const saved = displayTimeZone;
    return saved !== BROWSER_ZONE && saved !== 'UTC' && !known.includes(saved) && isTimeZone(saved)
      ? [saved, ...known]
      : known;
  }, [displayTimeZone]);
  const [shared, setShared] = useState<boolean | null>(null);
  const [showLabels, setShowLabels] = useState(false);

  useEffect(() => {
    preferencesService
      .get()
      .then(p => setShared(!!p.shared))
      .catch(() => setShared(null));
  }, []);

  return (
    <div>
      {shared === true && (
        <Alert variant="info" className="text-sm py-2" data-testid="shared-notice">
          <UsersIcon aria-hidden="true" className="mr-1" />
          Login is off on this install, so these preferences are <strong>
            shared by everyone
          </strong>{' '}
          using it. A change here changes it for everyone.
        </Alert>
      )}
      {shared === false && (
        <p className="text-sm text-muted-foreground">
          Saved to your account, so they follow you to any browser.
        </p>
      )}

      <div className="mb-4">
        <Label htmlFor="pref-theme">Theme</Label>
        <NativeSelect
          id="pref-theme"
          value={themeMode}
          onChange={e => setThemeMode(e.target.value as ThemeMode)}
        >
          {THEMES.map(t => (
            <option key={t.value} value={t.value}>
              {t.label}
            </option>
          ))}
        </NativeSelect>
      </div>

      <div className="mb-4">
        <Label htmlFor="pref-time-zone">Show times in</Label>
        <NativeSelect
          id="pref-time-zone"
          value={displayTimeZone}
          onChange={e => setDisplayTimeZone(e.target.value)}
          aria-describedby="pref-time-zone-help"
        >
          <option value={BROWSER_ZONE}>This browser's zone ({browserZone})</option>
          <option value="UTC">UTC</option>
          <optgroup label="Another zone">
            {zones.map(z => (
              <option key={z} value={z}>
                {z.replace(/_/g, ' ')}
              </option>
            ))}
          </optgroup>
        </NativeSelect>
        <p
          id="pref-time-zone-help"
          className="mt-1 block text-xs text-muted-foreground text-sm text-muted-foreground"
        >
          Times are stored in UTC; this only changes the clock you read them on, here and in reports
          and exports. Now: {formatDateTime(Date.now(), { seconds: false })}. Times inside story
          text the AI wrote don't change: they say UTC, except in stories written before times were
          stored in UTC, which used the server's zone.
        </p>
      </div>

      <div className="mb-4">
        <div className="font-semibold text-sm">Network diagram labels</div>
        <div className="flex items-center gap-2">
          <span className="text-sm text-muted-foreground">
            {nodeLabelCount} label{nodeLabelCount === 1 ? '' : 's'} shown on each node.
          </span>
          <Button variant="outline" type="button" size="sm" onClick={() => setShowLabels(true)}>
            Edit labels
          </Button>
        </div>
      </div>

      <p className="text-sm text-muted-foreground mb-0">
        Recent files stay in this browser only. They're history, not a preference.
      </p>

      <NodeLabelSettingsModal show={showLabels} onHide={() => setShowLabels(false)} />
    </div>
  );
}
