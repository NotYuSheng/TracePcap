import { Spinner } from '@components/common/Spinner/Spinner';
import { Fragment, useEffect, useRef, useState } from 'react';
import { Link, Outlet, useLocation } from 'react-router-dom';
import { Button } from '@/components/ui/button';
import { Toaster } from '@/components/ui/sonner';
import { Activity, Moon, Search, Settings, Sun, SunMoon, type LucideIcon } from 'lucide-react';
import { cn } from '@/lib/utils';
import { usePreferencesSync } from '@/features/preferences/usePreferencesSync';
import { AuthMenu } from '@/auth/AuthMenu';
import { AiWorkChip } from '@components/common/AiWorkChip/AiWorkChip';
import { getAccessToken } from '@/auth/tokenStore';
import { env } from '@/config/env';
import { directApiUrl } from '@/services/api/directUrl';
import { API_ENDPOINTS } from '@/services/api/endpoints';
import { useEscapeLayerRoot } from '@/utils/useEscapeLayer';
import { useStore } from '@/store';
import type { ThemeMode } from '@/store';

const SOURCE_URL: string =
  import.meta.env.VITE_SOURCE_URL || 'https://github.com/NotYuSheng/TracePcap';

function useBackendReady() {
  const [ready, setReady] = useState<boolean | null>(null);

  useEffect(() => {
    let cancelled = false;
    let timerId: number;

    async function check() {
      try {
        // Carry the OIDC token when present so the probe is an authorized round-trip. Any HTTP
        // response means the backend is reachable — under auth a tokenless (or not-yet-synced)
        // probe may return 401, which still proves it's up; real content calls use the axios client.
        const token = getAccessToken();
        const res = await fetch(directApiUrl(API_ENDPOINTS.SYSTEM_LIMITS), {
          headers: token ? { Authorization: `Bearer ${token}` } : undefined,
        });
        // A 401/403 still proves the backend is reachable (auth-gated, tokenless probe); other 4xx
        // would indicate a broken contract and should keep the startup gate closed.
        if (res.ok || res.status === 401 || res.status === 403) {
          if (!cancelled) setReady(true);
          return;
        }
      } catch {
        // network error — backend not up yet
      }
      if (!cancelled) {
        setReady(false);
        timerId = window.setTimeout(check, 3000);
      }
    }

    check();
    return () => {
      cancelled = true;
      clearTimeout(timerId);
    };
  }, []);

  return ready;
}

const THEME_ICONS: Record<ThemeMode, LucideIcon> = {
  light: Sun,
  dark: Moon,
  system: SunMoon,
};

/** A header link: Analyse, Monitor. */
function NavItem({
  to,
  active,
  icon: Icon,
  children,
}: {
  to: string;
  active: boolean;
  icon: LucideIcon;
  children: string;
}) {
  return (
    <Link
      to={to}
      aria-current={active ? 'page' : undefined}
      className={cn(
        'inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-sm font-medium no-underline transition-colors',
        active
          ? 'bg-accent text-foreground'
          : 'text-muted-foreground hover:bg-accent/60 hover:text-foreground'
      )}
    >
      <Icon className="size-4" aria-hidden="true" />
      {children}
    </Link>
  );
}

const THEME_LABELS: Record<ThemeMode, string> = {
  light: 'Light mode — click for dark',
  dark: 'Dark mode — click for system',
  system: 'System mode — click for light',
};

function useResolvedDark(themeMode: ThemeMode): boolean {
  const [sysDark, setSysDark] = useState(
    () => window.matchMedia('(prefers-color-scheme: dark)').matches
  );
  useEffect(() => {
    if (themeMode !== 'system') return;
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    const handler = (e: MediaQueryListEvent) => setSysDark(e.matches);
    mq.addEventListener('change', handler);
    return () => mq.removeEventListener('change', handler);
  }, [themeMode]);
  if (themeMode === 'light') return false;
  if (themeMode === 'dark') return true;
  return sysDark;
}

export const MainLayout = () => {
  // Personal preferences live on the server (#915): per account with login on, shared when off.
  usePreferencesSync();
  const backendReady = useBackendReady();
  const themeMode = useStore(s => s.themeMode);
  const cycleTheme = useStore(s => s.cycleTheme);
  // Times are formatted as pages render, so a new display zone redraws the page (#1403).
  const displayTimeZone = useStore(s => s.displayTimeZone);
  const isDark = useResolvedDark(themeMode);
  const location = useLocation();
  const isMonitorActive = location.pathname.startsWith('/monitor');
  const isSystemActive =
    location.pathname.startsWith('/settings') || location.pathname.startsWith('/system');
  // Pages with a section rail (a capture's analysis, a monitored network) run edge to edge: the
  // rail sits flush against the window's left side, under the header.
  const isFlush =
    /^\/(analysis|monitor)\/[^/]+/.test(location.pathname) ||
    location.pathname.startsWith('/settings');

  // The header's height, so a sticky rail can sit right under it whatever the header wraps to.
  const headerRef = useRef<HTMLElement>(null);
  useEffect(() => {
    const el = headerRef.current;
    if (!el || typeof ResizeObserver === 'undefined') return;
    const set = () =>
      document.documentElement.style.setProperty('--tp-header-h', `${el.offsetHeight}px`);
    set();
    const ro = new ResizeObserver(set);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  // Keeps the shared Escape coordinator alive for the whole session (#535).
  useEscapeLayerRoot();

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', isDark ? 'dark' : 'light');
  }, [isDark]);

  const mainContent =
    backendReady === true ? (
      <Fragment key={displayTimeZone}>
        <Outlet />
      </Fragment>
    ) : (
      <div className="flex flex-col items-center justify-center gap-3 py-12 text-muted-foreground">
        <Spinner animation="border" className="text-primary" />
        <div className="text-center">
          <p className="mb-1 font-semibold">Backend is starting up…</p>
          <small>This may take up to a minute on first launch.</small>
        </div>
      </div>
    );

  const isAnalyseActive = !isMonitorActive && !isSystemActive;
  const ThemeIcon = THEME_ICONS[themeMode];

  return (
    <div className="main-layout">
      <header className="main-header" ref={headerRef}>
        <div className="flex flex-wrap items-center gap-x-6 gap-y-2 px-6 py-3">
          <Link
            to="/"
            className="main-brand flex items-center gap-2 text-lg font-bold text-foreground no-underline"
          >
            <Activity size={22} className="text-primary" aria-hidden="true" />
            <span>TracePcap</span>
          </Link>

          <nav aria-label="Main" className="flex items-center gap-1">
            <NavItem to="/" active={isAnalyseActive} icon={Search}>
              Analyse
            </NavItem>
            <NavItem to="/monitor" active={isMonitorActive} icon={Activity}>
              Monitor
            </NavItem>
          </nav>

          <div className="ml-auto flex items-center gap-2">
            {/* Shown only while the model has background work: why something is waiting. */}
            {backendReady === true && <AiWorkChip />}
            <Button
              variant="outline"
              type="button"
              size="icon-sm"
              onClick={cycleTheme}
              aria-label={THEME_LABELS[themeMode]}
              title={THEME_LABELS[themeMode]}
            >
              <ThemeIcon aria-hidden="true" />
            </Button>
            {/* Settings: a page (your own, and the install's), opened from the gear on the right. */}
            <Button asChild variant={isSystemActive ? 'secondary' : 'outline'} size="icon-sm">
              <Link
                to="/settings"
                aria-label="Settings"
                title="Settings"
                aria-current={isSystemActive ? 'page' : undefined}
              >
                <Settings aria-hidden="true" />
              </Link>
            </Button>
            {env.AUTH_ENABLED && <AuthMenu />}
          </div>
        </div>
      </header>
      <main className={`main-content${isFlush ? ' main-content-flush' : ''}`}>{mainContent}</main>
      {/* Notes that background work finished (AiWorkChip), at the bottom right. */}
      <Toaster position="bottom-right" closeButton />
      <footer className="main-footer mt-auto">
        <div className="flex flex-wrap justify-between gap-2 px-6">
          <span>TracePcap · network traffic analysis</span>
          <span className="opacity-75">
            {/* AGPL section 13: a modified copy run as a service must offer its source. Set
                VITE_SOURCE_URL to your fork when you deploy one. */}
            <a href={SOURCE_URL} className="text-muted-foreground" target="_blank" rel="noreferrer">
              Source (AGPL-3.0)
            </a>
            {' · '}
            {__APP_VERSION__}
          </span>
        </div>
      </footer>
    </div>
  );
};
