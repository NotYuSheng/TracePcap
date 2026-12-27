import { useAuth } from 'react-oidc-context';
import { ChevronDown, LogOut } from 'lucide-react';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';

/**
 * Header profile control — an avatar + name pill whose menu holds the signed-in identity and the
 * logout action. Rendered only when auth is enabled (so `useAuth` always has a provider), and
 * hidden until a session exists. A leading vertical divider separates it from the app actions.
 */
export function AuthMenu() {
  const auth = useAuth();

  if (!auth.isAuthenticated) return null;

  const profile = auth.user?.profile;
  const name = profile?.preferred_username ?? profile?.email ?? profile?.name ?? 'Account';
  const initial = name.charAt(0).toUpperCase();

  return (
    <>
      <div className="mx-1 hidden w-px self-stretch bg-border lg:block" aria-hidden="true" />
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <button
            type="button"
            id="user-menu"
            className="inline-flex items-center gap-2 rounded-full border border-border bg-transparent py-[3px] pr-3 pl-[3px] leading-none hover:bg-accent"
          >
            <span className="inline-flex size-7 shrink-0 items-center justify-center rounded-full bg-primary text-xs font-semibold text-primary-foreground">
              {initial}
            </span>
            <span className="max-w-44 truncate text-sm font-medium text-foreground">{name}</span>
            <ChevronDown className="size-3 text-muted-foreground" aria-hidden="true" />
          </button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="min-w-48">
          <DropdownMenuLabel className="font-normal">
            <div className="text-xs text-muted-foreground">Signed in as</div>
            <div className="max-w-48 truncate font-semibold">{name}</div>
          </DropdownMenuLabel>
          <DropdownMenuSeparator />
          <DropdownMenuItem onSelect={() => void auth.signoutRedirect()}>
            <LogOut aria-hidden="true" />
            Logout
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
    </>
  );
}
