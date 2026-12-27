import { Button } from '@/components/ui/button';
import { Alert } from '@components/common/Alert';
import { isRouteErrorResponse, useRouteError, useNavigate } from 'react-router-dom';
import './RouteErrorBoundary.css';
import { HouseIcon, OctagonAlertIcon, RotateCwIcon } from 'lucide-react';

/**
 * Catch-all error UI rendered by React Router (`errorElement`) whenever a route
 * component throws during render, or a loader/action rejects. Without this, an
 * uncaught render error unmounts the whole React tree and the user is left
 * staring at a blank white screen with no explanation. This guarantees an error
 * is always shown instead.
 */
export const RouteErrorBoundary = () => {
  const error = useRouteError();
  const navigate = useNavigate();

  let title = 'Something went wrong';
  let message =
    'An unexpected error occurred and this view could not be displayed. Try reloading the page.';

  if (isRouteErrorResponse(error)) {
    title = `${error.status} ${error.statusText}`.trim();
    if (typeof error.data === 'string' && error.data.trim()) {
      message = error.data;
    } else if (error.data && typeof error.data === 'object') {
      const data = error.data as Record<string, unknown>;
      if (typeof data.message === 'string') message = data.message;
      else if (typeof data.error === 'string') message = data.error;
    }
  } else if (error instanceof Error) {
    message = error.message;
  } else if (error && typeof error === 'object') {
    const errObj = error as Record<string, unknown>;
    if (typeof errObj.message === 'string') message = errObj.message;
    else if (typeof errObj.error === 'string') message = errObj.error;
  }

  let detail: string | undefined;
  if (error instanceof Error) {
    detail = error.stack || error.message;
  } else if (typeof error === 'string') {
    detail = error;
  } else if (error && typeof error === 'object') {
    try {
      detail = JSON.stringify(error, null, 2);
    } catch {
      detail = String(error);
    }
  }

  return (
    <div className="mx-auto w-full max-w-screen-xl px-3 route-error-boundary">
      <Alert variant="danger" role="alert">
        <div className="route-error-icon text-[2rem] text-(--tracepcap-danger)">
          <OctagonAlertIcon aria-hidden="true" />
        </div>
        <div className="route-error-content flex-1">
          <h5 className="route-error-title text-[1.1rem] font-semibold mb-2 text-[#842029] dark:text-[#f8d7da]">
            {title}
          </h5>
          <p className="route-error-text mb-4 text-[#58151c] dark:text-[#f1aeb5]">{message}</p>
          {detail && import.meta.env.DEV && (
            <pre className="route-error-detail bg-[rgba(0,_0,_0,_0.05)] rounded-[4px] py-2 px-3 text-[0.8rem] whitespace-pre-wrap [word-break:break-word] mb-4 dark:bg-[rgba(255,_255,_255,_0.08)]">
              {detail}
            </pre>
          )}
          <div className="route-error-actions">
            <Button variant="destructive" size="sm" onClick={() => window.location.reload()}>
              <RotateCwIcon aria-hidden="true" /> Reload page
            </Button>
            <Button
              variant="outline"
              size="sm"
              onClick={() => navigate('/')}
              className="text-destructive"
            >
              <HouseIcon aria-hidden="true" /> Go to home
            </Button>
          </div>
        </div>
      </Alert>
    </div>
  );
};
