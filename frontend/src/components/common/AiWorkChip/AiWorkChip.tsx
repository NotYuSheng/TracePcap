import { useEffect, useRef, useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { Sparkles } from 'lucide-react';
import { toast } from 'sonner';
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover';
import { aiJobsService, AI_JOBS_CHANGED } from '@/features/aiJobs/aiJobsService';
import { isActive, type AiJob } from '@/features/aiJobs/aiJobs.types';
import {
  KIND_LABEL,
  jobPath,
  placeInLine,
  runningFor,
  shortDuration,
} from '@/features/aiJobs/aiJobText';
import { useNow } from '@/features/aiJobs/useNow';
import './AiWorkChip.css';

const BUSY_POLL_MS = 4000;
const IDLE_POLL_MS = 20000;

/** A note that a job this tab saw running has finished, with a way to its answer. */
function noteFinished(job: AiJob, open: (path: string) => void) {
  const path = jobPath(job);
  const ok = job.status === 'DONE';
  const title = `${KIND_LABEL[job.kind] ?? job.kind} ${ok ? 'ready' : "couldn't be written"}`;
  const description = [job.subjectName, !ok ? job.error?.message : null]
    .filter(Boolean)
    .join(' · ');
  (ok ? toast.success : toast.error)(title, {
    id: `ai-job-${job.id}`,
    description: description || undefined,
    duration: ok ? 12000 : 20000,
    action: path ? { label: 'Open', onClick: () => open(path) } : undefined,
  });
}

/**
 * The header's "AI · 1 running · 1 waiting": shown only while the model has work, so a wait has
 * a visible reason. It lists the jobs with a link to where each answer lands, and when a job this
 * tab saw running finishes, a toast says so, unless you're already on that page (the app's
 * <Toaster /> shows it).
 */
export function AiWorkChip() {
  const [jobs, setJobs] = useState<AiJob[]>([]);
  // Open on the page it was opened on: moving to another page (an Open link) closes it.
  const [openAt, setOpenAt] = useState<string | null>(null);
  const seenActive = useRef(new Set<string>());
  const location = useLocation();
  const navigate = useNavigate();
  const pathRef = useRef(location.pathname);
  const navigateRef = useRef(navigate);
  useEffect(() => {
    pathRef.current = location.pathname;
    navigateRef.current = navigate;
  }, [location.pathname, navigate]);

  const active = jobs.filter(j => isActive(j));
  const open = openAt === location.pathname && active.length > 0;
  const setOpen = (v: boolean) => setOpenAt(v ? location.pathname : null);
  const now = useNow(open ? 1000 : 30000);
  const running = active.filter(j => j.status === 'RUNNING').length;
  const waiting = active.length - running;

  useEffect(() => {
    let alive = true;
    let timer: ReturnType<typeof setTimeout> | null = null;
    const look = async () => {
      if (timer) clearTimeout(timer);
      let next: AiJob[] = [];
      try {
        next = await aiJobsService.list();
      } catch {
        // The chip is a convenience: an error just means nothing to show this time.
      }
      if (!alive) return;
      setJobs(next);
      const finished: AiJob[] = [];
      for (const j of next) {
        const live = j.status === 'WAITING' || j.status === 'RUNNING';
        if (live) seenActive.current.add(j.id);
        else if (
          seenActive.current.delete(j.id) &&
          (j.status === 'DONE' || j.status === 'FAILED')
        ) {
          if (jobPath(j) !== pathRef.current) finished.push(j);
        }
      }
      for (const j of finished) noteFinished(j, path => navigateRef.current(path));
      timer = setTimeout(look, next.some(j => isActive(j)) ? BUSY_POLL_MS : IDLE_POLL_MS);
    };
    look();
    window.addEventListener(AI_JOBS_CHANGED, look);
    return () => {
      alive = false;
      if (timer) clearTimeout(timer);
      window.removeEventListener(AI_JOBS_CHANGED, look);
    };
  }, []);

  const summary = [running ? `${running} running` : '', waiting ? `${waiting} waiting` : '']
    .filter(Boolean)
    .join(' · ');

  if (active.length === 0) return null;
  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <button
          type="button"
          className="ai-work-chip"
          aria-label={`AI work: ${summary}`}
          data-testid="ai-work-chip"
        >
          <Sparkles className="size-3.5" aria-hidden="true" /> AI · {summary}
        </button>
      </PopoverTrigger>
      <PopoverContent id="ai-work-popover" align="end" className="ai-work-popover w-auto p-3">
        <div className="ai-work-head flex items-baseline gap-2 text-[0.82rem] mb-1.5">
          <strong>AI work</strong>
          <span className="text-muted-foreground">the model answers one thing at a time</span>
        </div>
        <ul className="ai-work-list">
          {active.map(j => {
            const path = jobPath(j);
            return (
              <li key={j.id}>
                <span
                  className={`ai-work-dot${j.status === 'RUNNING' ? ' is-running' : ''}`}
                  aria-hidden="true"
                />
                <div className="ai-work-what flex-1 min-w-0">
                  <div>
                    <strong>{KIND_LABEL[j.kind] ?? j.kind}</strong> · {j.subjectName ?? 'unnamed'}
                  </div>
                  <div className="text-muted-foreground text-sm">
                    {j.status === 'RUNNING'
                      ? `Running · ${shortDuration(runningFor(j, now))}${j.typicalMs ? ` · usually about ${shortDuration(j.typicalMs)}` : ''}`
                      : `Waiting · ${placeInLine(j.position)}`}
                    {j.trigger === 'UPLOAD' ? ' · asked at upload' : ''}
                  </div>
                </div>
                {path && (
                  <Link to={path} className="text-sm">
                    Open
                  </Link>
                )}
              </li>
            );
          })}
        </ul>
        <div className="ai-work-foot border-t border-t-(--tp-border) pt-1.5 text-muted-foreground text-sm">
          Cancel a waiting one from the page you asked on.
        </div>
      </PopoverContent>
    </Popover>
  );
}
