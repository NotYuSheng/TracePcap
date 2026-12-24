import { formatClock } from '@/utils/formatters/time';

import { EscapableOverlayTrigger } from '@components/common/EscapableOverlayTrigger';
import { Spinner } from '@components/common/Spinner/Spinner';
import { useState, useEffect, useRef, useCallback, useMemo } from 'react';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { NativeSelect } from '@/components/ui/native-select';
import { Dialog, DialogContent } from '@/components/ui/dialog';
import { PLAYBACK_SPEEDS, dotDurationMs, loadStepMs, saveStepMs } from './tracerPlayback';
import { usePermission } from '@/features/me/useMe';
import { Alert } from '@components/common/Alert';
import {
  tracerService,
  type TracerExplainResponse,
  type TracerStep,
  type TracerStepsResponse,
  type TracerPeer,
} from '@/features/tracer/tracerService';
import { aiJobsService } from '@/features/aiJobs/aiJobsService';
import { useAiJob } from '@/features/aiJobs/useAiJob';
import { AiJobStatus } from '@components/common/AiJobStatus/AiJobStatus';
import { InfoIcon, SparklesIcon, X } from 'lucide-react';
import { Icon } from '@components/common/Icon';

function AiExplanationInfoPopover() {
  const popover = (
    <div id="info-ai-explanation" style={{ maxWidth: '320px' }} className="popover-card">
      <div className="popover-card-title">AI Explanation — How it works</div>
      <div className="popover-card-body text-sm">
        <p className="mb-2">
          For each packet the LLM receives: direction, protocol, size, tshark's dissector info
          string, and up to 64 bytes of payload decoded as ASCII (where readable).
        </p>
        <p className="mb-2">
          <strong>Works well for:</strong> TCP handshakes, HTTP requests, DNS queries, TLS handshake
          phases — where the info field or payload is descriptive.
        </p>
        <p className="mb-0">
          <strong>Limited for:</strong> encrypted traffic (TLS data, RDP) where only size and
          direction are available — explanations will be generic.
        </p>
      </div>
    </div>
  );
  return (
    <EscapableOverlayTrigger trigger="click" placement="right" overlay={popover}>
      <Button
        variant="link"
        type="button"
        className="p-0 text-muted-foreground"
        style={{ lineHeight: 1, flexShrink: 0 }}
        aria-label="About AI Explanation"
      >
        <InfoIcon style={{ fontSize: '0.85rem' }} aria-hidden="true" />
      </Button>
    </EscapableOverlayTrigger>
  );
}

interface ConversationTracerModalProps {
  conversationId: string;
  onClose: () => void;
}

// ── SVG star-graph constants ───────────────────────────────────────────────

const SVG_W = 500;
const SVG_H = 380;
const CX = SVG_W / 2;
const CY = SVG_H / 2;
const PEER_R = 150; // radius of the peer ring
const NODE_R = 26; // node circle radius

// Node state colors
const COLOR_ACTIVE = '#0072c6'; // traced peer (blue)
const COLOR_RESPONDED = '#107c10'; // peer that replied (green)
const COLOR_SILENT = '#9aa0a6'; // peer that never replied (muted gray)

/** Legend swatch — defined at module scope to avoid recreating the component each render. */
function Swatch({ color, dashed, text }: { color: string; dashed?: boolean; text: string }) {
  return (
    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
      <svg width={16} height={10} aria-hidden="true">
        <circle
          cx={5}
          cy={5}
          r={4}
          fill="none"
          stroke={color}
          strokeWidth={1.5}
          strokeDasharray={dashed ? '2 2' : undefined}
          opacity={dashed ? 0.7 : 1}
        />
      </svg>
      {text}
    </span>
  );
}

function peerPos(index: number, total: number): { x: number; y: number } {
  // Start from top (−π/2) so single peer appears directly above center
  const angle = (2 * Math.PI * index) / total - Math.PI / 2;
  return {
    x: CX + PEER_R * Math.cos(angle),
    y: CY + PEER_R * Math.sin(angle),
  };
}

/** Shorten an IP for display inside the small node circle. */
function shortIp(ip: string): string {
  if (ip.length <= 15) return ip;
  // IPv6: show last two groups
  const parts = ip.split(':');
  return '…:' + parts.slice(-2).join(':');
}

// ── Main modal ────────────────────────────────────────────────────────────────

export const ConversationTracerModal = ({
  conversationId,
  onClose,
}: ConversationTracerModalProps) => {
  const [tracer, setTracer] = useState<TracerStepsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [peers, setPeers] = useState<TracerPeer[]>([]);

  const [currentStep, setCurrentStep] = useState(0);
  const [isPlaying, setIsPlaying] = useState(false);
  // How long each step shows during auto-play (#300); remembered per browser.
  const [stepMs, setStepMs] = useState(loadStepMs);
  const [explanations, setExplanations] = useState<Map<number, string>>(new Map());
  const [explainStarting, setExplainStarting] = useState(false);
  // Roles (#915): without Ask the AI the steps still play, just without the AI's explanations.
  const ai = usePermission('ASK_AI');
  const [explainError, setExplainError] = useState<string | null>(null);

  // Explanations are written in the background (one job at a time for the model); ones already
  // worked out come back at once. Closing the tracer doesn't lose them.
  const explainJob = useAiJob<TracerExplainResponse>(
    'TRACE_EXPLANATIONS',
    null,
    {
      onDone: data => {
        if (!data) return;
        if (data.error) {
          setExplainError(data.error);
          return;
        }
        const map = new Map<number, string>();
        data.explanations.forEach(e => map.set(e.stepIndex, e.explanation));
        setExplanations(map);
      },
      onFailed: job =>
        setExplainError(
          job.error?.message ||
            'AI explanation unavailable — could not reach the language model. Check your LLM configuration.'
        ),
    },
    conversationId
  );
  const startExplainJob = explainJob.start;
  const explainLoading = explainStarting || explainJob.active;

  const playInterval = useRef<ReturnType<typeof setInterval> | null>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const rafRef = useRef<number | null>(null);
  const rafStart = useRef<number | null>(null);
  const dotRef = useRef<SVGCircleElement | null>(null);
  const dotEdgeRef = useRef<{
    fx: number;
    fy: number;
    tx: number;
    ty: number;
    color: string;
  } | null>(null);

  // Fetch tracer steps
  useEffect(() => {
    setLoading(true);
    tracerService
      .getSteps(conversationId)
      .then(data => {
        setTracer(data);
        setCurrentStep(0);
      })
      .catch(e => setError(e instanceof Error ? e.message : 'Failed to load steps'))
      .finally(() => setLoading(false));
  }, [conversationId]);

  // Fetch the host's peers with response status → build peer ring
  useEffect(() => {
    if (!tracer) return;
    let cancelled = false;
    const fallback = [
      {
        ip: tracer.dstIp,
        conversationId,
        protocol: tracer.protocol,
        packetCount: 0,
        responded: false,
      },
    ];
    tracerService
      .getPeers(conversationId)
      .then(result => {
        if (cancelled) return;
        // Keep the ring readable: always include the traced peer, then fill up to 12.
        const traced = result.peers.filter(p => p.ip === tracer.dstIp);
        const others = result.peers.filter(p => p.ip !== tracer.dstIp);
        const ordered = [...traced, ...others].slice(0, 12);
        setPeers(ordered.length > 0 ? ordered : fallback);
      })
      .catch(() => {
        if (cancelled) return;
        setPeers(fallback);
      });
    return () => {
      cancelled = true;
    };
  }, [tracer, conversationId]);

  // Ask for the explanations once the steps are in
  const hasSteps = !!tracer && tracer.steps.length > 0;
  useEffect(() => {
    if (!hasSteps) return;
    if (!ai.allowed) {
      setExplainError(
        ai.reason
          ? `No AI explanations: ${ai.reason}`
          : "Your roles don't include asking the AI, so the steps have no explanations."
      );
      return;
    }
    let alive = true;
    const run = async () => {
      setExplainStarting(true);
      setExplainError(null);
      try {
        await startExplainJob(() => aiJobsService.startExplanations(conversationId));
      } catch (err) {
        const backendError = (err as { response?: { data?: { message?: string } } })?.response?.data
          ?.message;
        if (alive)
          setExplainError(
            backendError ||
              'AI explanation unavailable — could not reach the language model. Check your LLM configuration.'
          );
      } finally {
        if (alive) setExplainStarting(false);
      }
    };
    run();
    return () => {
      alive = false;
    };
  }, [hasSteps, conversationId, startExplainJob, ai.allowed, ai.reason]);

  // Auto-play
  useEffect(() => {
    if (!isPlaying || !tracer) return;
    const last = tracer.steps.length - 1;
    playInterval.current = setInterval(
      () => setCurrentStep(prev => Math.min(prev + 1, last)),
      stepMs
    );
    return () => {
      if (playInterval.current) clearInterval(playInterval.current);
    };
  }, [isPlaying, tracer, stepMs]);

  // Auto-play stops on the last step (decided here, not inside the step updater, which StrictMode runs twice).
  useEffect(() => {
    if (isPlaying && tracer && currentStep >= tracer.steps.length - 1) setIsPlaying(false);
  }, [isPlaying, tracer, currentStep]);

  // The travelling dot (#300). Its position is written straight onto the SVG circle each frame, not
  // kept in state, so playback doesn't re-render the modal sixty times a second. A crossing starts
  // on each step; while auto-playing it repeats until the step advances (unless the viewer prefers
  // reduced motion); pausing lets the current crossing finish rather than snapping back.
  const playingRef = useRef(isPlaying);
  const stepMsRef = useRef(stepMs);
  useEffect(() => {
    playingRef.current = isPlaying;
    stepMsRef.current = stepMs;
  }, [isPlaying, stepMs]);
  const reducedMotion = useMemo(
    () =>
      typeof window !== 'undefined' &&
      !!window.matchMedia?.('(prefers-reduced-motion: reduce)').matches,
    []
  );
  const startCrossing = useCallback(() => {
    if (rafRef.current) cancelAnimationFrame(rafRef.current);
    rafStart.current = null;
    const tick = (ts: number) => {
      if (rafStart.current === null) rafStart.current = ts;
      const playing = playingRef.current;
      // Stepping by hand keeps the original 500 ms crossing; auto-play fits it inside a step.
      const duration = playing ? dotDurationMs(stepMsRef.current) : 500;
      const t = Math.min((ts - rafStart.current) / duration, 1);
      const edge = dotEdgeRef.current;
      const circle = dotRef.current;
      if (edge && circle) {
        circle.setAttribute('cx', String(edge.fx + (edge.tx - edge.fx) * t));
        circle.setAttribute('cy', String(edge.fy + (edge.ty - edge.fy) * t));
      }
      if (t < 1) {
        rafRef.current = requestAnimationFrame(tick);
      } else if (playing && !reducedMotion) {
        rafStart.current = null;
        rafRef.current = requestAnimationFrame(tick);
      } else {
        rafRef.current = null;
      }
    };
    rafRef.current = requestAnimationFrame(tick);
  }, [reducedMotion]);
  useEffect(() => {
    startCrossing();
    return () => {
      if (rafRef.current) cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    };
  }, [currentStep, startCrossing]);
  // Pressing Play after the dot has landed starts the loop; mid-crossing, the tick picks it up.
  useEffect(() => {
    if (isPlaying && rafRef.current === null) startCrossing();
  }, [isPlaying, startCrossing]);

  // Scroll current step into view
  useEffect(() => {
    const el = listRef.current?.querySelector(`[data-step="${currentStep}"]`);
    el?.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
  }, [currentStep]);

  const goTo = useCallback((step: number) => {
    setCurrentStep(step);
    setIsPlaying(false);
  }, []);

  const prev = useCallback(() => goTo(Math.max(0, currentStep - 1)), [currentStep, goTo]);
  const next = useCallback(() => {
    if (tracer) goTo(Math.min(tracer.steps.length - 1, currentStep + 1));
  }, [currentStep, tracer, goTo]);

  const togglePlay = useCallback(() => setIsPlaying(p => !p), []);

  // Step navigation
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      // Arrow keys in the speed select (or any form field) are that field's, not step navigation.
      const t = e.target as HTMLElement | null;
      if (t && (t.tagName === 'SELECT' || t.tagName === 'INPUT' || t.tagName === 'TEXTAREA'))
        return;
      if (e.key === 'ArrowRight') {
        e.stopPropagation();
        next();
      }
      if (e.key === 'ArrowLeft') {
        e.stopPropagation();
        prev();
      }
    };
    document.addEventListener('keydown', onKey, true);
    return () => document.removeEventListener('keydown', onKey, true);
  }, [next, prev]);

  const step: TracerStep | undefined = tracer?.steps[currentStep];

  const title = tracer
    ? `${tracer.srcIp}${tracer.srcPort ? `:${tracer.srcPort}` : ''} → ${tracer.dstIp}${tracer.dstPort ? `:${tracer.dstPort}` : ''}`
    : 'Loading…';

  // Compute dot position for the current step
  const activePeerIp = tracer?.dstIp ?? null;
  const activePeerIdx = peers.findIndex(p => p.ip === activePeerIp);
  const dotEdge = useMemo(() => {
    if (!step || activePeerIdx < 0) return null;
    const pos = peerPos(activePeerIdx, peers.length);
    const [fx, fy, tx, ty] =
      step.direction === 'CLIENT' ? [CX, CY, pos.x, pos.y] : [pos.x, pos.y, CX, CY];
    return { fx, fy, tx, ty, color: step.direction === 'CLIENT' ? '#0072c6' : '#107c10' };
  }, [step, activePeerIdx, peers.length]);
  dotEdgeRef.current = dotEdge;

  return (
    <Dialog
      open
      onOpenChange={open => {
        if (!open) onClose();
      }}
    >
      <DialogContent className="sm:max-w-3xl" aria-describedby={undefined} showCloseButton={false}>
        <div
          style={{
            display: 'flex',
            flexDirection: 'column',
            maxHeight: '85vh',
            overflow: 'hidden',
          }}
        >
          {/* Header */}
          <div
            style={{
              padding: '12px 16px',
              borderBottom: '1px solid var(--tp-border)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
            }}
          >
            <div>
              <div className="font-semibold" style={{ fontSize: 14 }}>
                Conversation Tracer
              </div>
              <div style={{ fontSize: 11, color: 'var(--tp-text-muted)', fontFamily: 'monospace' }}>
                {title}
              </div>
              {tracer?.protocol && (
                <Badge variant="secondary" className="ml-0 mt-1" style={{ fontSize: 10 }}>
                  {tracer.protocol}
                  {tracer.appName ? ` / ${tracer.appName}` : ''}
                </Badge>
              )}
            </div>
            <button
              type="button"
              aria-label="Close"
              className="inline-flex size-8 shrink-0 items-center justify-center rounded-md text-muted-foreground hover:bg-accent hover:text-foreground"
              onClick={onClose}
            >
              <X className="size-4" aria-hidden="true" />
            </button>
          </div>

          {loading && (
            <div className="flex items-center justify-center p-12">
              <Spinner animation="border" className="text-primary mr-2" />
              <span>Loading packets…</span>
            </div>
          )}

          {error && (
            <Alert variant="danger" className="m-4">
              {error}
            </Alert>
          )}

          {!loading && !error && tracer && (
            <>
              {/* Star-graph visualization */}
              <div style={{ padding: '8px 16px 10px', borderBottom: '1px solid var(--tp-border)' }}>
                <svg
                  viewBox={`0 0 ${SVG_W} ${SVG_H}`}
                  style={{ width: '100%', height: 'auto', maxHeight: 260, display: 'block' }}
                >
                  {/* Edges */}
                  {peers.map((peer, i) => {
                    const pos = peerPos(i, peers.length);
                    const isActive = peer.ip === activePeerIp;
                    const color = isActive
                      ? COLOR_ACTIVE
                      : peer.responded
                        ? COLOR_RESPONDED
                        : COLOR_SILENT;
                    // Silent peers: dashed + dimmed; responded/active: solid edge.
                    return (
                      <line
                        key={peer.ip}
                        x1={CX}
                        y1={CY}
                        x2={pos.x}
                        y2={pos.y}
                        stroke={color}
                        strokeWidth={isActive ? 2.5 : 1.5}
                        strokeDasharray={peer.responded || isActive ? undefined : '5 4'}
                        opacity={peer.responded || isActive ? 1 : 0.5}
                      />
                    );
                  })}

                  {/* Animated dot */}
                  {dotEdge && (
                    <circle
                      ref={dotRef}
                      cx={dotEdge.fx}
                      cy={dotEdge.fy}
                      r={7}
                      fill={dotEdge.color}
                      stroke="#fff"
                      strokeWidth={2}
                    />
                  )}

                  {/* Center node (srcIp / host) */}
                  <circle
                    cx={CX}
                    cy={CY}
                    r={NODE_R}
                    fill="var(--tp-bg-subtle)"
                    stroke="#0072c6"
                    strokeWidth={2}
                  />
                  <text
                    x={CX}
                    y={CY + 4}
                    textAnchor="middle"
                    dominantBaseline="middle"
                    fontSize={8}
                    fontFamily="monospace"
                    fill="var(--tp-text)"
                  >
                    {shortIp(tracer.srcIp)}
                  </text>
                  <text
                    x={CX}
                    y={CY + NODE_R + 13}
                    textAnchor="middle"
                    fontSize={10}
                    fill="var(--tp-text-muted)"
                  >
                    Host
                  </text>

                  {/* Peer nodes */}
                  {peers.map((peer, i) => {
                    const pos = peerPos(i, peers.length);
                    const isActive = peer.ip === activePeerIp;
                    const silent = !peer.responded && !isActive;
                    const color = isActive
                      ? COLOR_ACTIVE
                      : peer.responded
                        ? COLOR_RESPONDED
                        : COLOR_SILENT;
                    const label = isActive
                      ? 'Traced'
                      : peer.responded
                        ? 'Responded'
                        : 'No response';
                    // Place label above or below based on y position
                    const labelY = pos.y < CY ? pos.y - NODE_R - 6 : pos.y + NODE_R + 13;
                    return (
                      <g key={peer.ip} opacity={silent ? 0.55 : 1}>
                        <circle
                          cx={pos.x}
                          cy={pos.y}
                          r={NODE_R}
                          fill={isActive ? 'var(--tp-surface-hover)' : 'var(--tp-bg-subtle)'}
                          stroke={color}
                          strokeWidth={isActive ? 2 : 1.5}
                          strokeDasharray={silent ? '4 3' : undefined}
                        />
                        <text
                          x={pos.x}
                          y={pos.y + 4}
                          textAnchor="middle"
                          dominantBaseline="middle"
                          fontSize={8}
                          fontFamily="monospace"
                          fill="var(--tp-text)"
                        >
                          {shortIp(peer.ip)}
                        </text>
                        <text
                          x={pos.x}
                          y={labelY}
                          textAnchor="middle"
                          fontSize={10}
                          fill={color}
                          fontWeight={isActive ? 600 : 400}
                        >
                          {label}
                        </text>
                      </g>
                    );
                  })}
                </svg>

                {/* Legend + scan summary — only meaningful when probing multiple peers */}
                {peers.length > 1 &&
                  (() => {
                    // Counts exclude the traced peer, which is shown as its own state.
                    const nonTraced = peers.filter(p => p.ip !== activePeerIp);
                    const respondedCount = nonTraced.filter(p => p.responded).length;
                    const silentCount = nonTraced.length - respondedCount;
                    return (
                      <div
                        style={{
                          display: 'flex',
                          flexWrap: 'wrap',
                          alignItems: 'center',
                          justifyContent: 'center',
                          gap: 12,
                          fontSize: 10,
                          color: 'var(--tp-text-muted)',
                          marginBottom: 4,
                        }}
                      >
                        <Swatch color={COLOR_RESPONDED} text={`Responded (${respondedCount})`} />
                        <Swatch color={COLOR_SILENT} dashed text={`No response (${silentCount})`} />
                        <Swatch color={COLOR_ACTIVE} text="Traced" />
                      </div>
                    );
                  })()}

                {/* Step info */}
                {step?.info && (
                  <div
                    style={{
                      fontSize: 10,
                      color: 'var(--tp-text-muted)',
                      textAlign: 'center',
                      marginBottom: 6,
                      fontStyle: 'italic',
                    }}
                  >
                    {step.direction === 'CLIENT' ? '→' : '←'} {step.protocol} · {step.size}B{' — '}
                    {step.info.length > 100 ? step.info.slice(0, 100) + '…' : step.info}
                  </div>
                )}

                {/* LLM explanation */}
                <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                  <AiExplanationInfoPopover />
                  <div
                    style={{
                      flex: 1,
                      minHeight: 44,
                      background: 'var(--tp-bg-subtle)',
                      borderRadius: 6,
                      padding: '6px 12px',
                      fontSize: 12,
                      color: 'var(--tp-text)',
                      display: 'flex',
                      alignItems: 'center',
                      gap: 8,
                    }}
                  >
                    <SparklesIcon
                      style={{ color: 'var(--muted-foreground)', flexShrink: 0 }}
                      aria-hidden="true"
                    />
                    {explainLoading ? (
                      explainJob.active && explainJob.job ? (
                        <AiJobStatus
                          compact
                          job={explainJob.job}
                          doing="Explaining each packet"
                          whenDone="They fill in here when they're ready."
                          onCancel={() => {
                            explainJob.cancel().catch(() => {});
                          }}
                        />
                      ) : (
                        <span className="text-muted-foreground">Generating AI explanation…</span>
                      )
                    ) : explainError ? (
                      <span style={{ color: 'var(--destructive)' }}>{explainError}</span>
                    ) : explanations.has(currentStep) ? (
                      <span>{explanations.get(currentStep)}</span>
                    ) : (
                      <span className="text-muted-foreground">
                        No explanation available for this packet.
                      </span>
                    )}
                  </div>
                </div>
              </div>

              {/* Navigation */}
              <div
                style={{
                  padding: '10px 16px',
                  borderBottom: '1px solid var(--tp-border)',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  gap: 12,
                }}
              >
                <Button variant="outline" size="sm" onClick={prev} disabled={currentStep === 0}>
                  ‹ Prev
                </Button>
                <span
                  style={{
                    fontSize: 12,
                    color: 'var(--tp-text-muted)',
                    minWidth: 90,
                    textAlign: 'center',
                  }}
                >
                  Step {currentStep + 1} / {tracer.steps.length}
                </span>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={next}
                  disabled={currentStep >= tracer.steps.length - 1}
                >
                  Next ›
                </Button>
                <Button
                  size="sm"
                  variant={isPlaying ? 'default' : 'outline'}
                  onClick={togglePlay}
                  disabled={currentStep >= tracer.steps.length - 1}
                  aria-label={isPlaying ? 'Pause' : 'Auto-play'}
                >
                  <Icon name={isPlaying ? 'bi-pause-fill' : 'bi-play-fill'} aria-hidden="true" />
                </Button>
                <NativeSelect
                  size="sm"
                  aria-label="Auto-play speed"
                  value={stepMs}
                  onChange={e => {
                    const ms = Number(e.target.value);
                    setStepMs(ms);
                    saveStepMs(ms);
                  }}
                  style={{ width: 'auto' }}
                >
                  {PLAYBACK_SPEEDS.map(s => (
                    <option key={s.ms} value={s.ms}>
                      {s.label}
                    </option>
                  ))}
                </NativeSelect>
              </div>

              {/* Packet list */}
              <div ref={listRef} style={{ overflowY: 'auto', flex: 1, maxHeight: 200 }}>
                <table
                  className="data-table data-table-sm data-table-hover mb-0"
                  style={{ fontSize: 11 }}
                >
                  <thead className="sticky top-0 z-[1] bg-muted">
                    <tr>
                      <th>#</th>
                      <th>Dir</th>
                      <th>Protocol</th>
                      <th>Size</th>
                      <th>Timestamp</th>
                      <th>Info</th>
                    </tr>
                  </thead>
                  <tbody>
                    {tracer.steps.map(s => (
                      <tr
                        key={s.stepIndex}
                        data-step={s.stepIndex}
                        onClick={() => goTo(s.stepIndex)}
                        style={{ cursor: 'pointer' }}
                        className={s.stepIndex === currentStep ? 'bg-primary/10' : ''}
                      >
                        <td className="text-muted-foreground">{s.stepIndex + 1}</td>
                        <td>
                          <span
                            style={{
                              color: s.direction === 'CLIENT' ? '#0072c6' : '#107c10',
                              fontWeight: 600,
                            }}
                          >
                            {s.direction === 'CLIENT' ? '→' : '←'}
                          </span>
                        </td>
                        <td>{s.protocol}</td>
                        <td>{s.size}B</td>
                        <td style={{ fontFamily: 'monospace', fontSize: 10 }}>
                          {s.timestamp ? formatClock(s.timestamp, { ms: true }) : '—'}
                        </td>
                        <td
                          style={{
                            maxWidth: 200,
                            overflow: 'hidden',
                            textOverflow: 'ellipsis',
                            whiteSpace: 'nowrap',
                          }}
                          title={s.info ?? ''}
                        >
                          {s.info ?? '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
};
