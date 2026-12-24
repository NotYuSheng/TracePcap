import { Spinner } from '@components/common/Spinner/Spinner';
import { useState, useEffect, useRef, useCallback } from 'react';
import { Button, buttonVariants } from '@/components/ui/button';
import { Badge, badgeVariants } from '@/components/ui/badge';
import { Card, CardContent } from '@/components/ui/card';
import { Alert } from '@components/common/Alert';
import './SessionTab.css';
import { conversationService } from '@/features/conversation/services/conversationService';
import type {
  SessionData,
  SessionChunk,
  HttpExchange,
  StunMessage,
  MediaInfo,
} from '@/features/conversation/services/conversationService';
import { formatBytes } from '@/utils/formatters';
import { cn } from '@/lib/utils';
import { LockIcon, RotateCwIcon } from 'lucide-react';

interface SessionTabProps {
  conversationId: string;
  protocol: string;
}

// Wireshark colour palette
const CLIENT_COLOR = '#c0392b'; // red  — sent by client
const SERVER_COLOR = '#1a5276'; // blue — sent by server

// ─── Interleaved stream pane (Wireshark-style) ───────────────────────────────

function InterleavedStream({ chunks }: { chunks: SessionChunk[] }) {
  if (chunks.length === 0) {
    return (
      <p className="session-empty my-2 mx-0 text-[0.8rem] text-(--tp-text-muted)">
        No payload in this stream.
      </p>
    );
  }

  return (
    <div>
      {/* Legend */}
      <div className="flex gap-4 mb-2" style={{ fontSize: '0.75rem' }}>
        <span>
          <span
            style={{
              display: 'inline-block',
              width: 10,
              height: 10,
              borderRadius: 2,
              backgroundColor: CLIENT_COLOR,
              marginRight: 4,
            }}
          />
          Client
        </span>
        <span>
          <span
            style={{
              display: 'inline-block',
              width: 10,
              height: 10,
              borderRadius: 2,
              backgroundColor: SERVER_COLOR,
              marginRight: 4,
            }}
          />
          Server
        </span>
      </div>

      {/* Single scrollable pane */}
      <div
        className="tp-stream-pane"
        style={{
          maxHeight: '550px',
          overflowY: 'auto',
          border: '1px solid var(--border)',
          borderRadius: '4px',
          backgroundColor: '#fdfdfd',
        }}
      >
        <pre
          style={{
            margin: 0,
            padding: '0.5rem',
            fontSize: '0.75rem',
            fontFamily: 'monospace',
            whiteSpace: 'pre-wrap',
            wordBreak: 'break-all',
            lineHeight: 1.5,
          }}
        >
          {chunks.map((chunk, i) => (
            <ChunkSpan key={i} chunk={chunk} />
          ))}
        </pre>
      </div>
    </div>
  );
}

function ChunkSpan({ chunk }: { chunk: SessionChunk }) {
  const isClient = chunk.direction === 'CLIENT';
  const color = isClient ? CLIENT_COLOR : SERVER_COLOR;

  return <span style={{ color }}>{chunk.text}</span>;
}

// ─── HTTP exchange ────────────────────────────────────────────────────────────

function HttpMessageBlock({
  message,
  label,
  color,
}: {
  message: NonNullable<HttpExchange['request']>;
  label: string;
  color: string;
}) {
  const [showHeaders, setShowHeaders] = useState(false);
  const [showBody, setShowBody] = useState(true);

  const headerEntries = Object.entries(message.headers ?? {});

  return (
    <div
      style={{
        border: `1px solid ${color}`,
        borderRadius: '6px',
        marginBottom: '0.5rem',
        overflow: 'hidden',
      }}
    >
      <div
        style={{
          backgroundColor: color,
          color: '#fff',
          padding: '0.4rem 0.75rem',
          display: 'flex',
          alignItems: 'center',
          gap: '0.5rem',
        }}
      >
        <span className="font-semibold" style={{ fontSize: '0.8rem' }}>
          {label}
        </span>
        <code style={{ fontSize: '0.8rem', color: '#fff', flex: 1 }}>{message.firstLine}</code>
        {message.bodyDecompressed && (
          <Badge variant="light" style={{ fontSize: '0.65rem' }}>
            {message.bodyEncoding ?? 'compressed'} decoded
            {message.bodyCompressedLength > 0 &&
              ` (${formatBytes(message.bodyCompressedLength)} → ${formatBytes(message.bodyLength)})`}
          </Badge>
        )}
      </div>

      <div style={{ padding: '0.5rem 0.75rem' }}>
        {headerEntries.length > 0 && (
          <div className="mb-2">
            <Button
              variant="link"
              size="sm"
              className="p-0 text-muted-foreground"
              onClick={() => setShowHeaders(h => !h)}
              style={{ fontSize: '0.75rem', textDecoration: 'none' }}
            >
              {showHeaders ? '▾' : '▸'} Headers ({headerEntries.length})
            </Button>
            {showHeaders && (
              <table
                className="data-table data-table-sm data-table-borderless mb-0 mt-1"
                style={{ fontSize: '0.75rem' }}
              >
                <tbody>
                  {headerEntries.map(([k, v]) => (
                    <tr key={k}>
                      <td
                        className="font-semibold text-muted-foreground pr-2"
                        style={{ whiteSpace: 'nowrap', width: '1%' }}
                      >
                        {k}:
                      </td>
                      <td style={{ wordBreak: 'break-all' }}>{v}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}

        {message.bodyLength > 0 && (
          <div>
            <Button
              variant="link"
              size="sm"
              className="p-0 text-muted-foreground"
              onClick={() => setShowBody(b => !b)}
              style={{ fontSize: '0.75rem', textDecoration: 'none' }}
            >
              {showBody ? '▾' : '▸'} Body ({formatBytes(message.bodyLength)}
              {message.bodyTruncated ? ', truncated' : ''})
            </Button>
            {showBody && (
              <pre
                className="tp-stream-pane"
                style={{
                  fontSize: '0.72rem',
                  borderRadius: '4px',
                  padding: '0.5rem',
                  maxHeight: '300px',
                  overflowY: 'auto',
                  whiteSpace: 'pre-wrap',
                  wordBreak: 'break-all',
                  margin: '0.25rem 0 0',
                }}
              >
                {message.bodyBinary
                  ? `[Binary data — ${formatBytes(message.bodyLength)}]`
                  : (message.body ?? '')}
              </pre>
            )}
          </div>
        )}

        {message.bodyLength === 0 && <small className="text-muted-foreground">No body</small>}
      </div>
    </div>
  );
}

function HttpExchangeBlock({ exchange, index }: { exchange: HttpExchange; index: number }) {
  const [collapsed, setCollapsed] = useState(false);

  return (
    <div className="mb-4">
      <Button
        variant="link"
        size="sm"
        className="p-0 text-muted-foreground mb-2"
        onClick={() => setCollapsed(c => !c)}
        style={{ fontSize: '0.8rem', textDecoration: 'none' }}
      >
        {collapsed ? '▸' : '▾'} Exchange #{index + 1}
        {exchange.request && (
          <code className="ml-2" style={{ fontSize: '0.78rem' }}>
            {exchange.request.firstLine.split(' ').slice(0, 2).join(' ')}
          </code>
        )}
      </Button>
      {!collapsed && (
        <div style={{ paddingLeft: '0.5rem' }}>
          {exchange.request && (
            <HttpMessageBlock message={exchange.request} label="REQUEST" color={CLIENT_COLOR} />
          )}
          {exchange.response && (
            <HttpMessageBlock message={exchange.response} label="RESPONSE" color={SERVER_COLOR} />
          )}
        </div>
      )}
    </div>
  );
}

// ─── STUN message view ────────────────────────────────────────────────────────

function StunMessageBlock({ msg, index }: { msg: StunMessage; index: number }) {
  const [collapsed, setCollapsed] = useState(false);
  const isClient = msg.direction === 'CLIENT';
  const color = isClient ? CLIENT_COLOR : SERVER_COLOR;
  const attrEntries = Object.entries(msg.attributes ?? {});

  return (
    <div className="mb-2">
      <Button
        variant="link"
        size="sm"
        className="p-0 text-muted-foreground mb-1"
        onClick={() => setCollapsed(c => !c)}
        style={{ fontSize: '0.8rem', textDecoration: 'none' }}
      >
        {collapsed ? '▸' : '▾'} #{index + 1}
        <span
          className={cn(badgeVariants({ variant: 'secondary' }), 'ml-2')}
          style={{ backgroundColor: color, color: '#fff', fontSize: '0.65rem' }}
        >
          {msg.direction}
        </span>
        <code className="ml-2" style={{ fontSize: '0.78rem' }}>
          {msg.messageType}
        </code>
      </Button>
      {!collapsed && (
        <div
          style={{
            border: `1px solid ${color}`,
            borderRadius: '6px',
            overflow: 'hidden',
            marginLeft: '0.5rem',
          }}
        >
          <div
            style={{
              backgroundColor: color,
              color: '#fff',
              padding: '0.35rem 0.75rem',
              fontSize: '0.8rem',
              display: 'flex',
              gap: '1rem',
              flexWrap: 'wrap',
            }}
          >
            <span className="font-semibold">{msg.messageType}</span>
            <span style={{ opacity: 0.85, fontFamily: 'monospace', fontSize: '0.72rem' }}>
              tx: {msg.transactionId}
            </span>
          </div>
          {attrEntries.length > 0 && (
            <table
              className="data-table data-table-sm data-table-borderless mb-0"
              style={{ fontSize: '0.75rem' }}
            >
              <tbody>
                {attrEntries.map(([k, v]) => (
                  <tr key={k}>
                    <td
                      className="font-semibold text-muted-foreground pr-2"
                      style={{ whiteSpace: 'nowrap', width: '1%', paddingLeft: '0.75rem' }}
                    >
                      {k}
                    </td>
                    <td style={{ wordBreak: 'break-all', paddingRight: '0.75rem' }}>{v}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {attrEntries.length === 0 && (
            <div style={{ padding: '0.4rem 0.75rem' }}>
              <small className="text-muted-foreground">No attributes</small>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function StunMessagesView({ messages }: { messages: StunMessage[] }) {
  if (messages.length === 0) {
    return (
      <p className="session-empty my-2 mx-0 text-[0.8rem] text-(--tp-text-muted)">
        No STUN messages decoded.
      </p>
    );
  }
  return (
    <div>
      {messages.map((msg, i) => (
        <StunMessageBlock key={i} msg={msg} index={i} />
      ))}
    </div>
  );
}

// ─── Media info panel ─────────────────────────────────────────────────────────

function MediaInfoPanel({ info }: { info: MediaInfo }) {
  const rows: Array<[string, string]> = [];
  if (info.containerFormat) rows.push(['Container', info.containerFormat]);
  if (info.codec) rows.push(['Codec', info.codec]);
  if (info.width != null && info.height != null)
    rows.push(['Dimensions', `${info.width} × ${info.height}`]);
  if (info.sampleRate != null) rows.push(['Sample rate', `${info.sampleRate.toLocaleString()} Hz`]);
  if (info.streamCount != null) rows.push(['SSRC streams', String(info.streamCount)]);

  return (
    <Card className="mb-4" style={{ fontSize: '0.85rem' }}>
      <CardContent className="p-4">
        <div className="font-semibold mb-2">
          {info.mediaType} stream detected — {info.containerFormat}
        </div>
        {rows.length > 0 && (
          <table
            className="data-table data-table-sm data-table-borderless mb-0"
            style={{ fontSize: '0.8rem' }}
          >
            <tbody>
              {rows.map(([k, v]) => (
                <tr key={k}>
                  <td
                    className="text-muted-foreground pr-4"
                    style={{ whiteSpace: 'nowrap', width: '1%' }}
                  >
                    {k}
                  </td>
                  <td>{v}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </CardContent>
    </Card>
  );
}

// ─── Main component ───────────────────────────────────────────────────────────

export function SessionTab({ conversationId }: SessionTabProps) {
  const [session, setSession] = useState<SessionData | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [activeView, setActiveView] = useState<'parsed' | 'stun' | 'raw'>('parsed');
  const latestRequestRef = useRef(0);

  const handleReconstruct = useCallback(async () => {
    const requestId = ++latestRequestRef.current;
    setLoading(true);
    setError(null);
    try {
      const data = await conversationService.reconstructSession(conversationId);
      if (requestId !== latestRequestRef.current) return;
      setSession(data);
      if (data.httpExchanges && data.httpExchanges.length > 0) {
        setActiveView('parsed');
      } else if (data.stunMessages && data.stunMessages.length > 0) {
        setActiveView('stun');
      } else {
        setActiveView('raw');
      }
    } catch (e: unknown) {
      if (requestId !== latestRequestRef.current) return;
      setError(e instanceof Error ? e.message : 'Request failed');
    } finally {
      if (requestId === latestRequestRef.current) setLoading(false);
    }
  }, [conversationId]);

  useEffect(() => {
    setSession(null);
    setError(null);
    handleReconstruct();
  }, [conversationId, handleReconstruct]);

  if (loading) {
    return (
      <div className="text-center py-12">
        <Spinner animation="border" className="text-primary" role="status" />
        <p className="text-muted-foreground mt-4">Reconstructing session…</p>
      </div>
    );
  }

  if (error) {
    return (
      <div className="text-center py-6">
        <p className="text-destructive mb-4">{error}</p>
        <Button variant="outline" size="sm" onClick={handleReconstruct}>
          Retry
        </Button>
      </div>
    );
  }

  if (!session) return null;

  if (session.errorMessage) {
    return (
      <div className="py-6">
        <Alert variant="warning" className="mb-4">
          {session.errorMessage}
        </Alert>
        <Button variant="outline" size="sm" onClick={handleReconstruct}>
          Retry
        </Button>
      </div>
    );
  }

  // ── Session display ────────────────────────────────────────────────────────

  const hasHttp = session.httpExchanges && session.httpExchanges.length > 0;
  const hasStun = session.stunMessages && session.stunMessages.length > 0;
  const hasMedia = session.mediaInfo != null;
  const isTls = session.detectedProtocol === 'TLS';

  return (
    <div className="session-tab">
      {/* Toolbar */}
      <div className="session-toolbar">
        <div className="flex items-center gap-2">
          {session.detectedProtocol && (
            <span className="session-tag">{session.detectedProtocol}</span>
          )}
          {hasMedia && <span className="session-tag">{session.mediaInfo!.containerFormat}</span>}
          <span className="session-bytes text-[0.8rem] text-(--tp-text-muted)">
            ↑ {formatBytes(session.totalClientBytes)} from the client · ↓{' '}
            {formatBytes(session.totalServerBytes)} from the server
          </span>
          {session.truncated && (
            <span className="session-tag session-tag-warn">Truncated at 1 MB</span>
          )}
        </div>

        {(hasHttp || hasStun) && (
          <div role="group" className="inline-flex items-center gap-1">
            {hasHttp && (
              <Button
                variant={activeView === 'parsed' ? 'secondary' : 'outline'}
                onClick={() => setActiveView('parsed')}
              >
                Parsed HTTP
              </Button>
            )}
            {hasStun && (
              <Button
                variant={activeView === 'stun' ? 'secondary' : 'outline'}
                onClick={() => setActiveView('stun')}
              >
                STUN Messages
              </Button>
            )}
            <Button
              variant={activeView === 'raw' ? 'secondary' : 'outline'}
              onClick={() => setActiveView('raw')}
            >
              Raw Stream
            </Button>
          </div>
        )}

        <button
          type="button"
          className={cn(
            buttonVariants({ variant: 'link', size: 'sm' }),
            'p-0 ml-auto session-refresh text-[0.8rem]'
          )}
          onClick={handleReconstruct}
        >
          <RotateCwIcon aria-hidden="true" className="mr-1" />
          Rebuild the session
        </button>
      </div>

      {isTls && (
        <p className="session-note">
          <LockIcon aria-hidden="true" className="mr-1" />
          Encrypted with TLS: the payload can't be read without the private key.
        </p>
      )}

      {session.truncated && (
        <p className="session-note session-note-warn">
          The session is over 1 MB: only the first 1 MB is shown.
        </p>
      )}

      {/* Media metadata panel */}
      {hasMedia && <MediaInfoPanel info={session.mediaInfo!} />}

      {/* Parsed HTTP view */}
      {hasHttp && activeView === 'parsed' && (
        <div>
          {session.httpExchanges!.map((ex, i) => (
            <HttpExchangeBlock key={i} exchange={ex} index={i} />
          ))}
        </div>
      )}

      {/* Decoded STUN messages */}
      {hasStun && activeView === 'stun' && <StunMessagesView messages={session.stunMessages!} />}

      {/* Interleaved raw stream (Wireshark-style) */}
      {activeView === 'raw' && <InterleavedStream chunks={session.chunks} />}
    </div>
  );
}
