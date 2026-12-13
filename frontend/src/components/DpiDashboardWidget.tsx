import React, { useEffect, useMemo, useState } from 'react';
import dpiService, { DpiEvent, FunctionCodeStat } from '../services/dpiService';
import DpiEventModal, { DpiModalScope } from './DpiEventModal';

/**
 * Compact Dashboard widget summarising Deep-Packet-Inspection activity:
 * function-code distribution, write/exception counters and the last few
 * suspicious PDUs. Click-through opens the {@link DpiEventModal}.
 *
 * Scope: when {@link Props.pcapSessionId} is supplied the widget shows ONLY
 * that uploaded capture's PDUs (the Dashboard analyses one pcap at a time, so
 * the DPI tab must match the capture - not the whole platform's live stream).
 * Without it the widget falls back to the global recent stream.
 *
 * This is a drop-in card for the Dashboard DPI tab: the surrounding Panel owns
 * the title and the card chrome, so the widget renders its body only (no inner
 * heading, no white card) and styles for the always-dark theme.
 */
interface Props {
  /** Number of recent events to summarise. Defaults to 50. */
  recentLimit?: number;
  /** Scope to a single uploaded capture (pcap import job id). */
  pcapSessionId?: string | null;
  /** Extra class names so the Dashboard can tune padding / grid span. */
  className?: string;
}

const DpiDashboardWidget: React.FC<Props> = ({ recentLimit = 50, pcapSessionId = null, className = '' }) => {
  const [events, setEvents] = useState<DpiEvent[]>([]);
  const [stats, setStats] = useState<FunctionCodeStat[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [modalScope, setModalScope] = useState<DpiModalScope | null>(null);

  const sessionId = pcapSessionId || undefined;

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    Promise.all([
      dpiService
        .search({ size: recentLimit, pcapSessionId: sessionId })
        .then((p) => p.content)
        .catch(() => [] as DpiEvent[]),
      dpiService.functionStats({ pcapSessionId: sessionId }).catch(() => [] as FunctionCodeStat[]),
    ])
      .then(([ev, st]) => {
        if (cancelled) return;
        setEvents(ev);
        setStats(st);
      })
      .catch((e) => {
        if (cancelled) return;
        setError(e?.message || 'Failed to load DPI data');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [recentLimit, sessionId]);

  // Counters across the loaded events (not the whole DB - global counts come
  // from stats totals instead).
  const counters = useMemo(() => {
    let writes = 0;
    let reads = 0;
    let exceptions = 0;
    const protocols = new Set<string>();
    for (const e of events) {
      if (e.isWrite) writes++;
      else if (e.pduKind === 'read') reads++;
      if (e.isException) exceptions++;
      if (e.protocol) protocols.add(e.protocol);
    }
    return { writes, reads, exceptions, protocolCount: protocols.size, total: events.length };
  }, [events]);

  const totalPdu = useMemo(() => stats.reduce((s, r) => s + r.count, 0), [stats]);
  const topStats = useMemo(() => stats.slice(0, 6), [stats]);
  const recentWrites = useMemo(() => events.filter((e) => e.isWrite).slice(0, 5), [events]);

  const openModal = () => {
    setModalScope(
      sessionId
        ? { kind: 'session', pcapSessionId: sessionId, title: 'DPI · This capture' }
        : { kind: 'global', title: 'DPI · Global' },
    );
  };

  return (
    <div className={className}>
      <div className="flex items-center justify-end mb-3">
        <button
          type="button"
          className="text-xs font-medium text-violet-300 hover:text-violet-200 whitespace-nowrap"
          onClick={openModal}
        >
          View all →
        </button>
      </div>

      {loading && <div className="text-sm text-slate-400">Loading…</div>}
      {error && <div className="text-sm text-rose-400">{error}</div>}

      {!loading && !error && (
        <>
          {/* KPI row */}
          <div className="grid grid-cols-4 gap-2 text-center text-xs mb-4">
            <Kpi label="Writes" value={counters.writes} tone="amber" />
            <Kpi label="Reads" value={counters.reads} tone="green" />
            <Kpi label="Exceptions" value={counters.exceptions} tone="red" />
            <Kpi label="Protocols" value={counters.protocolCount} tone="blue" />
          </div>

          {/* Histogram */}
          {topStats.length > 0 ? (
            <div className="mb-4">
              <div className="text-[10px] uppercase tracking-wide text-slate-500 mb-2">
                Top function codes · {totalPdu.toLocaleString()} PDU
              </div>
              <ul className="space-y-1.5">
                {topStats.map((s, idx) => {
                  const pct = totalPdu > 0 ? (s.count / totalPdu) * 100 : 0;
                  return (
                    <li key={`${s.protocol}-${s.functionCode}-${idx}`} className="flex items-center gap-2 text-xs">
                      <span className="w-14 text-slate-400 uppercase text-[10px]">{s.protocol}</span>
                      <span className="w-12 font-mono text-slate-200">{s.functionCode}</span>
                      <span className="flex-1 min-w-0 truncate text-slate-300">{s.functionName || '-'}</span>
                      <span className="w-20 bg-slate-700/60 rounded h-1.5 overflow-hidden">
                        <span
                          className="block h-full bg-gradient-to-r from-violet-500 to-fuchsia-500"
                          style={{ width: `${Math.max(2, pct)}%` }}
                        />
                      </span>
                      <span className="w-12 text-right tabular-nums text-slate-400">{s.count}</span>
                    </li>
                  );
                })}
              </ul>
            </div>
          ) : (
            <div className="text-xs text-slate-500 italic mb-4">
              {sessionId
                ? 'No DPI events decoded from this capture. Upload a .pcap with Modbus, S7 or IEC-104 traffic to populate.'
                : 'No DPI data yet. Upload a .pcap with Modbus, S7 or IEC-104 traffic to populate.'}
            </div>
          )}

          {/* Recent writes, these are the higher-signal PDUs */}
          {recentWrites.length > 0 && (
            <div>
              <div className="text-[10px] uppercase tracking-wide text-slate-500 mb-2">Recent write PDUs</div>
              <ul className="space-y-1">
                {recentWrites.map((e) => (
                  <li
                    key={e.id}
                    className="flex items-center gap-2 text-xs border-t border-slate-700/50 pt-1.5"
                  >
                    <span className="w-14 text-slate-400 uppercase text-[10px]">{e.protocol}</span>
                    <span className="flex-1 min-w-0 truncate text-slate-200" title={e.summary || ''}>
                      {e.functionName || e.functionCode || 'Write'}
                      {e.registerAddress ? ` @ ${e.registerAddress}` : ''}
                      {e.value ? ` = ${e.value}` : ''}
                    </span>
                    <span className="text-slate-500 text-[10px] truncate max-w-[110px]">
                      {e.sourceIp} → {e.destinationIp}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </>
      )}

      <DpiEventModal open={modalScope !== null} scope={modalScope} onClose={() => setModalScope(null)} />
    </div>
  );
};

const Kpi: React.FC<{ label: string; value: number; tone: 'amber' | 'green' | 'red' | 'blue' }> = ({
  label,
  value,
  tone,
}) => {
  const toneMap: Record<string, string> = {
    amber: 'bg-amber-500/10 text-amber-300 border-amber-500/30',
    green: 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30',
    red: 'bg-rose-500/10 text-rose-300 border-rose-500/30',
    blue: 'bg-sky-500/10 text-sky-300 border-sky-500/30',
  };
  return (
    <div className={`rounded border px-2 py-1.5 ${toneMap[tone]}`}>
      <div className="text-base font-semibold tabular-nums">{value}</div>
      <div className="text-[10px] uppercase tracking-wide">{label}</div>
    </div>
  );
};

export default DpiDashboardWidget;
