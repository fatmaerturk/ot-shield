import React, { useEffect, useState } from 'react';
import { threatIntelService, AptOverlap, AptCandidate } from '../../services/threatIntelService';

/**
 * Candidate APT / threat-group TTP overlap for the selected attacker.
 * This is TTP-SIMILARITY, not attribution: it compares the ATT&CK for ICS
 * techniques observed from this IP against a curated ICS threat-group catalog.
 * The honest common case is "commodity scanning - no overlap"; confidence is
 * never "confirmed". Self-contained: fetches on `ip` change.
 */
const AptOverlapCard: React.FC<{ ip: string | null }> = ({ ip }) => {
  const [data, setData] = useState<AptOverlap | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!ip) { setData(null); return; }
    let cancelled = false;
    setLoading(true);
    setError(null);
    threatIntelService.getAptOverlap(ip)
      .then(d => { if (!cancelled) setData(d); })
      .catch(e => { if (!cancelled) setError(String(e?.message || e)); })
      .finally(() => { if (!cancelled) setLoading(false); });
    return () => { cancelled = true; };
  }, [ip]);

  if (!ip) return null;

  return (
    <div className="mt-3 rounded-lg bg-white ring-1 ring-violet-100 p-3">
      <div className="flex items-center justify-between mb-2">
        <h3 className="text-xs font-bold text-slate-900">Candidate actor overlap</h3>
        <span
          className="text-[9px] font-semibold px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300 ring-1 ring-amber-500/30"
          title="MITRE ATT&CK for ICS technique overlap against a curated threat-group catalog. This is a similarity signal, not attribution."
        >
          TTP similarity · not attribution
        </span>
      </div>

      {loading && (
        <div className="space-y-2 animate-pulse">
          <div className="h-2.5 w-40 bg-slate-200 rounded" />
          <div className="h-8 w-full bg-slate-200 rounded" />
          <div className="h-8 w-full bg-slate-200 rounded" />
        </div>
      )}

      {error && !loading && (
        <div className="text-[11px] text-rose-400">Could not load overlap: {error}</div>
      )}

      {!loading && !error && data && (
        <>
          {/* Observed techniques */}
          {data.observedTechniques.length > 0 && (
            <div className="mb-2">
              <div className="text-[9.5px] uppercase tracking-wider text-slate-400 font-semibold mb-1">
                Observed techniques
              </div>
              <div className="flex flex-wrap gap-1">
                {data.observedTechniques.map(t => (
                  <span
                    key={t.id}
                    title={t.ubiquitous ? 'Ubiquitous - carries no attribution value on its own' : ''}
                    className={`text-[9.5px] font-mono px-1.5 py-0.5 rounded ring-1 ${
                      t.ubiquitous
                        ? 'bg-slate-500/10 text-slate-400 ring-slate-500/20'
                        : 'bg-violet-500/15 text-violet-300 ring-violet-500/30'
                    }`}
                  >
                    {t.id} {t.label}
                  </span>
                ))}
              </div>
            </div>
          )}

          {/* Verdict: no overlap / insufficient data */}
          {data.verdict !== 'CANDIDATE_OVERLAP' && (
            <div className="rounded-md bg-slate-500/10 ring-1 ring-slate-500/20 px-2.5 py-2 text-[11px] text-slate-300">
              <span className="font-semibold text-slate-200">
                {data.verdict === 'INSUFFICIENT_DATA' ? 'Insufficient data. ' : 'No actor overlap. '}
              </span>
              {data.summary}
            </div>
          )}

          {/* Candidates */}
          {data.verdict === 'CANDIDATE_OVERLAP' && (
            <div className="space-y-2">
              {data.candidates.map(c => <CandidateRow key={c.groupId} c={c} />)}
            </div>
          )}

          {/* Disclaimer */}
          <div className="mt-2 pt-2 border-t border-slate-100 text-[9.5px] leading-snug text-slate-400">
            {data.disclaimer}
          </div>
        </>
      )}
    </div>
  );
};

const CONFIDENCE_STYLE: Record<AptCandidate['confidence'], string> = {
  Moderate: 'bg-amber-500/15 text-amber-300 ring-amber-500/30',
  Low: 'bg-sky-500/15 text-sky-300 ring-sky-500/30',
  Speculative: 'bg-slate-500/10 text-slate-400 ring-slate-500/20',
};

const CandidateRow: React.FC<{ c: AptCandidate }> = ({ c }) => {
  const pct = Math.round((c.score || 0) * 100);
  return (
    <div className="rounded-md bg-slate-900/40 ring-1 ring-slate-700/60 p-2">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="text-[12px] font-bold text-slate-100 truncate">
            {c.name}
            {c.aliases.length > 0 && (
              <span className="font-normal text-slate-400"> · {c.aliases[0]}</span>
            )}
          </div>
          <div className="text-[9px] font-mono text-slate-500">{c.groupId}</div>
        </div>
        <span className={`shrink-0 text-[9px] font-semibold px-1.5 py-0.5 rounded ring-1 ${CONFIDENCE_STYLE[c.confidence]}`}>
          {c.confidence}
        </span>
      </div>

      {/* Score bar */}
      <div className="mt-1.5 flex items-center gap-2">
        <div className="flex-1 h-1.5 rounded-full bg-slate-700/60 overflow-hidden">
          <div
            className="h-full rounded-full bg-gradient-to-r from-violet-500 to-fuchsia-500"
            style={{ width: `${pct}%` }}
          />
        </div>
        <span className="text-[9.5px] font-mono text-slate-400 tabular-nums">{pct}%</span>
      </div>

      {/* Matched techniques */}
      <div className="mt-1.5 flex flex-wrap gap-1">
        {c.matchedTechniques.map(t => (
          <span
            key={t.id}
            className={`text-[9px] font-mono px-1 py-0.5 rounded ${
              t.ubiquitous ? 'bg-slate-500/10 text-slate-500' : 'bg-violet-500/15 text-violet-300'
            }`}
          >
            {t.id}
          </span>
        ))}
        {c.targetedSectors.length > 0 && (
          <span className="text-[9px] text-slate-500">· {c.targetedSectors.join(', ')}</span>
        )}
      </div>

      {/* Basis + reference */}
      <div className="mt-1 text-[9.5px] leading-snug text-slate-400">{c.basis}</div>
      {c.reference && (
        <a
          href={c.reference}
          target="_blank"
          rel="noopener noreferrer"
          className="mt-0.5 inline-block text-[9.5px] text-sky-400 hover:text-sky-300 underline"
        >
          Reference ↗
        </a>
      )}
    </div>
  );
};

export default AptOverlapCard;
