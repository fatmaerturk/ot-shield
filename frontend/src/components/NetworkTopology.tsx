import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Network, DataSet } from 'vis-network/standalone/esm/vis-network';
import Layout from './Layout';
import { User } from '../types/user';
import topologyService, {
  TopologyGraph,
  TopologyNode,
  TopologyEdge,
  TopologyRawData,
  Severity,
  ZONES,
  ZONE_ORDER,
  ZoneId,
  buildGraph,
  EdgeAnalytics,
  BaselineConnection,
  BackendAsset,
} from '../services/topologyService';
import { Anomaly } from '../services/anomalyService';
import dpiService, { DpiEvent, FunctionCodeStat } from '../services/dpiService';
import { decoyService } from '../services/decoyService';
import {
  AssetIconKey,
  detectAssetIconKey,
  makeIconDataUri,
  ICON_LABEL,
} from './topologyIcons';
import NetworkTopologyTimeline, { TimeWindow } from './NetworkTopologyTimeline';
import DpiEventModal, { DpiModalScope } from './DpiEventModal';

// --- Visual constants -------------------------------------------------------

const SEVERITY_COLOR: Record<Severity, string> = {
  CRITICAL: '#F43F5E', // rose-500 - brand-harmonised danger (crimson, not pure red) so critical paths read "hot" without clashing with the violet->magenta dark theme
  HIGH: '#EA580C',     // orange-600
  MEDIUM: '#D97706',   // amber-600
  LOW: '#16A34A',      // green-600
  INFO: '#2563EB',     // blue-600
  NONE: '#6B7280',     // gray-500
};

const PURDUE_LABELS: Record<number, string> = {
  0: 'L0 · Field Devices (Sensors/Actuators)',
  1: 'L1 · Basic Control (PLC/RTU)',
  2: 'L2 · Supervisory (HMI/SCADA)',
  3: 'L3 · Operations (MES/Historian)',
  4: 'L4 · Enterprise (ERP/Business)',
  5: 'L5 · DMZ / External',
};

const PURDUE_SHORT: Record<number, string> = {
  0: 'Field Devices',
  1: 'Basic Control',
  2: 'Supervisory',
  3: 'Operations',
  4: 'Enterprise',
  5: 'DMZ / External',
};

// OTShield brand ramp: violet (L5, top) -> magenta (L0, bottom), matching the
// logo. Low-alpha band fills keep the graph the visual hero on the black canvas.
const BAND_BG: Record<number, string> = {
  0: 'rgba(236, 72, 153, 0.07)',   // L0 magenta
  1: 'rgba(230, 47, 156, 0.07)',   // L1
  2: 'rgba(216, 56, 174, 0.07)',   // L2
  3: 'rgba(198, 69, 200, 0.07)',   // L3
  4: 'rgba(180, 81, 224, 0.07)',   // L4
  5: 'rgba(168, 85, 247, 0.07)',   // L5 violet
};

const BAND_ACCENT: Record<number, string> = {
  0: '#EC4899', // magenta
  1: '#E62F9C',
  2: '#D838AE',
  3: '#C645C8',
  4: '#B451E0',
  5: '#A855F7', // violet
};

const ALL_SEVERITIES: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];

type ViewMode = 'purdue' | 'zones';

// --- Helpers (pure) ---------------------------------------------------------

/**
 * Compute the full time range covered by the anomaly dataset. Pads the right
 * edge to "now" so the Live mode always has room to advance into.
 */
const computeFullRange = (anomalies: Anomaly[], baseline: BaselineConnection[] = []): TimeWindow => {
  const now = Date.now();
  let min = Infinity;
  let max = -Infinity;
  const consider = (t: number) => {
    if (!Number.isFinite(t)) return;
    if (t < min) min = t;
    if (t > max) max = t;
  };
  for (const a of anomalies) {
    consider(a.detectedAt ? new Date(a.detectedAt).getTime() : NaN);
  }
  // Real pcap-derived edges carry first/last-seen timestamps now, so the
  // scrubber's range reflects actual traffic - not just anomalies. An older
  // backend omits them and is simply skipped here.
  for (const b of baseline) {
    if (b.firstSeen !== undefined) consider(b.firstSeen);
    if (b.lastSeen !== undefined) consider(b.lastSeen);
  }
  if (!Number.isFinite(min)) {
    // No timestamps anywhere - give the scrubber a reasonable default
    return { start: now - 30 * 60_000, end: now };
  }
  // Guarantee a positive span and give a little breathing room on each side
  const spanPad = Math.max(60_000, (max - min) * 0.05);
  return {
    start: min - spanPad,
    end: Math.max(max + spanPad, now),
  };
};

/**
 * Format epoch-ms as a server-local ISO date-time (no timezone suffix), which
 * is what the `/api/dpi/*` from/to contract expects. Used to bound the live
 * observed-connections query so the backend hits its event_time index instead
 * of scanning the whole DPI table on every refresh.
 */
const toLocalIso = (ms: number): string => {
  const d = new Date(ms);
  const p = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
};

// --- Component --------------------------------------------------------------

export interface NetworkTopologyProps {
  /**
   * When true, render a compact, chrome-less version suitable for embedding
   * inside another page (e.g. the Dashboard). Hides the page header, filter
   * bar, timeline, detail side-panel and Layout wrapper; shrinks the canvas
   * to a fixed height and shows an "Open full view →" shortcut.
   */
  embedded?: boolean;
  /**
   * Monotonic counter the parent bumps to request a data reload (e.g. after a
   * pcap upload persists new DpiEvents). A change re-runs the graph fetch so
   * the new observed-connection edges appear without a full remount.
   */
  reloadToken?: number;
  /**
   * When set (embedded Dashboard card only), the topology is scoped to EXACTLY
   * the devices/flows in the just-uploaded pcap instead of the whole cumulative
   * plant inventory. The graph is built client-side from these packets so a
   * small capture (e.g. two IEC104 hosts) is visible on its own instead of
   * being lost among hundreds of accumulated assets in the zone overview. When
   * empty/undefined the card falls back to the global fetched topology.
   */
  scopedPackets?: ScopedPacket[];
}

/** Minimal subset of the Dashboard's PacketInfo needed to draw a scoped graph. */
export interface ScopedPacket {
  sourceIp: string;
  destinationIp: string;
  protocol?: string;
  timestamp?: string;
  sourceLevel?: string;
  destinationLevel?: string;
  sourceManufacturer?: string;
  destinationManufacturer?: string;
  sourceModel?: string;
  destinationModel?: string;
}

const NetworkTopology: React.FC<NetworkTopologyProps> = ({ embedded = false, reloadToken, scopedPackets }) => {
  const navigate = useNavigate();
  const containerRef = useRef<HTMLDivElement | null>(null);
  const networkRef = useRef<Network | null>(null);
  const nodesDsRef = useRef<DataSet<any> | null>(null);
  const edgesDsRef = useRef<DataSet<any> | null>(null);
  // Tracks the layout kind the live network was last built with (overview vs a
  // detail viewMode), so a data-only rebuild can preserve the user's zoom/pan
  // but switching layout kind legitimately re-frames.
  const prevLayoutKeyRef = useRef<string | null>(null);

  const [user, setUser] = useState<User | undefined>(undefined);
  const [rawData, setRawData] = useState<TopologyRawData | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<TopologyNode | null>(null);
  // DPI detail modal - opened on edge double-click (single click still shows tooltip)
  const [dpiModalScope, setDpiModalScope] = useState<DpiModalScope | null>(null);

  // Timeline state ----------------------------------------------------------
  const [timeWindow, setTimeWindow] = useState<TimeWindow | null>(null);
  // Latest window in a ref so the live-refresh interval can read it without
  // re-subscribing on every scrub.
  const timeWindowRef = useRef<TimeWindow | null>(null);
  useEffect(() => { timeWindowRef.current = timeWindow; }, [timeWindow]);
  /** Everything between fullRange.start and `baselineEnd` is treated as normal
   *  behavior - comms seen *only* after this point get a "NEW" badge. */
  const [baselineEnd, setBaselineEnd] = useState<number | null>(null);
  const [isPlaying, setIsPlaying] = useState<boolean>(false);
  const [isLive, setIsLive] = useState<boolean>(false);

  // Filters
  const [severityFilter, setSeverityFilter] = useState<Set<Severity>>(
    new Set(ALL_SEVERITIES)
  );
  const [levelFilter, setLevelFilter] = useState<Set<number>>(new Set([0, 1, 2, 3, 4, 5]));
  const [protocolFilter, setProtocolFilter] = useState<string>('ALL');
  const [showUnknownOnly, setShowUnknownOnly] = useState<boolean>(false);
  // Claroty/Dragos-style "what changed": restrict to assets/flows first seen
  // only AFTER the baseline cutoff (the teal timeline marker). A small, recent
  // change then surfaces on its own instead of being lost in the full plant.
  const [onlyNew, setOnlyNew] = useState<boolean>(false);
  const [isRefreshing, setIsRefreshing] = useState<boolean>(false);
  const [viewMode, setViewMode] = useState<ViewMode>('purdue');

  // Scope source. The embedded Dashboard card is always scoped to the packets
  // it passes down. The standalone page defaults to the GLOBAL inventory but
  // can switch to "latest capture" - the last analyzed pcap, read from the
  // same localStorage the Dashboard persists - so an upload is visible here too
  // without losing the authoritative all-assets view (one click back).
  const [localCapture] = useState<ScopedPacket[]>(() => {
    if (embedded) return [];
    try {
      const raw = localStorage.getItem('packetInfos');
      const arr = raw ? JSON.parse(raw) : [];
      return Array.isArray(arr) ? (arr as ScopedPacket[]) : [];
    } catch { return []; }
  });
  const [scopeMode, setScopeMode] = useState<'capture' | 'all'>(
    () => (!embedded && localCapture.length > 0 ? 'capture' : 'all')
  );
  const activeScopedPackets: ScopedPacket[] = embedded
    ? (scopedPackets ?? [])
    : (scopeMode === 'capture' ? localCapture : []);

  // Dragos/Claroty-style map: default to a zone-aggregated OVERVIEW (one node
  // per IEC 62443 zone, flows bundled into conduits) instead of a hairball of
  // every endpoint. Clicking a zone focuses its devices (progressive disclosure).
  // Scoped (pcap) mode opens straight to the device view; global mode defaults
  // to the zone-aggregated overview.
  const [overviewMode, setOverviewMode] = useState<boolean>(activeScopedPackets.length === 0);
  const [focusZone, setFocusZone] = useState<ZoneId | null>(null);
  // Deception coverage keyed by device IP - drives the green/red ring overlay.
  const [coverageByIp, setCoverageByIp] = useState<Map<string, NodeDeception>>(new Map());
  const [cloningIp, setCloningIp] = useState<string | null>(null);
  const [twinStartedIp, setTwinStartedIp] = useState<Record<string, string>>({});

  useEffect(() => {
    let cancelled = false;
    decoyService.getAssetCoverage().then((all) => {
      if (cancelled) return;
      const m = new Map<string, NodeDeception>();
      all.forEach((c) => {
        if (c.ipAddress) m.set(c.ipAddress, {
          applicable: c.applicable, mirrored: c.mirrored, probed: !!c.probed, assetId: c.assetId,
        });
      });
      setCoverageByIp(m);
    }).catch(() => { /* deception overlay optional */ });
    return () => { cancelled = true; };
  }, []);

  // Clone a device from the map: stand up its decoy twin (localhost only).
  const cloneDevice = async (ip: string, assetId?: string) => {
    if (!assetId) return;
    setCloningIp(ip);
    try {
      const spec = await decoyService.startTwin(assetId);
      setTwinStartedIp((s) => ({ ...s, [ip]: `${spec.listenHost}:${spec.listenPort}` }));
    } catch { /* ignore */ } finally {
      setCloningIp(null);
    }
  };

  // --- User bootstrap -------------------------------------------------------
  useEffect(() => {
    const raw = localStorage.getItem('user');
    if (raw) {
      try { setUser(JSON.parse(raw)); } catch { /* ignore */ }
    }
  }, []);

  // --- Pcap-scoped graph (embedded Dashboard card) --------------------------
  // Build a self-contained TopologyRawData from just the uploaded pcap's
  // packets. This bypasses the global /api/assets + observed-connections fetch
  // so the card reflects THIS capture (its hosts placed at their protocol-
  // derived Purdue levels, with the observed flows as edges) rather than the
  // cumulative plant inventory in which a small pcap is invisible.
  const scopedRaw = useMemo<TopologyRawData | null>(() => {
    const pkts = activeScopedPackets;
    if (pkts.length === 0) return null;

    const assetsByIp = new Map<string, BackendAsset>();
    const addHost = (ip?: string, level?: string, mfr?: string, model?: string) => {
      if (!ip) return;
      const existing = assetsByIp.get(ip);
      if (!existing) {
        assetsByIp.set(ip, {
          id: `pcap:${ip}`,
          name: ip,
          ipAddress: ip,
          // purdueLevelToNumber parses both "LEVEL_1" and "L1 (Control)".
          purdueLevel: level || undefined,
          manufacturer: mfr && mfr !== 'Unknown' ? mfr : undefined,
          model: model && model !== 'Unknown' ? model : undefined,
          isOnline: true,
        });
      } else {
        if ((!existing.manufacturer) && mfr && mfr !== 'Unknown') existing.manufacturer = mfr;
        if ((!existing.model) && model && model !== 'Unknown') existing.model = model;
        // Prefer a concrete Purdue level over a missing/defaulted one.
        if ((!existing.purdueLevel) && level) existing.purdueLevel = level;
      }
    };

    const connByKey = new Map<string, BaselineConnection>();
    for (const p of pkts) {
      addHost(p.sourceIp, p.sourceLevel, p.sourceManufacturer, p.sourceModel);
      addHost(p.destinationIp, p.destinationLevel, p.destinationManufacturer, p.destinationModel);
      if (!p.sourceIp || !p.destinationIp) continue;
      const ts = p.timestamp ? Date.parse(p.timestamp) : NaN;
      const key = `${p.sourceIp}|${p.destinationIp}|${p.protocol || ''}`;
      const ex = connByKey.get(key);
      if (!ex) {
        connByKey.set(key, {
          sourceIp: p.sourceIp,
          destinationIp: p.destinationIp,
          protocol: p.protocol,
          firstSeen: Number.isFinite(ts) ? ts : undefined,
          lastSeen: Number.isFinite(ts) ? ts : undefined,
        });
      } else if (Number.isFinite(ts)) {
        if (ex.firstSeen === undefined || ts < ex.firstSeen) ex.firstSeen = ts;
        if (ex.lastSeen === undefined || ts > ex.lastSeen) ex.lastSeen = ts;
      }
    }

    // Enrich each capture host from the real asset inventory when it has been
    // fetched (standalone page): the stored asset carries the device type, the
    // server-side Purdue classification (protocol + port + role, DMZ bridge
    // hint) and criticality. Without this every host rendered as a "Generic
    // Device" at its per-packet port label. Hosts not yet in the inventory keep
    // the packet-derived placeholder.
    const inventoryByIp = new Map<string, BackendAsset>();
    for (const a of rawData?.assets ?? []) {
      if (a.ipAddress) inventoryByIp.set(a.ipAddress, a);
    }
    const assets = Array.from(assetsByIp.values()).map((h) => {
      const inv = h.ipAddress ? inventoryByIp.get(h.ipAddress) : undefined;
      if (!inv) return h;
      return {
        ...inv,
        purdueLevel: inv.purdueLevel || h.purdueLevel,
        manufacturer: inv.manufacturer && inv.manufacturer !== 'Unknown' ? inv.manufacturer : h.manufacturer,
        model: inv.model && inv.model !== 'Unknown' ? inv.model : h.model,
      };
    });

    // Real recorded detections involving this capture's devices (both
    // endpoints are capture hosts). Previously hardcoded to [], which made the
    // KPIs read "0 anomalous edges / worst severity NONE" even when the upload
    // had produced anomalies.
    const anomalies = (rawData?.anomalies ?? []).filter(
      (a) => !!a.sourceIp && !!a.destinationIp
        && assetsByIp.has(a.sourceIp) && assetsByIp.has(a.destinationIp)
    );

    return {
      assets,
      anomalies,
      baselineConnections: Array.from(connByKey.values()),
      isDemo: false,
      generatedAt: new Date().toISOString(),
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [embedded, scopedPackets, scopeMode, localCapture, rawData]);
  const scopedActive = scopedRaw !== null;

  // --- Data load ------------------------------------------------------------
  const loadGraph = async (opts?: { live?: boolean }) => {
    setIsRefreshing(true);
    try {
      // In live mode, bound the observed-connections query to the current
      // window so the backend uses its event_time index instead of scanning
      // the whole DPI table on every 30s refresh. Normal loads stay all-time
      // so the full range and the complete graph are correct.
      const w = timeWindowRef.current;
      const from = opts?.live && w ? toLocalIso(w.start) : undefined;
      const to = opts?.live && w ? toLocalIso(w.end) : undefined;
      const raw = await topologyService.getRawData({ from, to });
      setRawData(raw);
      // On first load, initialize the timeline window to cover the full range.
      const full = computeFullRange(raw.anomalies, raw.baselineConnections);
      setTimeWindow((prev) => prev ?? full);
      // Default: baseline covers the first 40% of the time range. Operators
      // can then drag the teal marker if they know more about when things
      // started getting weird.
      setBaselineEnd((prev) => prev ?? full.start + (full.end - full.start) * 0.4);
      setError(null);
    } catch (e: any) {
      setError(e?.message || 'Failed to load topology');
    } finally {
      setLoading(false);
      setIsRefreshing(false);
    }
  };

  useEffect(() => {
    // The embedded card in scoped mode draws entirely from the pcap packets
    // prop - no global fetch. The standalone page always fetches the global
    // inventory (even when it opens in capture scope) so the scope toggle back
    // to "all assets" is instant.
    if (embedded && scopedActive) { setLoading(false); return; }
    loadGraph();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Parent-requested reload (e.g. a pcap upload just added DpiEvents). Skip the
  // initial render (handled by the mount effect above); refetch on every bump.
  const didMountReload = useRef(false);
  useEffect(() => {
    if (!didMountReload.current) { didMountReload.current = true; return; }
    if (embedded && scopedActive) return; // scoped graph recomputes from props
    loadGraph();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [reloadToken]);

  // In scoped mode show individual devices (not the cumulative zone overview)
  // and never block on the global fetch's loading flag.
  useEffect(() => {
    if (scopedActive) { setOverviewMode(false); setLoading(false); }
  }, [scopedActive]);

  // --- Live refresh (only when isLive) --------------------------------------
  useEffect(() => {
    if (!isLive) return;
    const id = globalThis.setInterval(() => { loadGraph({ live: true }); }, 30_000);
    return () => globalThis.clearInterval(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isLive]);

  // When isLive is on, snap the window end to "now" whenever data reloads.
  useEffect(() => {
    if (!isLive || !rawData) return;
    setTimeWindow((w) => {
      const full = computeFullRange(rawData.anomalies, rawData.baselineConnections);
      const duration = w ? w.end - w.start : 5 * 60_000;
      return { start: Math.max(full.start, full.end - duration), end: full.end };
    });
  }, [isLive, rawData]);

  // The graph is built from the pcap-scoped data when present, else the global
  // fetched inventory.
  const effectiveRaw = scopedRaw ?? rawData;

  // --- Full time range (from anomaly timestamps) ----------------------------
  const fullRange: TimeWindow = useMemo(() => {
    if (!effectiveRaw) {
      const now = Date.now();
      return { start: now - 30 * 60_000, end: now };
    }
    return computeFullRange(effectiveRaw.anomalies, effectiveRaw.baselineConnections);
  }, [effectiveRaw]);

  // --- Build the graph from raw data, filtered by the selected window ------
  const graph = useMemo<TopologyGraph | null>(() => {
    const rawData = effectiveRaw;
    if (!rawData) return null;
    // Scoped (pcap) mode shows all of the capture's flows regardless of the
    // global timeline - the capture's timestamps need not overlap "now".
    const w = scopedActive ? null : timeWindow;
    const filteredAnomalies: Anomaly[] = w
      ? rawData.anomalies.filter((a) => {
          const t = a.detectedAt ? new Date(a.detectedAt).getTime() : NaN;
          return Number.isFinite(t) && t >= w.start && t <= w.end;
        })
      : rawData.anomalies;
    // Time-filter the REAL pcap-derived edges too (they now carry first/last
    // seen). A pair is shown if its [firstSeen,lastSeen] overlaps the window.
    // Connections without timestamps (demo / old backend) stay always-visible.
    const filteredBaseline: BaselineConnection[] = w
      ? rawData.baselineConnections.filter((b) => {
          if (b.firstSeen === undefined && b.lastSeen === undefined) return true;
          const first = b.firstSeen ?? b.lastSeen!;
          const last = b.lastSeen ?? b.firstSeen!;
          return last >= w.start && first <= w.end;
        })
      : rawData.baselineConnections;
    return buildGraph(rawData.assets, filteredAnomalies, {
      demo: rawData.isDemo,
      baselineConnections: filteredBaseline,
      analytics: (w && baselineEnd !== null)
        ? {
            allAnomalies: rawData.anomalies,
            baselineWindow: { start: fullRange.start, end: baselineEnd },
            selectedWindow: w,
            fullRange,
          }
        : undefined,
    });
  }, [effectiveRaw, scopedActive, timeWindow, baselineEnd, fullRange]);

  // --- "New since baseline" set (Claroty/Dragos "what changed") --------------
  // An IP is new if its earliest sighting across all observed flows falls after
  // the baseline cutoff; an undirected IP pair is new if that flow was first
  // seen after the cutoff. Computed from the REAL pcap-derived connections
  // (which carry firstSeen), so it covers benign traffic too - not only
  // anomaly edges. Disabled in scoped/embedded mode (no baseline there).
  const newSince = useMemo<{ ips: Set<string>; pairs: Set<string> }>(() => {
    const ips = new Set<string>();
    const pairs = new Set<string>();
    if (scopedActive || baselineEnd === null || !effectiveRaw) return { ips, pairs };
    const earliest = new Map<string, number>();
    for (const b of effectiveRaw.baselineConnections) {
      if (!b.sourceIp || !b.destinationIp) continue;
      const fs = b.firstSeen;
      if (fs === undefined) continue; // no timestamp -> can't call it new
      for (const ip of [b.sourceIp, b.destinationIp]) {
        const cur = earliest.get(ip);
        if (cur === undefined || fs < cur) earliest.set(ip, fs);
      }
      if (fs > baselineEnd) {
        const [a, c] = [b.sourceIp, b.destinationIp].sort();
        pairs.add(`${a}|${c}`);
      }
    }
    earliest.forEach((fs, ip) => { if (fs > baselineEnd) ips.add(ip); });
    return { ips, pairs };
  }, [effectiveRaw, baselineEnd, scopedActive]);
  const newCount = newSince.ips.size;

  // --- Filtered graph view --------------------------------------------------
  const filteredGraph = useMemo<TopologyGraph | null>(() => {
    if (!graph) return null;

    const edgesAfterProtocol = graph.edges.filter((e) =>
      protocolFilter === 'ALL' ? true : e.protocols.includes(protocolFilter)
    );

    const nodesPass = (n: TopologyNode): boolean => {
      if (!levelFilter.has(n.purdueLevel)) return false;
      if (showUnknownOnly && n.isKnown) return false;
      // Keep node if any edge touching it matches the severity filter OR
      // (node has no anomaly edges) AND severity filter still includes NONE/LOW
      return true;
    };

    const allowedNodeIds = new Set(graph.nodes.filter(nodesPass).map((n) => n.id));

    // Baseline edges are the REAL observed pcap traffic (severity NONE). They
    // must never be hidden by the anomaly-severity filter - otherwise a real
    // deployment with few/no anomalies shows a cloud of nodes with no edges.
    const edges = edgesAfterProtocol.filter(
      (e) =>
        (e.isBaseline || severityFilter.has(e.severity)) &&
        allowedNodeIds.has(e.source) &&
        allowedNodeIds.has(e.target)
    );

    let nodes = graph.nodes.filter((n) => allowedNodeIds.has(n.id));
    let outEdges = edges;

    // "Only new": keep flows first seen after baseline and the devices they
    // touch (plus any brand-new device even if its flow lacks a timestamp).
    if (onlyNew && (newSince.ips.size > 0 || newSince.pairs.size > 0)) {
      const ipById = new Map<string, string | undefined>();
      graph.nodes.forEach((n) => ipById.set(n.id, n.ip));
      const pairOf = (e: TopologyEdge): string | null => {
        const si = ipById.get(e.source);
        const ti = ipById.get(e.target);
        if (!si || !ti) return null;
        const [a, b] = [si, ti].sort();
        return `${a}|${b}`;
      };
      outEdges = edges.filter((e) => {
        const p = pairOf(e);
        return p !== null && newSince.pairs.has(p);
      });
      const keepIds = new Set<string>();
      outEdges.forEach((e) => { keepIds.add(e.source); keepIds.add(e.target); });
      nodes.forEach((n) => { if (n.ip && newSince.ips.has(n.ip)) keepIds.add(n.id); });
      nodes = nodes.filter((n) => keepIds.has(n.id));
    }

    return { ...graph, nodes, edges: outEdges };
  }, [graph, severityFilter, levelFilter, protocolFilter, showUnknownOnly, onlyNew, newSince]);

  // --- Dragos/Claroty-style view assembly ----------------------------------
  // Produces EITHER a zone-aggregated overview (one node per IEC 62443 zone,
  // flows bundled into conduits) OR a detail view of individual devices,
  // optionally scoped to a single focused zone. The vis-network init effect
  // below consumes whichever this builds. `detailNodes`/`detailEdges` are the
  // raw TopologyNode/Edge objects the click handler and band drawer look up.
  const visBundle = useMemo(() => {
    if (!filteredGraph) {
      return {
        isOverview: false,
        nodes: [] as any[],
        edges: [] as any[],
        detailNodes: [] as TopologyNode[],
        detailEdges: [] as TopologyEdge[],
        zones: [] as ZoneAgg[],
        conduits: [] as Conduit[],
      };
    }
    const isOverview = overviewMode && !focusZone;
    if (isOverview) {
      const { zones, conduits } = aggregateZones(filteredGraph);
      return {
        isOverview: true,
        nodes: [] as any[],      // overview is drawn as crisp SVG, not vis-network
        edges: [] as any[],
        detailNodes: [] as TopologyNode[],
        detailEdges: [] as TopologyEdge[],
        zones,
        conduits,
      };
    }
    // Detail view: when a zone is focused, scope to just that zone's members.
    const detailNodes = focusZone
      ? filteredGraph.nodes.filter((n) => n.zone === focusZone)
      : filteredGraph.nodes;
    const ids = new Set(detailNodes.map((n) => n.id));
    const detailEdges = focusZone
      ? filteredGraph.edges.filter((e) => ids.has(e.source) && ids.has(e.target))
      : filteredGraph.edges;
    // Highlight devices first seen after the baseline (NEW) with a bright
    // fuchsia ring so "what changed" reads at a glance, Claroty/Dragos-style.
    const markNew = (vn: any, ip?: string) => {
      if (!ip || !newSince.ips.has(ip)) return vn;
      const col = (vn.color && typeof vn.color === 'object') ? { ...vn.color } : { background: vn.color };
      col.border = '#D946EF';
      return { ...vn, color: col, borderWidth: 4, shadow: { enabled: true, color: 'rgba(217,70,239,0.6)', size: 14 } };
    };
    return {
      isOverview: false,
      nodes: detailNodes.map((n) => markNew(buildVisNode(n, viewMode, n.ip ? coverageByIp.get(n.ip) : undefined), n.ip)),
      edges: detailEdges.map((e) => buildVisEdge(e, viewMode)),
      detailNodes,
      detailEdges,
      zones: [] as ZoneAgg[],
      conduits: [] as Conduit[],
    };
  }, [filteredGraph, overviewMode, focusZone, viewMode, coverageByIp, newSince]);

  // If a focused zone disappears from the filtered graph (filters changed),
  // fall back to the overview so the user isn't stranded on an empty canvas.
  useEffect(() => {
    if (focusZone && filteredGraph && !filteredGraph.nodes.some((n) => n.zone === focusZone)) {
      setFocusZone(null);
    }
  }, [focusZone, filteredGraph]);

  // ---- Lateral-movement animation: a hit on a decoy twin lights up the REAL
  //      asset it protects, so attribution reads spatially on the map. ----
  const nodeByIp = useMemo(() => {
    const m = new Map<string, TopologyNode>();
    filteredGraph?.nodes.forEach((n) => { if (n.ip) m.set(n.ip, n); });
    return m;
  }, [filteredGraph]);
  const lastAnimTsRef = useRef<string>('');

  const pulseAsset = useCallback((ip: string, write: boolean) => {
    const node = nodeByIp.get(ip);
    const ds = nodesDsRef.current;
    if (!node || !ds) return;
    // In the zone overview the DataSet holds zone nodes, not devices - skip
    // (ds.update would otherwise inject a stray device node into the overview).
    if (!ds.get(node.id)) return;
    ds.update({ id: node.id, borderWidth: 10, size: 36,
      color: { border: write ? '#F43F5E' : '#F59E0B', background: '#FFFFFF' } });
    window.setTimeout(() => {
      try { ds.update(buildVisNode(node, viewMode, coverageByIp.get(ip))); } catch { /* node gone */ }
    }, 1600);
  }, [nodeByIp, viewMode, coverageByIp]);

  useEffect(() => {
    let cancelled = false;
    const tick = async () => {
      try {
        const rows = await decoyService.twinInteractions();
        if (cancelled || rows.length === 0) return;
        if (!lastAnimTsRef.current) { // prime on first poll - don't replay history
          if (rows[0].ts) lastAnimTsRef.current = rows[0].ts;
          return;
        }
        const fresh: typeof rows = [];
        for (const r of rows) { // rows are newest-first
          if (r.ts && r.ts > lastAnimTsRef.current) fresh.push(r); else break;
        }
        if (fresh.length && fresh[0].ts) lastAnimTsRef.current = fresh[0].ts;
        fresh.reverse().forEach((r, i) => {
          if (r.threatensIp) window.setTimeout(() => pulseAsset(r.threatensIp as string, r.write), i * 250);
        });
      } catch { /* twin idle */ }
    };
    const id = window.setInterval(tick, 2500);
    return () => { cancelled = true; window.clearInterval(id); };
  }, [pulseAsset]);

  // --- Available protocol list ---------------------------------------------
  const protocolOptions = useMemo<string[]>(() => {
    if (!graph) return [];
    const set = new Set<string>();
    graph.edges.forEach((e) => e.protocols.forEach((p) => set.add(p)));
    return Array.from(set).sort();
  }, [graph]);

  // --- Icon types present in the current view (for the icon legend) --------
  const usedIconKeys = useMemo<AssetIconKey[]>(() => {
    if (!filteredGraph) return [];
    const set = new Set<AssetIconKey>();
    filteredGraph.nodes.forEach((n) => {
      const key = n.isKnown
        ? detectAssetIconKey(n.asset?.assetType, n.asset?.assetCategory)
        : 'UNKNOWN';
      set.add(key);
    });
    return Array.from(set);
  }, [filteredGraph]);

  // --- Vis-network init -----------------------------------------------------
  useEffect(() => {
    if (!containerRef.current || !filteredGraph) return;
    const { isOverview, detailNodes, detailEdges } = visBundle;

    // The zone overview is rendered as a crisp SVG overlay (ZoneOverviewSvg),
    // not vis-network. Tear down any existing network so the overlay shows a
    // clean surface, and skip building a graph here.
    if (isOverview) {
      if (networkRef.current) { networkRef.current.destroy(); networkRef.current = null; }
      nodesDsRef.current = null;
      edgesDsRef.current = null;
      prevLayoutKeyRef.current = 'overview';
      return;
    }

    const nodes = new DataSet<any>(visBundle.nodes);
    const edges = new DataSet<any>(visBundle.edges);
    nodesDsRef.current = nodes;
    edgesDsRef.current = edges;

    // Zones layout (barnesHut clustering) applies only in detail mode; the
    // overview positions its zone nodes itself (fixed Purdue ladder, no physics).
    const isZones = !isOverview && viewMode === 'zones';

    const options = {
      autoResize: true,
      layout: (isOverview || isZones)
        ? { hierarchical: { enabled: false }, improvedLayout: !isOverview }
        : {
            // `improvedLayout:false` disables vis-network's extra post-pass
            // that can re-run on zoom and nudge Y coordinates, which caused
            // nodes to visibly drift between Purdue bands while zooming.
            improvedLayout: false,
            hierarchical: {
              enabled: true,
              direction: 'DU', // Down → Up so that L0 (field) is at the bottom
              sortMethod: 'directed',
              levelSeparation: 165,
              nodeSpacing: 240,
              treeSpacing: 300,
            },
          },
      interaction: {
        hover: true,
        tooltipDelay: 120,
        zoomView: true,
        dragView: true,
        navigationButtons: true,
      },
      physics: isZones
        ? {
            // Physics-on only for zones view: a gentle barnesHut force clusters
            // same-zone nodes together (each zone has a common "gravity well")
            // and then stabilization freezes them.
            enabled: true,
            solver: 'barnesHut',
            stabilization: { iterations: 220, fit: true },
            barnesHut: {
              gravitationalConstant: -6000,
              centralGravity: 0.1,
              springLength: 120,
              springConstant: 0.05,
              damping: 0.18,
              avoidOverlap: 0.4,
            },
          }
        : { enabled: false },
      nodes: {
        shape: 'dot',
        size: 18,
        borderWidth: 2,
        font: { color: '#9FB0C6', size: 12, face: 'Inter, system-ui, sans-serif' },
      },
      edges: {
        smooth: { enabled: true, type: 'curvedCW', roundness: 0.2 },
        arrows: { to: { enabled: true, scaleFactor: 0.5 } },
        font: { size: 10, align: 'middle' },
      },
    };

    // Preserve the user's zoom/pan across a data-only rebuild (filter toggle or
    // time scrub). Only when the layout kind is unchanged - switching Purdue
    // <-> Zones legitimately re-frames.
    const layoutKey = isOverview ? 'overview' : viewMode;
    const sameLayout = !!networkRef.current && prevLayoutKeyRef.current === layoutKey;
    let savedView: { scale: number; position: { x: number; y: number } } | null = null;
    if (sameLayout && networkRef.current) {
      try {
        savedView = {
          scale: networkRef.current.getScale(),
          position: (networkRef.current as any).getViewPosition?.() || { x: 0, y: 0 },
        };
      } catch { savedView = null; }
    }

    if (networkRef.current) {
      networkRef.current.destroy();
    }
    const network = new Network(containerRef.current, { nodes, edges }, options as any);
    networkRef.current = network;
    prevLayoutKeyRef.current = layoutKey;

    // ----------------------------------------------------------------------
    // Initial framing
    // ----------------------------------------------------------------------
    // vis-network's built-in fit is too aggressive on short graphs: when only
    // a handful of Purdue levels / nodes are present it zooms the whole
    // layout way out, producing tiny nodes on first render. We override by
    // calling fit() ourselves with generous padding, then enforcing a minimum
    // scale floor so the graph never loads smaller than readable.
    //
    // For the zones view we wait for stabilization to finish; for the
    // hierarchical Purdue view positions are instant so we run on the next
    // animation frame.
    const applyInitialFraming = () => {
      if (savedView) {
        // Data-only change with the same layout: keep the user's current
        // zoom/pan instead of snapping back to a full fit.
        try {
          network.moveTo({
            position: savedView.position,
            scale: savedView.scale,
            animation: false,
          } as any);
          return;
        } catch {
          // fall through to a normal fit
        }
      }
      try {
        network.fit({
          animation: false,
          // Ask vis-network to leave roughly a node's worth of margin around
          // the bbox - keeps the graph from hugging the canvas edges.
          // (Padding is expressed as screen pixels.)
          // @ts-ignore - vis-network typings don't include `offset` but accept it
          minZoomLevel: 0.6,
          // @ts-ignore
          maxZoomLevel: 1.6,
        } as any);
      } catch {
        // ignore - best-effort
      }
      // Enforce a minimum zoom floor after fit so small graphs don't render
      // at 0.3× and look tiny. 0.9 keeps nodes at a comfortable size without
      // clipping medium-sized topologies.
      try {
        const scale = network.getScale();
        const MIN_SCALE = 0.9;
        if (scale < MIN_SCALE) {
          // Preserve the current view center while zooming in.
          const view = (network as any).getViewPosition?.() || { x: 0, y: 0 };
          network.moveTo({
            position: view,
            scale: MIN_SCALE,
            animation: false,
          } as any);
        }
      } catch {
        // ignore
      }
    };

    if (isZones) {
      // Physics-driven layout: fit once stabilization finishes so node
      // positions have settled.
      network.once('stabilizationIterationsDone', () => applyInitialFraming());
      // Safety net in case `stabilizationIterationsDone` doesn't fire
      // (e.g. very small graphs stabilize before the listener attaches).
      setTimeout(applyInitialFraming, 400);
    } else {
      // Hierarchical layout: positions are known immediately.
      // requestAnimationFrame lets the first paint happen so the badge text
      // metrics can be measured against real canvas state.
      requestAnimationFrame(applyInitialFraming);
    }

    // Draw IEC 62443 zone rectangles underneath the nodes in zones view.
    // We compute each zone's bbox from the live node positions so the
    // boundary follows nodes when the user drags them.
    // Zone/Purdue backdrops are drawn only in the per-device detail view - the
    // aggregated overview is its own fixed zone ladder and needs no bands.
    if (!isOverview) {
      if (isZones) {
        network.on('beforeDrawing', (ctx: CanvasRenderingContext2D) => {
          drawZoneBackdrops(ctx, network, detailNodes);
        });
      } else {
        // Purdue view: paint horizontal level bands *inside* the canvas so they
        // share the same transform as the nodes. Drawing them on the canvas (not
        // as a static HTML sidebar) keeps nodes and bands aligned regardless of
        // zoom or pan - previously the HTML sidebar was fixed-height while the
        // canvas zoomed, so nodes drifted into the wrong band visually.
        network.on('beforeDrawing', (ctx: CanvasRenderingContext2D) => {
          drawPurdueBands(ctx, network, detailNodes);
        });
      }
    }

    // --- Focus highlight (Dragos/Claroty "trace this device") ---------------
    // Selecting a node emphasizes it and its direct conduits while dimming the
    // rest of the map, so an analyst can read one device's reachability at a
    // glance. Pure restyle of the live DataSets - no layout change.
    const restoreAll = () => {
      const nds = nodesDsRef.current;
      const eds = edgesDsRef.current;
      if (nds) nds.update(detailNodes.map((n) => ({
        ...buildVisNode(n, viewMode, n.ip ? coverageByIp.get(n.ip) : undefined),
        opacity: 1,
      })));
      if (eds) eds.update(detailEdges.map((e) => {
        const base = buildVisEdge(e, viewMode);
        return { ...base, color: { ...(base.color as any), opacity: e.isBaseline ? 0.7 : 0.95 } };
      }));
    };
    const focusOn = (id: string) => {
      const nds = nodesDsRef.current;
      const eds = edgesDsRef.current;
      const keepNodes = new Set<string>([id]);
      const keepEdges = new Set<string>();
      for (const e of detailEdges) {
        if (e.source === id || e.target === id) {
          keepNodes.add(e.source);
          keepNodes.add(e.target);
          keepEdges.add(e.id);
        }
      }
      if (nds) nds.update(detailNodes.map((n) => {
        const base = buildVisNode(n, viewMode, n.ip ? coverageByIp.get(n.ip) : undefined);
        if (keepNodes.has(n.id)) return { ...base, opacity: 1 };
        return {
          ...base,
          opacity: 0.16,
          color: { ...(base.color as any), border: '#334155' },
          font: { ...(base.font as any), color: 'rgba(148,163,184,0.45)', background: 'rgba(10,7,17,0.45)' },
          shadow: { enabled: false },
        };
      }));
      if (eds) eds.update(detailEdges.map((e) => {
        const base = buildVisEdge(e, viewMode);
        if (keepEdges.has(e.id)) return { ...base, color: { ...(base.color as any), opacity: 1 } };
        return { ...base, color: { color: '#334155', highlight: '#64748B', opacity: 0.5 } };
      }));
    };

    network.on('click', (params: any) => {
      if (params.nodes && params.nodes.length > 0) {
        const id = params.nodes[0];
        // Overview: clicking a zone node drills into that zone's devices.
        if (isOverview && typeof id === 'string' && id.startsWith('zone:')) {
          setFocusZone(id.slice(5) as ZoneId);
          setSelected(null);
          return;
        }
        const node = detailNodes.find((n) => n.id === id) || null;
        setSelected(node);
        if (!isOverview) focusOn(id);
      } else {
        setSelected(null);
        if (!isOverview) restoreAll();
      }
    });

    // Double-click on an edge opens the DPI detail modal for that src↔dst pair.
    // Double-click on a node opens the node-scoped DPI modal.
    network.on('doubleClick', (params: any) => {
      if (isOverview) return; // conduits/zones have no DPI drill-down
      if (params.edges && params.edges.length > 0 && (!params.nodes || params.nodes.length === 0)) {
        const edgeId = params.edges[0];
        const edge = detailEdges.find((e) => e.id === edgeId);
        if (!edge) return;
        const srcNode = detailNodes.find((n) => n.id === edge.source);
        const dstNode = detailNodes.find((n) => n.id === edge.target);
        if (srcNode?.ip && dstNode?.ip) {
          setDpiModalScope({
            kind: 'edge',
            sourceIp: srcNode.ip,
            destinationIp: dstNode.ip,
            title: `DPI · ${srcNode.label} → ${dstNode.label}`,
          });
        }
      } else if (params.nodes && params.nodes.length > 0) {
        const id = params.nodes[0];
        const node = detailNodes.find((n) => n.id === id);
        if (node?.ip) {
          setDpiModalScope({ kind: 'node', ip: node.ip, title: `DPI · ${node.label}` });
        }
      }
    });

    return () => {
      network.off('click');
      network.off('doubleClick');
      network.off('beforeDrawing');
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [visBundle, viewMode]);

  // Cleanup on unmount
  useEffect(() => {
    return () => {
      if (networkRef.current) {
        networkRef.current.destroy();
        networkRef.current = null;
      }
    };
  }, []);

  // --- Helpers --------------------------------------------------------------

  const toggleSeverity = (s: Severity) => {
    const next = new Set(severityFilter);
    next.has(s) ? next.delete(s) : next.add(s);
    setSeverityFilter(next);
  };
  const toggleLevel = (lvl: number) => {
    const next = new Set(levelFilter);
    next.has(lvl) ? next.delete(lvl) : next.add(lvl);
    setLevelFilter(next);
  };

  // --- Render ---------------------------------------------------------------

  // In embedded mode we render a chrome-less, fixed-height mini topology that
  // lives inside a Dashboard card - no Layout wrapper, no page-level header,
  // no timeline/filters/detail panel, just the graph with a shortcut to the
  // full page. This lets Dashboard use the same rendering pipeline as the
  // /topology page without double-wrapping Layout or duplicating code.
  if (embedded) {
    const canvasHeight = 420;
    return (
      <div className="flex flex-col gap-2">
        {/* Compact header: title + "Open full view" shortcut */}
        <div className="flex items-center justify-between px-4 pt-4">
          <div>
            <h3 className="text-base font-semibold text-gray-900">Network Topology</h3>
            <p className="text-xs text-gray-500">
              {scopedActive
                ? 'Devices from the latest capture, placed at their Purdue level with observed flows.'
                : 'Assets grouped by Purdue Model. Anomalous paths highlighted in red.'}
            </p>
          </div>
          <div className="flex items-center gap-2">
            {graph && !loading && (
              <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-600 text-white">
                <span className="w-1.5 h-1.5 rounded-full bg-white animate-pulse" />
                LIVE
              </span>
            )}
            <button
              onClick={() => navigate('/network-topology')}
              className="text-xs font-medium text-fuchsia-400 hover:text-fuchsia-300 hover:underline"
              title="Open the full Network Topology page with filters, timeline and detail panel"
            >
              Open full view →
            </button>
          </div>
        </div>

        {/* Canvas only - purdue bands on the left, graph on the right */}
        <div className="relative overflow-hidden mx-4 mb-4 rounded-md border border-slate-800 bg-[#0A0711]">
          {loading && !scopedActive && (
            <div className="absolute inset-0 flex items-center justify-center bg-[#0A0711]/80 z-30 text-slate-400 text-sm">
              Loading topology…
            </div>
          )}
          {error && !loading && (
            <div className="absolute inset-0 flex items-center justify-center text-red-400 z-30 text-sm">
              {error}
            </div>
          )}
          <div className="flex" style={{ height: canvasHeight }}>
            {/* Sidebar removed: Purdue level labels are painted directly onto
                the canvas inside drawPurdueBands and share the zoom/pan
                transform with the nodes, so a separate HTML column would only
                duplicate them. */}
            <div className="relative flex-1">
              {/* Purdue level bands are painted onto the vis-network canvas
                  itself (see drawPurdueBands) so they share the zoom/pan
                  transform with the nodes. An earlier static HTML overlay
                  lived here but caused nodes to drift across bands on zoom. */}
              <div
                ref={containerRef}
                className="absolute inset-0 z-10"
                style={{ background: 'transparent' }}
              />

              {visBundle.isOverview && (
                <div className="absolute inset-0 z-20 bg-[#0A0711] overflow-auto">
                  <ZoneOverviewSvg
                    zones={visBundle.zones}
                    conduits={visBundle.conduits}
                    onFocusZone={() => navigate('/network-topology')}
                  />
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    );
  }

  return (
    <Layout user={user}>
      <div className="flex flex-col gap-6">
        {/* Hero */}
        <div
          className="relative overflow-hidden rounded-2xl p-8 md:p-10 text-white"
          style={{ background: 'linear-gradient(135deg, #0A0711 0%, #150C26 52%, #1E1036 100%)' }}
        >
          <div className="absolute -top-20 -right-20 w-72 h-72 rounded-full bg-fuchsia-500/20 blur-3xl" />
          <div className="absolute -bottom-10 -left-10 w-60 h-60 rounded-full bg-violet-400/10 blur-3xl" />
          <div className="relative flex flex-col md:flex-row md:items-end md:justify-between gap-6">
            <div>
              <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-white/10 ring-1 ring-white/20 text-xs font-semibold tracking-wider backdrop-blur-sm mb-4">
                <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M13.828 10.172a4 4 0 00-5.656 0l-4 4a4 4 0 105.656 5.656l1.102-1.101m-.758-4.899a4 4 0 005.656 0l4-4a4 4 0 00-5.656-5.656l-1.1 1.1" />
                </svg>
                PURDUE MODEL
              </div>
              <h1 className="text-3xl md:text-4xl font-bold leading-tight">
                Network Topology
                <span className="block text-violet-100/90 font-medium text-lg md:text-xl mt-2">
                  Live view of OT/IT assets by Purdue level with highlighted anomalous paths.
                </span>
              </h1>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                onClick={() => loadGraph()}
                disabled={isRefreshing}
                className="px-4 py-2 rounded-xl text-sm font-semibold bg-white text-violet-700 hover:bg-violet-50 shadow-lg shadow-black/10 disabled:opacity-60 transition"
              >
                {isRefreshing ? 'Refreshing…' : 'Refresh'}
              </button>
            </div>
          </div>
        </div>

        {/* Live-data summary banner. */}
        {graph && !loading && !scopedActive && (
          <div className="rounded-lg border px-4 py-2 flex items-center gap-3 text-sm bg-emerald-50 border-emerald-300 text-emerald-900">
            <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-xs font-bold bg-emerald-600 text-white">
              <span className="w-1.5 h-1.5 rounded-full bg-white animate-pulse" />
              LIVE DATA
            </span>
            <span>
              {rawData?.diagnostics
                ? `Showing live data from your backend: ${rawData.diagnostics.assetCount} asset(s), ${rawData.diagnostics.anomalyCount} anomaly record(s), ${rawData.diagnostics.observedConnectionCount} DPI pair(s).`
                : 'Showing live data from your backend.'}
            </span>
          </div>
        )}

        {/* Capture-scope banner: this view is pinned to the last analyzed pcap. */}
        {graph && scopedActive && (
          <div
            className="rounded-lg border px-4 py-2 flex items-center gap-3 text-sm"
            style={{ background: 'rgba(139, 92, 246, 0.12)', borderColor: 'rgba(167, 139, 250, 0.45)', color: '#DDD6FE' }}
          >
            <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-xs font-bold bg-violet-600 text-white">
              CAPTURE
            </span>
            <span>
              Scoped to the latest analyzed pcap: {graph.stats.assetCount} device(s), shown with their inventory classification.
              Anomalies are recorded detections between these devices. Switch to <strong style={{ color: '#FFFFFF' }}>All assets</strong> for the full inventory.
            </span>
          </div>
        )}

        {/* Truncation notice - the asset list or observed-connections hit their
            fetch cap, so the graph shows a representative subset (busiest first)
            rather than silently dropping data with no explanation. */}
        {!loading && rawData?.diagnostics &&
          (rawData.diagnostics.assetsTruncated || rawData.diagnostics.observedConnectionsTruncated) && (
          <div className="rounded-lg border border-amber-300 bg-amber-50 px-4 py-2 text-sm text-amber-900 flex items-center gap-2">
            <svg className="w-4 h-4 flex-shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 9v2m0 4h.01M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z" />
            </svg>
            <span>
              Large dataset - showing a representative subset
              {rawData.diagnostics.assetsTruncated && ` (first ${rawData.diagnostics.assetCount} assets)`}
              {rawData.diagnostics.observedConnectionsTruncated && ` (busiest ${rawData.diagnostics.observedConnectionCount} connections)`}
              . Narrow the time window to focus on a period.
            </span>
          </div>
        )}

        {/* KPI strip */}
        {graph && (
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
            <KpiCard label="Known Assets" value={graph.stats.assetCount} tone="blue" />
            <KpiCard label="Unknown IPs" value={graph.stats.unknownIpCount} tone="amber" />
            <KpiCard label="Anomalous Edges" value={graph.stats.anomalousEdges} tone="red" />
            <KpiCard
              label="Worst Severity"
              value={
                graph.edges.reduce<Severity>(
                  (acc, e) => (rank(e.severity) > rank(acc) ? e.severity : acc),
                  'NONE'
                )
              }
              tone="gray"
            />
          </div>
        )}

        {/* Diagnostic panel - shows operators exactly which real data sources
            populated this graph, and an "empty DB" hint when it is legitimately
            blank, so they are never left guessing. */}
        {rawData?.diagnostics && (
          <DataSourcePanel diagnostics={rawData.diagnostics} inventoryWide={scopedActive} />
        )}

        {/* Icon legend - which device types are present in this view */}
        {usedIconKeys.length > 0 && (
          <div className="bg-white rounded-lg shadow-sm border border-gray-200 px-3 py-2 flex flex-wrap items-center gap-x-4 gap-y-2">
            <span className="text-xs font-semibold text-gray-600 uppercase">Device Types</span>
            {usedIconKeys.map((key) => (
              <div key={key} className="flex items-center gap-1.5 text-xs text-gray-700">
                <img
                  src={makeIconDataUri(key)}
                  alt={ICON_LABEL[key]}
                  className="w-5 h-5 rounded-full ring-1 ring-gray-300"
                />
                <span>{ICON_LABEL[key]}</span>
              </div>
            ))}
          </div>
        )}

        {/* Filter bar */}
        <div className="bg-white rounded-lg shadow-sm border border-gray-200 p-3 flex flex-wrap gap-4 items-center">
          {/* Scope: whole plant inventory vs just the latest analyzed pcap.
              Only offered when a capture is available in this browser. */}
          {localCapture.length > 0 && (
            <div className="flex items-center gap-1 bg-gray-100 rounded-md p-0.5" title="Switch between the full asset inventory and only the devices/flows from the last analyzed pcap">
              <button
                onClick={() => { setScopeMode('all'); setOverviewMode(true); setFocusZone(null); setSelected(null); }}
                className={`px-3 py-1 text-xs rounded-md font-medium ${
                  scopeMode === 'all'
                    ? 'bg-white shadow-sm text-fuchsia-600'
                    : 'text-gray-600 hover:text-gray-900'
                }`}
              >
                All assets
              </button>
              <button
                onClick={() => { setScopeMode('capture'); setOverviewMode(false); setFocusZone(null); setSelected(null); }}
                className={`px-3 py-1 text-xs rounded-md font-medium ${
                  scopeMode === 'capture'
                    ? 'bg-white shadow-sm text-fuchsia-600'
                    : 'text-gray-600 hover:text-gray-900'
                }`}
              >
                Latest capture
              </button>
            </div>
          )}

          {/* Overview vs Detailed - Dragos/Claroty-style progressive disclosure */}
          <div className="flex items-center gap-1 bg-gray-100 rounded-md p-0.5">
            <button
              onClick={() => { setOverviewMode(true); setFocusZone(null); setSelected(null); }}
              className={`px-3 py-1 text-xs rounded-md font-medium ${
                overviewMode && !focusZone
                  ? 'bg-white shadow-sm text-fuchsia-600'
                  : 'text-gray-600 hover:text-gray-900'
              }`}
              title="Aggregated zone map - one node per IEC 62443 zone, flows bundled into conduits"
            >
              Overview
            </button>
            <button
              onClick={() => { setOverviewMode(false); setFocusZone(null); }}
              className={`px-3 py-1 text-xs rounded-md font-medium ${
                !overviewMode && !focusZone
                  ? 'bg-white shadow-sm text-fuchsia-600'
                  : 'text-gray-600 hover:text-gray-900'
              }`}
              title="Every device as its own node"
            >
              Detailed
            </button>
          </div>

          {/* Layout toggle - only meaningful in a per-device detail view */}
          {(!overviewMode || focusZone) && (
            <div className="flex items-center gap-1 bg-gray-100 rounded-md p-0.5">
              <button
                onClick={() => setViewMode('purdue')}
                className={`px-3 py-1 text-xs rounded-md font-medium ${
                  viewMode === 'purdue'
                    ? 'bg-white shadow-sm text-fuchsia-600'
                    : 'text-gray-600 hover:text-gray-900'
                }`}
                title="Group nodes by Purdue Model level"
              >
                Purdue
              </button>
              <button
                onClick={() => setViewMode('zones')}
                className={`px-3 py-1 text-xs rounded-md font-medium ${
                  viewMode === 'zones'
                    ? 'bg-white shadow-sm text-fuchsia-600'
                    : 'text-gray-600 hover:text-gray-900'
                }`}
                title="Group nodes by IEC 62443 security zones"
              >
                Zones
              </button>
            </div>
          )}

          {/* Drill-down breadcrumb: back to the zone overview */}
          {focusZone && (
            <button
              onClick={() => { setFocusZone(null); setSelected(null); }}
              className="flex items-center gap-1.5 px-3 py-1 text-xs rounded-md font-medium bg-fuchsia-50 text-fuchsia-700 border border-fuchsia-200 hover:bg-fuchsia-100"
              title="Return to the zone overview"
            >
              ← All zones
              <span className="font-semibold">· {ZONES[focusZone]?.short ?? focusZone}</span>
            </button>
          )}

          <div className="flex items-center gap-2">
            <span className="text-xs font-semibold text-gray-600 uppercase">Severity</span>
            {ALL_SEVERITIES.map((s) => (
              <button
                key={s}
                onClick={() => toggleSeverity(s)}
                className={`px-2 py-1 text-xs rounded-md border ${
                  severityFilter.has(s)
                    ? 'text-white'
                    : 'text-gray-500 bg-white'
                }`}
                style={{
                  backgroundColor: severityFilter.has(s) ? SEVERITY_COLOR[s] : undefined,
                  borderColor: SEVERITY_COLOR[s],
                }}
              >
                {s}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-2">
            <span className="text-xs font-semibold text-gray-600 uppercase">Purdue Level</span>
            {[0, 1, 2, 3, 4, 5].map((lvl) => (
              <button
                key={lvl}
                onClick={() => toggleLevel(lvl)}
                className={`px-2 py-1 text-xs rounded-md border ${
                  levelFilter.has(lvl)
                    ? 'bg-fuchsia-600 text-white border-fuchsia-600'
                    : 'bg-white text-gray-600 border-gray-300'
                }`}
                title={PURDUE_LABELS[lvl]}
              >
                L{lvl}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-2">
            <span className="text-xs font-semibold text-gray-600 uppercase">Protocol</span>
            <select
              value={protocolFilter}
              onChange={(e) => setProtocolFilter(e.target.value)}
              className="text-xs border border-gray-300 rounded-md px-2 py-1"
            >
              <option value="ALL">All</option>
              {protocolOptions.map((p) => (
                <option key={p} value={p}>{p}</option>
              ))}
            </select>
          </div>

          {/* "What changed": surface only assets/flows first seen after the
              baseline marker. Hidden when nothing is new or in capture scope. */}
          {!scopedActive && newCount > 0 && (
            <button
              onClick={() => setOnlyNew((v) => {
                const next = !v;
                if (next) { setOverviewMode(false); setFocusZone(null); } // show the devices themselves
                return next;
              })}
              className={`ml-auto inline-flex items-center gap-1.5 px-3 py-1 text-xs rounded-md font-medium border ${
                onlyNew
                  ? 'bg-fuchsia-600 text-white border-fuchsia-600'
                  : 'bg-white text-fuchsia-700 border-fuchsia-300 hover:bg-fuchsia-50'
              }`}
              title="Show only devices and flows first seen after the baseline marker (drag the teal marker on the timeline to set the baseline)"
            >
              ⚑ Only new since baseline
              <span className={`px-1.5 rounded-full text-[10px] font-bold ${onlyNew ? 'bg-white/25' : 'bg-fuchsia-100'}`}>
                {newCount}
              </span>
            </button>
          )}

          <label className={`flex items-center gap-1 text-xs text-gray-700 ${(!scopedActive && newCount > 0) ? '' : 'ml-auto'}`}>
            <input
              type="checkbox"
              checked={showUnknownOnly}
              onChange={(e) => setShowUnknownOnly(e.target.checked)}
            />
            Show unknown/external only
          </label>
        </div>

        {/* Main canvas + side panel */}
        <div className="grid grid-cols-1 lg:grid-cols-[1fr_320px] gap-4">
          <div className="bg-[#0A0711] rounded-lg shadow-sm border border-slate-800 relative overflow-hidden">
            {loading && (
              <div className="absolute inset-0 flex items-center justify-center bg-[#0A0711]/80 z-30 text-slate-400">
                Loading topology…
              </div>
            )}
            {error && !loading && (
              <div className="absolute inset-0 flex items-center justify-center text-red-400 z-30">
                {error}
              </div>
            )}

            {/* Main drawing area. Layout swaps based on viewMode:
                - Purdue: left labels column + horizontal layer bands behind canvas
                - Zones: no bands; zone rectangles are painted on the canvas itself */}
            <div className="flex" style={{ height: 640 }}>
              {/* The left-side HTML column (labels + level filter toggles)
                  was removed - Purdue level labels are now painted onto the
                  canvas inside drawPurdueBands. Per-level filter toggles live
                  in the Level filter bar above the canvas. */}

              {/* Drawing surface. In Purdue mode the level bands are painted
                  onto the vis-network canvas (drawPurdueBands) so they share
                  the node transform and stay aligned through zoom/pan. An
                  older HTML overlay used to live here but caused nodes to
                  visibly drift across bands whenever the user zoomed. The
                  left-side column still provides per-level filter toggles. */}
              <div className="relative flex-1">
                <div
                  ref={containerRef}
                  className="absolute inset-0 z-10"
                  style={{ background: 'transparent' }}
                />

                {visBundle.isOverview && (
                  <div className="absolute inset-0 z-20 bg-[#0A0711] overflow-auto">
                    <ZoneOverviewSvg
                      zones={visBundle.zones}
                      conduits={visBundle.conduits}
                      onFocusZone={(z) => { setFocusZone(z); setSelected(null); }}
                    />
                  </div>
                )}

                {!visBundle.isOverview && viewMode === 'zones' && <ZoneLegendOverlay />}
              </div>
            </div>

            <Legend />
          </div>

          {selected && (() => {
            const ip = selected.ip;
            if (!ip) return null;
            const dec = coverageByIp.get(ip);
            if (!dec || !dec.applicable) return null;
            const started = twinStartedIp[ip];
            return (
              <div className={`mb-3 rounded-lg px-3 py-2 ring-1 text-sm flex items-center justify-between gap-2 ${dec.mirrored ? 'bg-emerald-50 ring-emerald-200' : 'bg-rose-50 ring-rose-200'}`}>
                <span className={`font-semibold ${dec.mirrored ? 'text-emerald-700' : 'text-rose-700'}`}>
                  {dec.mirrored ? '✓ Mirrored by a decoy' : '⚠ Exposed - no decoy'}{dec.probed ? ' · probed' : ''}
                </span>
                {started ? (
                  <span className="text-[11px] text-emerald-700 font-semibold whitespace-nowrap">twin live on {started}</span>
                ) : (
                  <button
                    onClick={() => cloneDevice(ip, dec.assetId)}
                    disabled={cloningIp === ip}
                    className="text-[11px] font-bold px-2.5 py-1 rounded-lg bg-gradient-to-r from-violet-600 to-violet-700 text-white hover:shadow disabled:opacity-50 whitespace-nowrap"
                  >
                    {cloningIp === ip ? 'Starting…' : 'Clone this device'}
                  </button>
                )}
              </div>
            );
          })()}

          <DetailPanel
            node={selected}
            anomalies={rawData?.anomalies ?? []}
            graph={graph}
            selectedWindow={timeWindow}
          />
        </div>

        {/* Timeline scrubber - replay / live / draggable time window. Hidden in
            capture scope: it models the global event timeline, not a single
            pcap, and the scoped graph deliberately ignores it. */}
        {!scopedActive && rawData && timeWindow && baselineEnd !== null && (
          <NetworkTopologyTimeline
            anomalies={rawData.anomalies}
            fullRange={fullRange}
            window={timeWindow}
            onWindowChange={(w) => {
              setTimeWindow(w);
              // Any manual window change exits Live mode; that's the right
              // mental model - the user is taking manual control.
              if (isLive) setIsLive(false);
            }}
            baselineEnd={baselineEnd}
            onBaselineEndChange={setBaselineEnd}
            isPlaying={isPlaying}
            onPlayToggle={() => {
              setIsPlaying((v) => !v);
              if (isLive) setIsLive(false);
            }}
            isLive={isLive}
            onLiveToggle={() => {
              setIsLive((v) => {
                const next = !v;
                if (next) setIsPlaying(false);
                return next;
              });
            }}
          />
        )}
      </div>
      <DpiEventModal
        open={dpiModalScope !== null}
        scope={dpiModalScope}
        onClose={() => setDpiModalScope(null)}
      />
    </Layout>
  );
};

// --- Sub-components ---------------------------------------------------------

const KpiCard: React.FC<{ label: string; value: number | string; tone: 'blue' | 'red' | 'amber' | 'gray' }> = ({
  label, value, tone,
}) => {
  const toneMap: Record<string, string> = {
    blue: 'bg-blue-50 text-blue-700 border-blue-100',
    red: 'bg-red-50 text-red-700 border-red-100',
    amber: 'bg-amber-50 text-amber-700 border-amber-100',
    gray: 'bg-gray-50 text-gray-700 border-gray-200',
  };
  return (
    <div className={`rounded-lg border p-3 ${toneMap[tone]}`}>
      <div className="text-xs uppercase tracking-wide">{label}</div>
      <div className="text-2xl font-semibold">{value}</div>
    </div>
  );
};

/**
 * Explains *why* the graph looks the way it does, source by source. Replaces
 * the old silent "empty → demo fallback" behavior: if the DB genuinely is
 * empty, the operator now sees "Assets: 0, Anomalies: 0, DPI events: 0" and a
 * hint about uploading a pcap, rather than looking at fake attack traffic and
 * thinking it was real.
 */
const DataSourcePanel: React.FC<{
  diagnostics: NonNullable<TopologyRawData['diagnostics']>;
  /** True in capture scope: these counts are the whole inventory, not the capture. */
  inventoryWide?: boolean;
}> = ({ diagnostics, inventoryWide }) => {
  const {
    assetCount, anomalyCount, observedConnectionCount,
    assetsError, anomaliesError, observedConnectionsError, allEmpty,
  } = diagnostics;

  const anyError = assetsError || anomaliesError || observedConnectionsError;

  if (allEmpty && !anyError) {
    // DB is empty - help the user take the next step.
    return (
      <div className="rounded-lg border border-gray-200 bg-gray-50 px-4 py-3">
        <div className="flex items-start justify-between gap-3">
          <div>
            <div className="text-xs uppercase tracking-wide text-gray-600 font-semibold">
              No real data yet
            </div>
            <div className="text-sm text-gray-800 mt-1">
              The topology graph is empty because no assets, anomalies, or DPI
              events have been recorded yet. Upload a pcap on the Dashboard to
              populate the graph with real traffic. Modbus, S7Comm and IEC104
              flows will appear here automatically.
            </div>
            <div className="mt-2 text-xs text-gray-600 font-mono">
              Assets: {assetCount} · Anomalies: {anomalyCount} · Observed DPI pairs: {observedConnectionCount}
            </div>
          </div>
        </div>
      </div>
    );
  }

  // Some data present - render a compact source-summary badge row.
  const pill = (label: string, count: number, errored: boolean) => {
    if (errored) {
      return (
        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-medium bg-red-100 text-red-800 border border-red-200">
          <span className="w-1.5 h-1.5 rounded-full bg-red-500" />
          {label}: error
        </span>
      );
    }
    const empty = count === 0;
    return (
      <span
        className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-medium border ${
          empty
            ? 'bg-gray-100 text-gray-600 border-gray-200'
            : 'bg-emerald-50 text-emerald-800 border-emerald-200'
        }`}
      >
        <span className={`w-1.5 h-1.5 rounded-full ${empty ? 'bg-gray-400' : 'bg-emerald-500'}`} />
        {label}: {count}
      </span>
    );
  };

  return (
    <div className="rounded-lg border border-gray-200 bg-white px-3 py-2 flex flex-wrap items-center gap-2">
      <span className="text-xs font-semibold text-gray-600 uppercase mr-1">
        Data sources{inventoryWide ? ' (full inventory)' : ''}
      </span>
      {pill('Assets', assetCount, assetsError)}
      {pill('Anomalies', anomalyCount, anomaliesError)}
      {pill('Observed DPI pairs', observedConnectionCount, observedConnectionsError)}
      {anyError && (
        <span className="text-xs text-red-700 ml-1">
          One or more APIs failed. Graph may be incomplete.
        </span>
      )}
    </div>
  );
};

const Legend: React.FC = () => (
  <div className="absolute bottom-3 left-3 bg-[#160D24]/95 backdrop-blur-sm rounded-md shadow-lg shadow-black/40 border border-slate-700 p-2 text-xs space-y-1">
    <div className="font-semibold text-slate-200">Legend</div>
    {(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'NONE'] as Severity[]).map((s) => (
      <div key={s} className="flex items-center gap-2">
        <span className="inline-block w-3 h-3 rounded-full" style={{ background: SEVERITY_COLOR[s] }} />
        <span className="text-slate-400">{s === 'NONE' ? 'No anomaly' : s}</span>
      </div>
    ))}
    <div className="flex items-center gap-2 pt-1 border-t border-slate-700">
      <span className="inline-block w-3 h-3 rounded-full border-2 border-dashed border-slate-400 bg-[#160D24]" />
      <span className="text-slate-400">Unknown IP (external)</span>
    </div>
    <div className="pt-1 border-t border-slate-700 font-semibold text-slate-200">Deception</div>
    <div className="flex items-center gap-2">
      <span className="inline-block w-3 h-3 rounded-full bg-[#160D24] border-2" style={{ borderColor: '#16A34A' }} />
      <span className="text-slate-400">Mirrored (decoy twin)</span>
    </div>
    <div className="flex items-center gap-2">
      <span className="inline-block w-3 h-3 rounded-full bg-[#160D24] border-2" style={{ borderColor: '#F43F5E' }} />
      <span className="text-slate-400">Exposed (no decoy)</span>
    </div>
  </div>
);

const DetailPanel: React.FC<{
  node: TopologyNode | null;
  anomalies: Anomaly[];
  graph: TopologyGraph | null;
  selectedWindow: TimeWindow | null;
}> = ({ node, anomalies, graph, selectedWindow }) => {
  // Build comm history for the selected node: recent anomalies + baseline edges.
  const history = useMemo(() => {
    if (!node) return [];
    const ip = node.ip;
    const rows: Array<{
      kind: 'anomaly' | 'baseline';
      ts?: number;
      peerLabel: string;
      peerIp?: string;
      protocol?: string;
      severity?: Severity;
      direction: 'out' | 'in' | 'peer';
      inWindow?: boolean;
      isNew?: boolean;
    }> = [];

    // Anomalies touching this node's IP
    if (ip) {
      for (const a of anomalies) {
        if (a.sourceIp !== ip && a.destinationIp !== ip) continue;
        const t = a.detectedAt ? new Date(a.detectedAt).getTime() : undefined;
        const isSrc = a.sourceIp === ip;
        const peerIp = isSrc ? a.destinationIp : a.sourceIp;
        const inWindow =
          selectedWindow && t !== undefined
            ? t >= selectedWindow.start && t <= selectedWindow.end
            : undefined;
        rows.push({
          kind: 'anomaly',
          ts: t,
          peerLabel: peerIp || 'Unknown',
          peerIp,
          protocol: a.protocol,
          severity: (a.severity as Severity) || 'INFO',
          direction: isSrc ? 'out' : 'in',
          inWindow,
        });
      }
    }

    // Baseline edges touching this node - shown at the bottom, undated
    if (graph) {
      for (const e of graph.edges) {
        if (!e.isBaseline) continue;
        if (e.source !== node.id && e.target !== node.id) continue;
        const peerId = e.source === node.id ? e.target : e.source;
        const peer = graph.nodes.find((n) => n.id === peerId);
        rows.push({
          kind: 'baseline',
          peerLabel: peer?.label || peerId,
          peerIp: peer?.ip,
          protocol: e.protocols[0],
          direction: 'peer',
        });
      }
    }

    // NEW flag: anomaly peers whose edge is marked isNewInWindow
    if (graph) {
      const newPeerIps = new Set<string>();
      for (const e of graph.edges) {
        if (!e.analytics?.isNewInWindow) continue;
        if (e.source !== node.id && e.target !== node.id) continue;
        const peerId = e.source === node.id ? e.target : e.source;
        const peer = graph.nodes.find((n) => n.id === peerId);
        if (peer?.ip) newPeerIps.add(peer.ip);
      }
      for (const r of rows) {
        if (r.kind === 'anomaly' && r.peerIp && newPeerIps.has(r.peerIp)) {
          r.isNew = true;
        }
      }
    }

    // Sort anomalies desc by ts, baseline rows after
    rows.sort((x, y) => {
      if (x.kind !== y.kind) return x.kind === 'anomaly' ? -1 : 1;
      return (y.ts ?? 0) - (x.ts ?? 0);
    });

    return rows.slice(0, 10);
  }, [node, anomalies, graph, selectedWindow]);

  if (!node) {
    return (
      <div className="bg-white rounded-lg shadow-sm border border-gray-200 p-4 text-sm text-gray-500">
        <div className="font-semibold text-gray-700 mb-1">Asset details</div>
        Click a node in the topology to inspect it. Nodes involved in anomalies are colored by severity.
      </div>
    );
  }

  const a = node.asset;
  const iconKey: AssetIconKey = node.isKnown
    ? detectAssetIconKey(a?.assetType, a?.assetCategory)
    : 'UNKNOWN';
  const ring = SEVERITY_COLOR[node.worstSeverity !== 'NONE' ? node.worstSeverity : node.criticality];
  return (
    <div className="bg-white rounded-lg shadow-sm border border-gray-200 p-4 text-sm space-y-3">
      <div className="flex items-start gap-3">
        <img
          src={makeIconDataUri(iconKey)}
          alt={ICON_LABEL[iconKey]}
          className="w-12 h-12 rounded-full flex-shrink-0"
          style={{ boxShadow: `0 0 0 3px ${ring}` }}
        />
        <div className="flex-1 min-w-0">
          <div className="text-xs uppercase text-gray-500">
            {node.isKnown ? ICON_LABEL[iconKey] : 'External / Unknown'}
          </div>
          <div className="text-base font-semibold text-gray-900 truncate">{node.label}</div>
          {node.ip && <div className="text-xs text-gray-500">IP: {node.ip}</div>}
        </div>
      </div>

      <div className="grid grid-cols-2 gap-2 text-xs">
        <Field label="Zone" value={ZONES[node.zone]?.label || node.zone} />
        <Field label="Purdue Level" value={PURDUE_LABELS[node.purdueLevel] || `L${node.purdueLevel}`} />
        <Field label="Criticality" value={node.criticality} />
        <Field label="Online" value={node.isOnline ? 'Yes' : 'No'} />
        <Field label="Anomalies" value={String(node.anomalyCount)} />
        {a?.assetType && <Field label="Type" value={a.assetType} />}
        {a?.manufacturer && <Field label="Vendor" value={a.manufacturer} />}
        {a?.model && <Field label="Model" value={a.model} />}
        {typeof a?.riskScore === 'number' && <Field label="Risk score" value={String(a.riskScore)} />}
        {typeof a?.vulnerabilityCount === 'number' && (
          <Field label="Vulnerabilities" value={String(a.vulnerabilityCount)} />
        )}
        {a?.location && <Field label="Location" value={a.location} />}
        {a?.department && <Field label="Department" value={a.department} />}
      </div>

      <NodeCommHistory rows={history} />
      {node.ip && <NodeDpiPanel ip={node.ip} />}
    </div>
  );
};

/**
 * Fetches real DPI events & function-code histogram for the selected node
 * from {@code /api/dpi/*}. Falls back silently when nothing has been
 * dissected yet (empty arrays). Surfaces the "rare command" signal by
 * highlighting function codes that represent less than 2% of the histogram.
 */
const NodeDpiPanel: React.FC<{ ip: string }> = ({ ip }) => {
  const [events, setEvents] = useState<DpiEvent[] | null>(null);
  const [stats, setStats] = useState<FunctionCodeStat[] | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    Promise.all([
      dpiService.recentForNode(ip, 10).catch(() => [] as DpiEvent[]),
      dpiService.nodeStats(ip).catch(() => [] as FunctionCodeStat[]),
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
  }, [ip]);

  const total = (stats || []).reduce((s, r) => s + (r.count || 0), 0);

  if (loading && !events) {
    return (
      <div className="pt-2 mt-2 border-t border-gray-100">
        <div className="text-[11px] uppercase tracking-wide text-gray-500 mb-1">DPI activity</div>
        <div className="text-xs text-gray-400">Loading…</div>
      </div>
    );
  }
  if (error) {
    return (
      <div className="pt-2 mt-2 border-t border-gray-100">
        <div className="text-[11px] uppercase tracking-wide text-gray-500 mb-1">DPI activity</div>
        <div className="text-xs text-gray-400">{error}</div>
      </div>
    );
  }
  if ((!events || events.length === 0) && (!stats || stats.length === 0)) {
    // Empty state is normal before any pcap with ICS traffic has been uploaded.
    return (
      <div className="pt-2 mt-2 border-t border-gray-100">
        <div className="text-[11px] uppercase tracking-wide text-gray-500 mb-1">DPI activity</div>
        <div className="text-xs text-gray-400 italic">
          No deep-packet events for this node yet. Upload a .pcap with Modbus/S7 traffic to populate.
        </div>
      </div>
    );
  }

  return (
    <div className="pt-2 mt-2 border-t border-gray-100 space-y-2">
      <div className="text-[11px] uppercase tracking-wide text-gray-500">DPI activity</div>

      {stats && stats.length > 0 && (
        <div>
          <div className="text-[10px] uppercase text-gray-400 mb-1">Function codes</div>
          <ul className="flex flex-wrap gap-1">
            {stats.slice(0, 8).map((s, idx) => {
              const pct = total > 0 ? (s.count / total) * 100 : 0;
              const isRare = total >= 20 && pct < 2;
              return (
                <li
                  key={`${s.protocol}-${s.functionCode}-${idx}`}
                  className={`text-[10px] rounded px-1.5 py-0.5 flex items-center gap-1 ${
                    isRare
                      ? 'bg-fuchsia-50 text-fuchsia-800 border border-fuchsia-200'
                      : 'bg-gray-100 text-gray-700'
                  }`}
                  title={`${s.protocol} ${s.functionCode} · ${s.count} PDU · ${pct.toFixed(1)}%`}
                >
                  <span className="font-mono">{s.functionCode}</span>
                  <span className="truncate max-w-[110px]">{s.functionName || ''}</span>
                  <span className="tabular-nums text-gray-500">×{s.count}</span>
                  {isRare && (
                    <span className="uppercase font-semibold text-fuchsia-700">rare</span>
                  )}
                </li>
              );
            })}
          </ul>
        </div>
      )}

      {events && events.length > 0 && (
        <div>
          <div className="text-[10px] uppercase text-gray-400 mb-1">
            Recent DPI events · last {events.length}
          </div>
          <ul className="space-y-1 max-h-44 overflow-y-auto pr-1">
            {events.map((e) => {
              const isOut = e.sourceIp === ip;
              const arrow = isOut ? '→' : '←';
              const peer = isOut ? e.destinationIp : e.sourceIp;
              const ts = e.eventTime ? formatRelativeTs(new Date(e.eventTime).getTime()) : '';
              const dot = e.isException ? '#F43F5E' : e.isWrite ? '#D97706' : '#16A34A';
              return (
                <li key={e.id} className="flex items-center gap-2 text-xs">
                  <span
                    className="inline-block w-2 h-2 rounded-full flex-shrink-0"
                    style={{ background: dot }}
                  />
                  <span className="text-gray-500 w-12 flex-shrink-0 tabular-nums">{ts}</span>
                  <span className="text-gray-400">{arrow}</span>
                  <span className="flex-1 min-w-0 truncate text-gray-800" title={e.summary || ''}>
                    {e.functionName || e.functionCode || e.protocol}
                    {e.registerAddress ? ` @ ${e.registerAddress}` : ''}
                    {e.value ? ` = ${e.value}` : ''}
                  </span>
                  <span className="text-[10px] uppercase text-gray-500 px-1 rounded bg-gray-100">
                    {e.protocol}
                  </span>
                  <span className="text-[10px] text-gray-400 truncate max-w-[90px]">{peer}</span>
                </li>
              );
            })}
          </ul>
        </div>
      )}
    </div>
  );
};

/**
 * Last 10 communication events touching the selected node. Anomalies are
 * listed newest first with severity dot and direction arrow; baseline comms
 * are appended as gray pills.
 */
const NodeCommHistory: React.FC<{
  rows: Array<{
    kind: 'anomaly' | 'baseline';
    ts?: number;
    peerLabel: string;
    peerIp?: string;
    protocol?: string;
    severity?: Severity;
    direction: 'out' | 'in' | 'peer';
    inWindow?: boolean;
    isNew?: boolean;
  }>;
}> = ({ rows }) => {
  if (rows.length === 0) {
    return (
      <div className="pt-2 mt-2 border-t border-gray-100">
        <div className="text-[11px] uppercase tracking-wide text-gray-500 mb-1">Recent comms</div>
        <div className="text-xs text-gray-400">No events in the current dataset.</div>
      </div>
    );
  }

  return (
    <div className="pt-2 mt-2 border-t border-gray-100">
      <div className="text-[11px] uppercase tracking-wide text-gray-500 mb-1">
        Recent comms · last {rows.length}
      </div>
      <ul className="space-y-1 max-h-60 overflow-y-auto pr-1">
        {rows.map((r, idx) => {
          const isBaseline = r.kind === 'baseline';
          const dot = isBaseline ? '#9CA3AF' : SEVERITY_COLOR[r.severity || 'NONE'];
          const arrow = r.direction === 'out' ? '→' : r.direction === 'in' ? '←' : '↔';
          const time = r.ts ? formatRelativeTs(r.ts) : '';
          return (
            <li
              key={idx}
              className={`flex items-center gap-2 text-xs rounded px-1.5 py-1 ${
                r.isNew ? 'bg-fuchsia-50' : r.inWindow ? 'bg-amber-50' : isBaseline ? 'bg-gray-50' : ''
              }`}
            >
              <span
                className="inline-block w-2 h-2 rounded-full flex-shrink-0"
                style={{ background: dot }}
              />
              <span className="text-gray-500 w-12 flex-shrink-0 tabular-nums">{time}</span>
              <span className="text-gray-400">{arrow}</span>
              <span className="flex-1 min-w-0 truncate text-gray-800">{r.peerLabel}</span>
              {r.protocol && (
                <span className="text-[10px] uppercase text-gray-500 px-1 rounded bg-gray-100">
                  {r.protocol}
                </span>
              )}
              {r.isNew && (
                <span className="text-[10px] font-semibold text-fuchsia-700 uppercase">new</span>
              )}
              {isBaseline && !r.isNew && (
                <span className="text-[10px] text-gray-400 italic">baseline</span>
              )}
            </li>
          );
        })}
      </ul>
    </div>
  );
};

/** "5m ago", "2h ago", etc. for the comm-history timestamps. */
const formatRelativeTs = (ms: number): string => {
  const diff = Date.now() - ms;
  if (diff < 0) return 'soon';
  const sec = Math.floor(diff / 1000);
  if (sec < 60) return `${sec}s`;
  const min = Math.floor(sec / 60);
  if (min < 60) return `${min}m`;
  const hr = Math.floor(min / 60);
  if (hr < 24) return `${hr}h`;
  const d = Math.floor(hr / 24);
  return `${d}d`;
};

const Field: React.FC<{ label: string; value: string }> = ({ label, value }) => (
  <div>
    <div className="text-[10px] uppercase text-gray-400">{label}</div>
    <div className="text-gray-800">{value}</div>
  </div>
);

const ZoneLegendOverlay: React.FC = () => (
  <div className="absolute top-3 right-3 z-20 bg-[#160D24]/95 backdrop-blur-sm rounded-md shadow-lg shadow-black/40 border border-slate-700 p-2 text-xs space-y-1">
    <div className="font-semibold text-slate-200">IEC 62443 Zones</div>
    {ZONE_ORDER.map((zid) => {
      const z = ZONES[zid];
      return (
        <div key={zid} className="flex items-center gap-2">
          <span
            className="inline-block w-3 h-3 rounded"
            style={{ background: z.background, border: `1.5px dashed ${z.accent}` }}
          />
          <span className="text-slate-300">{z.label}</span>
        </div>
      );
    })}
    <div className="pt-1 mt-1 border-t border-slate-700 text-[10px] text-slate-500 italic">
      Cross-zone edges are "conduits"
    </div>
  </div>
);

// --- vis-network adapters ---------------------------------------------------

const rank = (s: Severity) =>
  ({ NONE: 0, INFO: 1, LOW: 2, MEDIUM: 3, HIGH: 4, CRITICAL: 5 } as Record<Severity, number>)[s];

type NodeDeception = { applicable: boolean; mirrored: boolean; probed: boolean; assetId?: string };

// --- Zone-aggregated overview (Dragos / Claroty style) ----------------------
// Real OT networks have hundreds of endpoints; drawing them all is a hairball.
// The leaders collapse devices into zones and bundle every flow between two
// zones into one "conduit". These pure helpers build that aggregated graph.

interface ZoneAgg {
  zone: ZoneId;
  deviceCount: number;
  unknownCount: number;
  worstSeverity: Severity;
  intraCount: number;           // flow volume that stays inside the zone
  protocols: Set<string>;
}
interface Conduit {
  key: string;
  zoneA: ZoneId;
  zoneB: ZoneId;
  count: number;                // total flow volume across the boundary
  worstSeverity: Severity;
  protocols: Set<string>;
  hasAnomaly: boolean;
}

const worse = (a: Severity, b: Severity): Severity => (rank(a) >= rank(b) ? a : b);

/** Flow weight of an edge: anomaly records, else observed DPI volume, else 1. */
const edgeVolume = (e: TopologyEdge): number =>
  e.count > 0 ? e.count : (e.analytics?.totalCount ?? 1);

const formatCount = (n: number): string => {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}k`;
  return String(Math.round(n));
};

const aggregateZones = (graph: TopologyGraph): { zones: ZoneAgg[]; conduits: Conduit[] } => {
  const nodeZone = new Map<string, ZoneId>();
  const zAgg = new Map<ZoneId, ZoneAgg>();
  const ensure = (z: ZoneId): ZoneAgg => {
    let a = zAgg.get(z);
    if (!a) {
      a = { zone: z, deviceCount: 0, unknownCount: 0, worstSeverity: 'NONE', intraCount: 0, protocols: new Set() };
      zAgg.set(z, a);
    }
    return a;
  };

  for (const n of graph.nodes) {
    nodeZone.set(n.id, n.zone);
    const a = ensure(n.zone);
    a.deviceCount += 1;
    if (!n.isKnown) a.unknownCount += 1;
    a.worstSeverity = worse(a.worstSeverity, n.worstSeverity);
  }

  const condMap = new Map<string, Conduit>();
  for (const e of graph.edges) {
    const za = nodeZone.get(e.source);
    const zb = nodeZone.get(e.target);
    if (!za || !zb) continue;
    const vol = edgeVolume(e);
    if (za === zb) {
      const a = ensure(za);
      a.intraCount += vol;
      e.protocols.forEach((p) => a.protocols.add(p));
      continue;
    }
    const [x, y] = za < zb ? [za, zb] : [zb, za];
    const key = `${x}__${y}`;
    let c = condMap.get(key);
    if (!c) {
      c = { key, zoneA: x, zoneB: y, count: 0, worstSeverity: 'NONE', protocols: new Set(), hasAnomaly: false };
      condMap.set(key, c);
    }
    c.count += vol;
    c.worstSeverity = worse(c.worstSeverity, e.severity);
    e.protocols.forEach((p) => c!.protocols.add(p));
    if (!e.isBaseline && e.count > 0) c.hasAnomaly = true;
  }

  const zones = ZONE_ORDER.filter((z) => zAgg.has(z)).map((z) => zAgg.get(z)!);
  return { zones, conduits: Array.from(condMap.values()) };
};

// Crisp, Claroty-style zone overview rendered as SVG (not vis-network). For the
// handful of IEC 62443 zones a deterministic card ladder reads far cleaner than
// a force-directed graph: each zone is a card on its Purdue rung, inter-zone
// traffic is a single conduit (width = volume, color = risk), and clicking a
// card drills into that zone's devices.
const sevWord = (s: Severity): string => (s === 'NONE' ? 'normal' : s.toLowerCase());

const ZoneOverviewSvg: React.FC<{
  zones: ZoneAgg[];
  conduits: Conduit[];
  onFocusZone: (z: ZoneId) => void;
}> = ({ zones, conduits, onFocusZone }) => {
  if (zones.length === 0) {
    return (
      <div className="h-full flex items-center justify-center text-gray-400 text-sm">
        No zones to display for the current filters.
      </div>
    );
  }

  const VB_W = 680;
  const TOP_Y = 70;
  const LANE_GAP = 95;
  const CARD_X = 150;
  const CARD_W = 330;
  const CARD_RIGHT = CARD_X + CARD_W; // 480
  const CARD_H = 52;

  const centerY = (laneIndex: number) => TOP_Y + laneIndex * LANE_GAP;
  const laneOf = new Map<ZoneId, number>();
  zones.forEach((z, i) => laneOf.set(z.zone, i));

  const lastCenter = centerY(zones.length - 1);
  const cardBottom = lastCenter + CARD_H / 2;
  const legendY = cardBottom + 40;
  const VB_H = legendY + 22;

  const purdueTag: Record<ZoneId, string> = {
    EXTERNAL: 'Level 5',
    DMZ: 'DMZ',
    ENTERPRISE: 'Level 3–4',
    CONTROL: 'Level 1–2',
    FIELD: 'Level 0',
  };

  return (
    <svg width="100%" height="100%" viewBox={`0 0 ${VB_W} ${VB_H}`} preserveAspectRatio="xMidYMid meet"
         style={{ fontFamily: 'Inter, system-ui, sans-serif' }}>
      <style>{`
        .zone-ov-card { cursor: pointer; }
        .zone-ov-card:hover .zone-ov-rect { stroke: #E2E8F0; stroke-width: 1.5; }
      `}</style>

      <text x="40" y="38" fontSize="12" fill="#94A3B8">
        Zone overview · click a zone to drill into its devices
      </text>

      {/* Conduits first so cards sit on top of the line ends */}
      {conduits.map((c) => {
        const la = laneOf.get(c.zoneA);
        const lb = laneOf.get(c.zoneB);
        if (la === undefined || lb === undefined) return null;
        const y1 = centerY(la);
        const y2 = centerY(lb);
        const ymid = (y1 + y2) / 2;
        const dist = Math.abs(la - lb);
        const bulgeX = Math.min(645, CARD_RIGHT + 35 + (dist - 1) * 45);
        const apexX = (CARD_RIGHT + bulgeX) / 2;
        const color = c.hasAnomaly ? SEVERITY_COLOR[c.worstSeverity] : '#3A2B52';
        const width = Math.max(2, Math.min(9, 1 + Math.log2(1 + c.count) * 0.9));
        return (
          <g key={c.key}>
            <path
              d={`M${CARD_RIGHT} ${y1} Q${bulgeX} ${ymid} ${CARD_RIGHT} ${y2}`}
              fill="none"
              stroke={color}
              strokeWidth={width}
              strokeLinecap="round"
              strokeDasharray={c.hasAnomaly ? undefined : '6 5'}
            />
            <rect x={apexX - 24} y={ymid - 9} width={48} height={18} rx={9}
                  fill="#160D24" stroke={color} strokeWidth={0.75} />
            <text x={apexX} y={ymid + 4} fontSize="11" textAnchor="middle"
                  fill={c.hasAnomaly ? color : '#94A3B8'}>
              {formatCount(c.count)}
            </text>
          </g>
        );
      })}

      {/* Zone cards */}
      {zones.map((z) => {
        const cy = centerY(laneOf.get(z.zone)!);
        const def = ZONES[z.zone];
        const dot = SEVERITY_COLOR[z.worstSeverity];
        const risky = rank(z.worstSeverity) >= rank('HIGH');
        return (
          <g key={z.zone} className="zone-ov-card" onClick={() => onFocusZone(z.zone)}>
            <text x="40" y={cy + 4} fontSize="12" fill="#64748B">{purdueTag[z.zone]}</text>
            <rect className="zone-ov-rect" x={CARD_X} y={cy - CARD_H / 2} width={CARD_W} height={CARD_H}
                  rx={12} fill="#160D24" stroke={risky ? dot : '#2A1E3C'} strokeWidth={risky ? 1.5 : 0.75} />
            {/* left accent bar in the zone's own color */}
            <rect x={CARD_X} y={cy - CARD_H / 2} width={4} height={CARD_H} rx={2} fill={def.accent} />
            <circle cx={CARD_X + 26} cy={cy} r={6} fill={dot} />
            <text x={CARD_X + 44} y={cy - 6} fontSize="14" fontWeight={500} fill="#E2E8F0">{def.label}</text>
            <text x={CARD_X + 44} y={cy + 13} fontSize="12" fill="#94A3B8">
              {z.deviceCount} asset{z.deviceCount === 1 ? '' : 's'}{z.unknownCount ? ` · ${z.unknownCount} unknown` : ''}
            </text>
            <text x={CARD_RIGHT - 16} y={cy + 4} fontSize="12" textAnchor="end" fill={dot}>
              {sevWord(z.worstSeverity)}
            </text>
          </g>
        );
      })}

      {/* Legend */}
      <line x1="40" y1={legendY} x2="72" y2={legendY} stroke="#3A2B52" strokeWidth={5} strokeDasharray="6 5" strokeLinecap="round" />
      <text x="80" y={legendY + 4} fontSize="12" fill="#94A3B8">width = traffic volume</text>
      <line x1="300" y1={legendY} x2="332" y2={legendY} stroke="#F43F5E" strokeWidth={4} strokeLinecap="round" />
      <text x="340" y={legendY + 4} fontSize="12" fill="#94A3B8">solid = carries anomalies</text>
    </svg>
  );
};

const buildVisNode = (n: TopologyNode, mode: ViewMode, dec?: NodeDeception) => {
  const tone = n.worstSeverity !== 'NONE' ? n.worstSeverity : n.criticality;
  // Deception coverage is the primary lens on this map: a mirrored asset gets a
  // green ring, an exposed ICS asset (real device, no decoy) a red ring - so
  // coverage gaps read spatially. Non-ICS / unknown nodes keep the severity ring.
  let ringColor = SEVERITY_COLOR[tone];
  let decWidth: number | null = null;
  if (dec && dec.applicable) {
    ringColor = dec.mirrored ? '#16A34A' : '#F43F5E';
    decWidth = dec.mirrored ? 3 : 4;
  }

  // Pick an icon from the asset type; fall back to UNKNOWN for external IPs.
  const iconKey: AssetIconKey = n.isKnown
    ? detectAssetIconKey(n.asset?.assetType, n.asset?.assetCategory)
    : 'UNKNOWN';
  // Dark Claroty-style chip: online = deep navy, offline = dimmer. The glyph
  // ink is light so the icon reads on the dark chip and the dark map canvas.
  const background = n.isOnline ? '#160D24' : '#0F0A18';
  const imageUri = makeIconDataUri(iconKey, { background, stroke: '#CBD5E1' });

  // Compact label "vendor · .lastOctet" (e.g. "Apple · .234"). The full
  // vendor/model name lives in the node tooltip and the detail panel; long
  // auto-discovered names overlap badly on the map otherwise.
  const lastOctet = n.ip && n.ip.includes('.') ? n.ip.slice(n.ip.lastIndexOf('.') + 1) : '';
  const vendorRaw = n.asset?.manufacturer || '';
  const vendorShort = vendorRaw
    .replace(/,?\s*(inc\.?|corp\.?|corporation|ltd\.?|co\.?|llc|gmbh|s\.a\.?)$/i, '')
    .trim()
    .slice(0, 16);
  const shortLabel = vendorShort
    ? `${vendorShort} · .${lastOctet}`
    : (n.ip || n.label);

  return {
    id: n.id,
    label: shortLabel,
    // Only emit `level` in Purdue mode - hierarchical layout uses it; in
    // zones mode physics is running and `level` would just pin nodes.
    //
    // vis-network hierarchical + direction:'DU' convention: rows are ordered
    // by `level` *ascending from bottom to top* - level 0 sits at the bottom
    // and higher level values climb upward. We want L0 (field devices like the
    // cooling pump) on the bottom and L5 (DMZ/external) on top, so we map
    // Purdue level directly to vis-network level without inverting it.
    // (An earlier version used `5 - n.purdueLevel` which inverted everything
    //  - that made the Cooling Pump drift up near L4/L5, nowhere near the
    //  plant floor where it belongs.)
    //
    // `fixed.y` pins the vertical position once the hierarchical layout has
    // placed the node, so zoom/drag events can't drift it into a neighbour
    // band. X stays free so the user can still reposition horizontally when
    // inspecting the graph.
    ...(mode === 'purdue' ? { level: n.purdueLevel, fixed: { x: false, y: true } } : {}),
    // Pass a zone hint through so the zones-view drawer can group by it.
    group: n.zone,
    shape: 'circularImage',
    image: imageUri,
    brokenImage: makeIconDataUri('DEFAULT', { background, stroke: '#CBD5E1' }),
    color: {
      background,
      border: ringColor,
      highlight: { background: '#211234', border: '#FFFFFF' },
    },
    // vis-network reads `shapeProperties.borderDashes` unconditionally later
    // on, so these keys must always exist. `useBorderWithImage` makes the
    // severity-colored ring visible on circularImage nodes.
    shapeProperties: {
      borderDashes: n.isKnown ? false : [5, 5],
      useBorderWithImage: true,
    },
    title: buildNodeTooltip(n),
    borderWidth: decWidth ?? (n.worstSeverity === 'CRITICAL' ? 4 : 2.5),
    size: n.worstSeverity === 'CRITICAL' ? 28 : 24,
    // Soft depth + a readable label chip so names stay legible over the zone
    // bands (Claroty-style map polish).
    shadow: { enabled: true, color: 'rgba(0,0,0,0.55)', size: 14, x: 0, y: 4 },
    font: {
      size: 11,
      color: '#9FB0C6',
      face: 'Inter, system-ui, sans-serif',
      // Light label with a dark halo so it stays legible over the dark bands.
      background: undefined,
      strokeWidth: 3,
      strokeColor: '#0A0711',
      vadjust: 4,
    },
    opacity: 1,
  };
};

const buildVisEdge = (e: TopologyEdge, mode: ViewMode) => {
  const isConduit = Boolean(e.isConduit);
  const isNew = Boolean(e.analytics?.isNewInWindow);
  const color = isNew
    ? '#C026D3' // fuchsia - never-seen-before communication in baseline
    : e.isBaseline ? '#3A2B52' // muted dark slate - baseline recedes on the dark canvas, anomalies pop
    : SEVERITY_COLOR[e.severity];

  // Thickness: severity sets the floor; windowCount bumps it further so busy
  // edges read as "heavy traffic" while rare probes stay thin.
  const severityWeight =
    e.severity === 'CRITICAL' ? 3
    : e.severity === 'HIGH' ? 2.2
    : e.isBaseline ? 1
    : 1.4;
  const activityBonus = Math.min(2.5, Math.log2(1 + (e.analytics?.windowCount ?? 0)) * 0.8);
  let width = severityWeight + activityBonus;
  if (mode === 'zones' && isConduit) width += 0.8;
  if (isNew) width += 0.6;

  // --- Label --------------------------------------------------------------
  // In zones mode we show the protocol on every cross-zone edge. For NEW
  // edges we always show a "NEW" prefix so the viewer can immediately see
  // which comms are unprecedented.
  const protoLabel = e.protocols[0];
  const showProto = mode === 'zones' && isConduit && !!protoLabel;
  let label: string | undefined;
  if (isNew) {
    label = protoLabel ? `⚑ NEW · ${protoLabel}` : '⚑ NEW';
  } else if (showProto) {
    label = e.count > 1 ? `${protoLabel} ×${e.count}` : protoLabel;
  } else if (e.count > 1) {
    label = `×${e.count}`;
  }

  return {
    id: e.id,
    from: e.source,
    to: e.target,
    color: { color, highlight: '#E2E8F0', opacity: e.isBaseline ? 0.9 : 0.95 },
    width,
    dashes: e.isBaseline ? [4, 5] : (e.severity === 'INFO' ? [2, 2] : false),
    label,
    font: isNew
      ? { size: 11, color: '#E879F9', background: 'rgba(10,7,17,0.85)', strokeWidth: 0, align: 'middle', bold: true }
      : showProto
        ? { size: 10, color: '#FCA5A5', background: 'rgba(10,7,17,0.85)', strokeWidth: 0, align: 'middle' }
        : { size: 10, color: '#94A3B8', strokeWidth: 3, strokeColor: '#0A0711', align: 'middle' },
    title: buildEdgeTooltip(e),
  };
};

const buildEdgeTooltip = (e: TopologyEdge): string => {
  const a = e.analytics;
  const isNew = Boolean(a?.isNewInWindow);
  const baseColor = isNew
    ? '#C026D3'
    : e.isBaseline
      ? '#9CA3AF'
      : SEVERITY_COLOR[e.severity];

  const header = isNew
    ? `<b style="color:#86198F">⚑ NEW COMMUNICATION</b>`
    : e.isBaseline
      ? '<b style="color:#4B5563">Baseline traffic</b>'
      : `<b style="color:${baseColor}">${e.severity}</b>`;

  const lines: string[] = [header];
  if (e.protocols.length) lines.push(`Protocol: ${escapeHtml(e.protocols.join(', '))}`);
  if (e.isConduit) lines.push('<span style="color:#B45309">Cross-zone conduit</span>');
  if (e.count > 0) lines.push(`Anomaly records: ${e.count}`);

  // Baseline / window split
  if (a && (a.baselineCount + a.windowCount + a.totalCount) > 0) {
    lines.push(
      `<span style="color:#6B7280;font-size:10px">` +
        `baseline ${a.baselineCount} · window ${a.windowCount} · total ${a.totalCount}` +
      `</span>`
    );
  }

  // SVG mini-sparkline
  const sparkSvg = buildSparklineSvg(a, baseColor, isNew);
  if (sparkSvg) lines.push(sparkSvg);

  // Suspicious-traffic hint - flags NEW, HIGH/CRITICAL, or cross-zone edges.
  // The truly "rare function code" verdict comes from the DPI modal, which
  // has access to the backend histogram; here we only nudge the user to
  // open it.
  const suspicious =
    isNew || e.severity === 'CRITICAL' || e.severity === 'HIGH' || Boolean(e.isConduit);
  if (suspicious) {
    lines.push(
      `<span style="color:#86198F;font-size:10px;font-weight:600;text-transform:uppercase">⚠ Examine DPI</span>`
    );
  }
  lines.push(
    `<span style="color:#9CA3AF;font-size:10px">Double-click edge for DPI detail</span>`
  );

  return lines.join('<br/>');
};

/**
 * Build an inline SVG sparkline for the edge tooltip. Bars are colored by
 * whether their bucket falls in the baseline period, the selected window,
 * or outside both.
 */
const buildSparklineSvg = (
  a: EdgeAnalytics | undefined,
  accentColor: string,
  isNew: boolean,
): string => {
  if (!a || !a.sparkline || a.sparkline.length === 0) return '';
  const buckets = a.sparkline;
  const n = buckets.length;

  const WIDTH = 168;
  const HEIGHT = 36;
  const PAD_X = 2;
  const PAD_TOP = 4;
  const PAD_BOTTOM = 8;
  const barAreaW = WIDTH - PAD_X * 2;
  const barAreaH = HEIGHT - PAD_TOP - PAD_BOTTOM;
  const barW = Math.max(1, barAreaW / n - 1);

  const max = Math.max(1, ...buckets);

  const [bStart, bEnd] = a.baselineBucketRange ?? [0, 0];
  const [wStart, wEnd] = a.windowBucketRange ?? [0, 0];

  const BASELINE_COLOR = '#CBD5E1'; // slate-300
  const WINDOW_COLOR = isNew ? '#C026D3' : accentColor;
  const NEUTRAL_COLOR = '#E5E7EB';  // gray-200

  const bars: string[] = [];
  for (let i = 0; i < n; i++) {
    const v = buckets[i];
    const h = v === 0 ? 1.5 : Math.max(2, (v / max) * barAreaH);
    const x = PAD_X + i * (barW + 1);
    const y = PAD_TOP + (barAreaH - h);
    let color = NEUTRAL_COLOR;
    if (i >= wStart && i < wEnd) color = WINDOW_COLOR;
    else if (i >= bStart && i < bEnd) color = BASELINE_COLOR;
    const opacity = v === 0 ? 0.45 : 1;
    bars.push(
      `<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${barW.toFixed(1)}" height="${h.toFixed(1)}" fill="${color}" opacity="${opacity}" rx="0.5"/>`
    );
  }

  // Baseline-end divider line
  const baselineEndX = PAD_X + bEnd * (barW + 1);
  const divider =
    bEnd > 0 && bEnd < n
      ? `<line x1="${baselineEndX.toFixed(1)}" y1="${PAD_TOP - 1}" x2="${baselineEndX.toFixed(1)}" y2="${HEIGHT - PAD_BOTTOM + 1}" stroke="#0F766E" stroke-width="1" stroke-dasharray="2,2"/>`
      : '';

  // Tiny legend row under the bars
  const legendY = HEIGHT - 1;
  const legend = [
    `<text x="${PAD_X}" y="${legendY}" font-size="8" fill="#64748B" font-family="Inter,system-ui,sans-serif">baseline</text>`,
    `<text x="${(WIDTH - PAD_X).toFixed(1)}" y="${legendY}" font-size="8" fill="#64748B" font-family="Inter,system-ui,sans-serif" text-anchor="end">now</text>`,
  ].join('');

  return (
    `<svg xmlns="http://www.w3.org/2000/svg" width="${WIDTH}" height="${HEIGHT}" ` +
    `viewBox="0 0 ${WIDTH} ${HEIGHT}" style="display:block;margin-top:4px">` +
    `<rect x="0" y="0" width="${WIDTH}" height="${HEIGHT - PAD_BOTTOM + 2}" fill="#F8FAFC" rx="3"/>` +
    bars.join('') +
    divider +
    legend +
    `</svg>`
  );
};

/**
 * Paint IEC 62443 zone rectangles on the vis-network canvas, under the
 * edges/nodes. Each zone's bounding box is computed from the current
 * positions of its member nodes.
 */
const drawZoneBackdrops = (
  ctx: CanvasRenderingContext2D,
  network: Network,
  nodes: TopologyNode[],
) => {
  // Group node ids by zone
  const byZone: Record<string, string[]> = {};
  for (const n of nodes) {
    (byZone[n.zone] ||= []).push(n.id);
  }

  const PAD = 42;
  const RADIUS = 22;

  // Render in ZONE_ORDER so the legend order matches z-order (External painted first)
  for (const zoneId of ZONE_ORDER) {
    const ids = byZone[zoneId];
    if (!ids || ids.length === 0) continue;
    const zone = ZONES[zoneId];
    // getPositions returns { id: {x,y} } in graph coordinates
    const positions = network.getPositions(ids);
    const xs: number[] = [];
    const ys: number[] = [];
    for (const id of ids) {
      const p = positions[id];
      if (p && typeof p.x === 'number') { xs.push(p.x); ys.push(p.y); }
    }
    if (xs.length === 0) continue;

    const minX = Math.min(...xs) - PAD;
    const maxX = Math.max(...xs) + PAD;
    const minY = Math.min(...ys) - PAD;
    const maxY = Math.max(...ys) + PAD;
    const w = maxX - minX;
    const h = maxY - minY;

    // Rounded rect
    ctx.save();
    ctx.beginPath();
    const r = Math.min(RADIUS, w / 2, h / 2);
    ctx.moveTo(minX + r, minY);
    ctx.lineTo(maxX - r, minY);
    ctx.quadraticCurveTo(maxX, minY, maxX, minY + r);
    ctx.lineTo(maxX, maxY - r);
    ctx.quadraticCurveTo(maxX, maxY, maxX - r, maxY);
    ctx.lineTo(minX + r, maxY);
    ctx.quadraticCurveTo(minX, maxY, minX, maxY - r);
    ctx.lineTo(minX, minY + r);
    ctx.quadraticCurveTo(minX, minY, minX + r, minY);
    ctx.closePath();
    ctx.fillStyle = zone.background;
    ctx.fill();
    ctx.lineWidth = 1.5;
    ctx.setLineDash([6, 4]);
    ctx.strokeStyle = zone.accent;
    ctx.stroke();
    ctx.setLineDash([]);

    // Zone label badge (top-left corner, inside the rect)
    const labelText = zone.label.toUpperCase();
    ctx.font = 'bold 11px Inter, system-ui, sans-serif';
    const textW = ctx.measureText(labelText).width;
    const badgeX = minX + 10;
    const badgeY = minY + 8;
    const badgeW = textW + 14;
    const badgeH = 18;
    ctx.fillStyle = zone.accent;
    ctx.beginPath();
    ctx.moveTo(badgeX + 4, badgeY);
    ctx.lineTo(badgeX + badgeW - 4, badgeY);
    ctx.quadraticCurveTo(badgeX + badgeW, badgeY, badgeX + badgeW, badgeY + 4);
    ctx.lineTo(badgeX + badgeW, badgeY + badgeH - 4);
    ctx.quadraticCurveTo(badgeX + badgeW, badgeY + badgeH, badgeX + badgeW - 4, badgeY + badgeH);
    ctx.lineTo(badgeX + 4, badgeY + badgeH);
    ctx.quadraticCurveTo(badgeX, badgeY + badgeH, badgeX, badgeY + badgeH - 4);
    ctx.lineTo(badgeX, badgeY + 4);
    ctx.quadraticCurveTo(badgeX, badgeY, badgeX + 4, badgeY);
    ctx.closePath();
    ctx.fill();
    ctx.fillStyle = '#FFFFFF';
    ctx.textBaseline = 'middle';
    ctx.fillText(labelText, badgeX + 7, badgeY + badgeH / 2 + 0.5);
    ctx.restore();
  }
};

/**
 * Trace a rounded rectangle path on the given context. Per-corner toggles let
 * the caller round only specific corners (e.g. for "split" badges where two
 * shapes butt up against each other).
 */
const roundRect = (
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  w: number,
  h: number,
  r: number,
  corners: { tl?: boolean; tr?: boolean; br?: boolean; bl?: boolean } = {
    tl: true, tr: true, br: true, bl: true,
  },
) => {
  const rTL = corners.tl ? r : 0;
  const rTR = corners.tr ? r : 0;
  const rBR = corners.br ? r : 0;
  const rBL = corners.bl ? r : 0;
  ctx.beginPath();
  ctx.moveTo(x + rTL, y);
  ctx.lineTo(x + w - rTR, y);
  if (rTR) ctx.quadraticCurveTo(x + w, y, x + w, y + rTR);
  ctx.lineTo(x + w, y + h - rBR);
  if (rBR) ctx.quadraticCurveTo(x + w, y + h, x + w - rBR, y + h);
  ctx.lineTo(x + rBL, y + h);
  if (rBL) ctx.quadraticCurveTo(x, y + h, x, y + h - rBL);
  ctx.lineTo(x, y + rTL);
  if (rTL) ctx.quadraticCurveTo(x, y, x + rTL, y);
  ctx.closePath();
};

/**
 * Paint Purdue level bands on the vis-network canvas, under the edges/nodes.
 * Each band's vertical extent is derived from the current Y positions of the
 * nodes assigned to that level. Because the bands share the canvas transform
 * with the nodes, zoom and pan can no longer misalign them.
 *
 * The band spans the full visible width (extended well beyond the node bbox
 * on both sides) so it reads as a continuous horizontal stripe even when the
 * user pans sideways.
 */
const drawPurdueBands = (
  ctx: CanvasRenderingContext2D,
  network: Network,
  nodes: TopologyNode[],
) => {
  // Group node ids by Purdue level.
  const byLevel: Record<number, string[]> = {};
  for (const n of nodes) {
    (byLevel[n.purdueLevel] ||= []).push(n.id);
  }
  const levels = Object.keys(byLevel).map(Number).sort((a, b) => a - b);
  if (levels.length === 0) return;

  // Gather every node position once so we can compute a generous horizontal
  // span (min/max X across the whole graph) to paint bands onto.
  const allIds = nodes.map((n) => n.id);
  const allPos = network.getPositions(allIds);
  let gMinX = Infinity;
  let gMaxX = -Infinity;
  for (const id of allIds) {
    const p = allPos[id];
    if (p && typeof p.x === 'number') {
      if (p.x < gMinX) gMinX = p.x;
      if (p.x > gMaxX) gMaxX = p.x;
    }
  }
  if (!Number.isFinite(gMinX)) return;
  const SIDE_PAD = 2000; // extend well off-canvas - panning won't reveal a seam
  const bandLeft = gMinX - SIDE_PAD;
  const bandRight = gMaxX + SIDE_PAD;

  // Compute each level's vertical center from its member nodes. Hierarchical
  // layout puts every node on a level at the same Y, so averaging is safe and
  // robust to edge cases (e.g. a level with a single node).
  const centers: { level: number; y: number }[] = [];
  for (const lvl of levels) {
    const ids = byLevel[lvl];
    const ys: number[] = [];
    for (const id of ids) {
      const p = allPos[id];
      if (p && typeof p.y === 'number') ys.push(p.y);
    }
    if (ys.length === 0) continue;
    const avg = ys.reduce((a, b) => a + b, 0) / ys.length;
    centers.push({ level: lvl, y: avg });
  }
  if (centers.length === 0) return;

  // Band vertical extent is halfway to the neighbouring level; the outermost
  // bands extend by the same step so the top/bottom aren't cropped.
  const DEFAULT_STEP = 120; // matches levelSeparation in the layout options
  const steps: number[] = centers.map((c, i) => {
    const prev = centers[i - 1];
    const next = centers[i + 1];
    const dPrev = prev ? Math.abs(c.y - prev.y) : DEFAULT_STEP;
    const dNext = next ? Math.abs(next.y - c.y) : DEFAULT_STEP;
    return Math.max(dPrev, dNext);
  });

  for (let i = 0; i < centers.length; i++) {
    const { level, y } = centers[i];
    const step = steps[i];
    const half = step / 2;
    const top = y - half;
    const bottom = y + half;
    const h = bottom - top;

    // Fill
    ctx.save();
    ctx.fillStyle = BAND_BG[level] || 'rgba(148, 163, 184, 0.05)';
    ctx.fillRect(bandLeft, top, bandRight - bandLeft, h);

    // Top and bottom dashed dividers, dimmed.
    const accent = BAND_ACCENT[level] || '#94A3B8';
    ctx.strokeStyle = accent;
    ctx.globalAlpha = 0.35;
    ctx.lineWidth = 1;
    ctx.setLineDash([6, 4]);
    ctx.beginPath();
    ctx.moveTo(bandLeft, top);
    ctx.lineTo(bandRight, top);
    ctx.moveTo(bandLeft, bottom);
    ctx.lineTo(bandRight, bottom);
    ctx.stroke();
    ctx.setLineDash([]);
    ctx.globalAlpha = 1;

    // -- Pill badge label ---------------------------------------------------
    // Painted onto the canvas so it zooms/pans with the band. Two-part design:
    //   [ L1 ]  Basic Control
    //    ^^      ^^^^^^^^^^^^^
    //    accent  white-on-slate pill body
    // Gives strong visual hierarchy (the level number reads instantly) and a
    // consistent visual language with the zone badges.
    const levelTag = `L${level}`;
    const nameText = (PURDUE_SHORT[level] || '').trim();

    ctx.font = 'bold 12px Inter, system-ui, sans-serif';
    const tagW = ctx.measureText(levelTag).width;
    ctx.font = '600 11px Inter, system-ui, sans-serif';
    const nameW = nameText ? ctx.measureText(nameText).width : 0;

    const padX = 9;
    const tagSegW = tagW + padX * 2;       // accent square hugging "L1"
    const nameSegW = nameText ? nameW + padX * 2 : 0;
    const badgeH = 22;
    const radius = 6;
    const totalW = tagSegW + nameSegW;
    // Anchor the badge so its right edge sits a comfortable gap to the left of
    // the leftmost node. Falls back gracefully on narrow viewports.
    const badgeRight = gMinX - 32;
    const badgeX = badgeRight - totalW;
    const badgeY = y - badgeH / 2;

    // Subtle drop shadow for separation from the band fill.
    ctx.save();
    ctx.shadowColor = 'rgba(15, 23, 42, 0.18)';
    ctx.shadowBlur = 6;
    ctx.shadowOffsetY = 1;

    // Body (right segment): dark slate pill, full rounded rect - drawn first
    // so the accent tag overlaps cleanly on the left.
    ctx.fillStyle = '#170E24';
    roundRect(ctx, badgeX, badgeY, totalW, badgeH, radius);
    ctx.fill();
    ctx.shadowColor = 'transparent';
    ctx.shadowBlur = 0;
    ctx.shadowOffsetY = 0;

    // Accent tag (left segment): solid colored block, only the left corners
    // rounded so it butts against the body cleanly.
    ctx.fillStyle = accent;
    roundRect(ctx, badgeX, badgeY, tagSegW, badgeH, radius, {
      tl: true, bl: true, tr: false, br: false,
    });
    ctx.fill();

    // Hairline accent on the right edge of the body for a polished finish.
    ctx.strokeStyle = 'rgba(255, 255, 255, 0.06)';
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(badgeX + tagSegW, badgeY + 3);
    ctx.lineTo(badgeX + tagSegW, badgeY + badgeH - 3);
    ctx.stroke();

    // Tag text (white on accent)
    ctx.fillStyle = '#FFFFFF';
    ctx.font = 'bold 12px Inter, system-ui, sans-serif';
    ctx.textBaseline = 'middle';
    ctx.textAlign = 'center';
    ctx.fillText(levelTag, badgeX + tagSegW / 2, badgeY + badgeH / 2 + 0.5);

    // Name text (light slate on dark body)
    if (nameText) {
      ctx.fillStyle = '#E2E8F0';
      ctx.font = '600 11px Inter, system-ui, sans-serif';
      ctx.textAlign = 'center';
      ctx.fillText(
        nameText,
        badgeX + tagSegW + nameSegW / 2,
        badgeY + badgeH / 2 + 0.5,
      );
    }
    ctx.restore();

    ctx.restore();
  }
};

const buildNodeTooltip = (n: TopologyNode): string => {
  const lines = [
    `<b>${escapeHtml(n.label)}</b>`,
    n.ip ? `IP: ${escapeHtml(n.ip)}` : '',
    `Zone: ${escapeHtml(ZONES[n.zone]?.label || n.zone)}`,
    `Purdue: ${PURDUE_LABELS[n.purdueLevel] || `L${n.purdueLevel}`}`,
    `Criticality: ${n.criticality}`,
    `Anomalies: ${n.anomalyCount}`,
    n.isKnown ? '' : 'External / Unknown IP',
  ].filter(Boolean);
  return lines.join('<br/>');
};

const escapeHtml = (s: string) =>
  s.replace(/[&<>"]/g, (c) =>
    c === '&' ? '&amp;' :
    c === '<' ? '&lt;' :
    c === '>' ? '&gt;' : '&quot;'
  );

export default NetworkTopology;
