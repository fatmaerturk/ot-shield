import api from './api';
import anomalyService, { Anomaly } from './anomalyService';
import dpiService from './dpiService';

/**
 * Topology service - derives a live network graph (nodes + edges) from
 * the existing assets and anomalies APIs. No new backend endpoint required.
 *
 * Node  = Asset (or unknown IP seen in an anomaly but not in asset inventory)
 * Edge  = Observed communication between two IPs (currently sourced from
 *         anomaly records; each edge is colored by the highest severity
 *         anomaly observed between those two endpoints).
 */

// --- Types coming back from the backend -------------------------------------

export interface BackendAsset {
  id: string;
  name?: string;
  ipAddress?: string;
  macAddress?: string;
  assetType?: string;
  assetCategory?: string;
  purdueLevel?: string; // enum: LEVEL_0 .. LEVEL_5
  manufacturer?: string;
  model?: string;
  hostname?: string;
  location?: string;
  department?: string;
  criticalityLevel?: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | string;
  riskScore?: number;
  vulnerabilityCount?: number;
  isActive?: boolean;
  isOnline?: boolean;
}

export interface PageResponse<T> {
  content: T[];
  totalElements?: number;
  totalPages?: number;
  size?: number;
  number?: number;
}

// --- Graph model that the UI consumes ---------------------------------------

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO' | 'NONE';

/**
 * IEC 62443 inspired security zones - coarser grouping than Purdue levels,
 * used for segmentation visualization. A zone groups one or more Purdue
 * levels that share the same trust boundary.
 */
export type ZoneId =
  | 'EXTERNAL'    // untrusted Internet
  | 'DMZ'         // industrial DMZ / perimeter
  | 'ENTERPRISE'  // corporate IT + operations (L3-L4)
  | 'CONTROL'     // supervisory + basic control (L1-L2)
  | 'FIELD';      // field devices (L0)

export interface ZoneDef {
  id: ZoneId;
  label: string;
  short: string;
  /** Background tint used when drawing the zone rectangle */
  background: string;
  /** Stroke color for zone border and label badge */
  accent: string;
  /** Purdue levels that map to this zone (used for auto-assignment) */
  purdueLevels: number[];
}

export const ZONES: Record<ZoneId, ZoneDef> = {
  EXTERNAL:   { id: 'EXTERNAL',   label: 'Untrusted External',       short: 'External',      background: 'rgba(239, 68, 68, 0.08)',  accent: '#DC2626', purdueLevels: [5] },
  DMZ:        { id: 'DMZ',        label: 'Industrial DMZ',           short: 'DMZ',           background: 'rgba(245, 158, 11, 0.10)', accent: '#D97706', purdueLevels: [5] },
  ENTERPRISE: { id: 'ENTERPRISE', label: 'Enterprise & Operations',  short: 'Enterprise',    background: 'rgba(59, 130, 246, 0.08)', accent: '#2563EB', purdueLevels: [3, 4] },
  CONTROL:    { id: 'CONTROL',    label: 'Control & Supervisory',    short: 'Control',       background: 'rgba(99, 102, 241, 0.08)', accent: '#4F46E5', purdueLevels: [1, 2] },
  FIELD:      { id: 'FIELD',      label: 'Plant Floor / Field',      short: 'Field',         background: 'rgba(16, 185, 129, 0.09)', accent: '#059669', purdueLevels: [0] },
};

export const ZONE_ORDER: ZoneId[] = ['EXTERNAL', 'DMZ', 'ENTERPRISE', 'CONTROL', 'FIELD'];

export interface TopologyNode {
  id: string;                // unique; uses asset.id when available, otherwise `ip:<ip>`
  label: string;             // short label for graph
  ip?: string;
  purdueLevel: number;       // 0..5; used for hierarchical layout
  zone: ZoneId;              // IEC 62443 zone this node belongs to
  criticality: Severity;     // drives color
  isOnline: boolean;
  isKnown: boolean;          // false when only observed via anomaly
  asset?: BackendAsset;      // raw asset payload for the side panel
  anomalyCount: number;      // anomalies this node is involved in
  worstSeverity: Severity;   // worst severity seen on any edge touching this node
}

/**
 * Phase-2 analytics attached to every edge. Drives:
 *  - "NEW" badge for communications never seen during baseline
 *  - tooltip sparkline showing activity over the full time range
 *  - edge thickness proportional to windowCount
 */
export interface EdgeAnalytics {
  /** Events observed during the baseline period. */
  baselineCount: number;
  /** Events observed inside the currently-selected time window. */
  windowCount: number;
  /** Events across the entire dataset. */
  totalCount: number;
  /** Bucket counts across fullRange (length === sparkline bin count). */
  sparkline: number[];
  /** True when this comm appears in the selected window but never during baseline. */
  isNewInWindow: boolean;
  firstSeenAt?: number;
  lastSeenAt?: number;
  /** [start, end) bucket indices inside `sparkline` that fall within the baseline period. */
  baselineBucketRange?: [number, number];
  /** [start, end) bucket indices inside `sparkline` that fall within the selected window. */
  windowBucketRange?: [number, number];
}

export interface TopologyEdge {
  id: string;
  source: string;            // node id
  target: string;            // node id
  severity: Severity;        // worst severity between the two endpoints
  anomalyIds: string[];      // anomaly records that contributed
  protocols: string[];
  count: number;
  isBaseline?: boolean;      // true for non-anomalous baseline comms (dashed, gray)
  isConduit?: boolean;       // true if source/target are in different zones
  analytics?: EdgeAnalytics; // optional Phase-2 analytics
}

export interface TopologyGraph {
  nodes: TopologyNode[];
  edges: TopologyEdge[];
  generatedAt: string;
  isDemo?: boolean;
  stats: {
    assetCount: number;
    unknownIpCount: number;
    anomalousEdges: number;
  };
}

/**
 * A benign communication that we want to draw on the graph even though it is
 * not an anomaly (e.g. normal Modbus polling). These edges render as faint
 * dashed lines and do NOT increment a node's anomaly count.
 */
export interface BaselineConnection {
  sourceIp: string;
  destinationIp: string;
  protocol?: string;
  /**
   * Epoch-ms of the first/last time this pair was observed. When present the
   * topology timeline can filter real pcap-derived edges by time. Absent for
   * demo data and for an older backend that doesn't return timestamps - such
   * edges are treated as always-visible (never hidden by the time window).
   */
  firstSeen?: number;
  lastSeen?: number;
}

// --- Helpers ----------------------------------------------------------------

const SEVERITY_RANK: Record<Severity, number> = {
  NONE: 0,
  INFO: 1,
  LOW: 2,
  MEDIUM: 3,
  HIGH: 4,
  CRITICAL: 5,
};

const worseSeverity = (a: Severity, b: Severity): Severity =>
  SEVERITY_RANK[a] >= SEVERITY_RANK[b] ? a : b;

const normalizeSeverity = (s?: string): Severity => {
  if (!s) return 'NONE';
  const up = s.toUpperCase();
  if (['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].includes(up)) return up as Severity;
  return 'NONE';
};

const purdueLevelToNumber = (level?: string): number => {
  if (!level) return 3; // default: middle of the stack
  const match = level.match(/(\d)/);
  if (match) {
    const n = parseInt(match[1], 10);
    if (!Number.isNaN(n) && n >= 0 && n <= 5) return n;
  }
  const up = level.toUpperCase();
  if (up.includes('FIELD')) return 0;
  if (up.includes('CONTROL')) return 1;
  if (up.includes('SUPERVISORY') || up.includes('SCADA')) return 2;
  if (up.includes('MES') || up.includes('OPERATIONS')) return 3;
  if (up.includes('ENTERPRISE') || up.includes('ERP')) return 4;
  if (up.includes('DMZ') || up.includes('EXTERNAL')) return 5;
  return 3;
};

const criticalityToSeverity = (c?: string): Severity => {
  const up = (c || '').toUpperCase();
  if (up === 'CRITICAL') return 'CRITICAL';
  if (up === 'HIGH') return 'HIGH';
  if (up === 'MEDIUM') return 'MEDIUM';
  if (up === 'LOW') return 'LOW';
  return 'LOW';
};

/**
 * Derive a security zone for a node.
 *
 * Priority order:
 *  1. If the asset's `location` or `department` matches a zone keyword
 *     (e.g. "DMZ", "Control Room", "Plant Floor"), use that - operators
 *     sometimes tag assets with zone names directly.
 *  2. Otherwise derive from purdueLevel using ZONES[x].purdueLevels.
 *  3. Unknown/external IPs default to EXTERNAL.
 */
const deriveZone = (opts: {
  purdueLevel: number;
  asset?: BackendAsset;
  isKnown: boolean;
}): ZoneId => {
  if (!opts.isKnown) return 'EXTERNAL';

  const hint = `${opts.asset?.location || ''} ${opts.asset?.department || ''}`.toUpperCase();
  if (hint) {
    if (hint.includes('DMZ') || hint.includes('PERIMETER')) return 'DMZ';
    if (hint.includes('EXTERNAL') || hint.includes('INTERNET')) return 'EXTERNAL';
    if (hint.includes('FIELD') || hint.includes('PLANT FLOOR')) return 'FIELD';
    if (hint.includes('CONTROL ROOM') || hint.includes('SCADA')) return 'CONTROL';
    if (hint.includes('ENTERPRISE') || hint.includes('CORPORATE') || hint.includes('OFFICE')) return 'ENTERPRISE';
  }

  // Fall back to Purdue-level mapping
  for (const zid of ZONE_ORDER) {
    if (ZONES[zid].purdueLevels.includes(opts.purdueLevel)) return zid;
  }
  return 'ENTERPRISE';
};

const edgeKey = (a: string, b: string): string => {
  // undirected key so A->B and B->A collapse to one edge
  return a < b ? `${a}__${b}` : `${b}__${a}`;
};

/**
 * RFC1918 / loopback / link-local / CGNAT - an IP internal to the site. An
 * unknown node on one of these is simply a device not yet in the asset
 * inventory, NOT an external threat, so it must not be painted EXTERNAL /
 * high-risk or shoved into the DMZ band. Only genuinely routable IPs do that.
 */
const isPrivateIp = (ip: string): boolean => {
  const m = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false; // hostname / IPv6 - treat as external/unknown
  const o = m.slice(1, 5).map((n) => parseInt(n, 10));
  if (o.some((n) => n < 0 || n > 255)) return false;
  const [a, b] = o;
  if (a === 10) return true;                          // 10.0.0.0/8
  if (a === 172 && b >= 16 && b <= 31) return true;   // 172.16.0.0/12
  if (a === 192 && b === 168) return true;            // 192.168.0.0/16
  if (a === 127) return true;                         // loopback
  if (a === 169 && b === 254) return true;            // link-local
  if (a === 100 && b >= 64 && b <= 127) return true;  // CGNAT 100.64.0.0/10
  return false;
};

// --- Raw dataset (used by UI for client-side time filtering) ---------------

export interface TopologyRawData {
  assets: BackendAsset[];
  anomalies: Anomaly[];
  baselineConnections: BaselineConnection[];
  isDemo: boolean;
  generatedAt: string;
  /**
   * Per-source counts + error flags so the UI can show a diagnostic panel
   * explaining *why* the graph looks the way it does (empty? partial failure?).
   */
  diagnostics?: {
    assetCount: number;
    anomalyCount: number;
    observedConnectionCount: number;
    assetsError: boolean;
    anomaliesError: boolean;
    observedConnectionsError: boolean;
    /** True when every real source is empty (but APIs succeeded). */
    allEmpty: boolean;
    /** True when the asset list hit its fetch cap - more assets exist server-side. */
    assetsTruncated?: boolean;
    /** True when observed connections hit the cap - the graph shows the busiest N. */
    observedConnectionsTruncated?: boolean;
  };
}

// --- Graph construction -----------------------------------------------------

export interface BuildGraphOptions {
  demo?: boolean;
  baselineConnections?: BaselineConnection[];
  /**
   * Phase-2 analytics context. When provided, every edge gets an `analytics`
   * record with baseline/window counts, sparkline, and a `isNewInWindow`
   * flag. `anomalies` (the 2nd argument) is still expected to be pre-filtered
   * to the selected window - `analytics.allAnomalies` supplies the full
   * dataset used to compute baseline + sparkline.
   */
  analytics?: {
    allAnomalies: Anomaly[];
    baselineWindow: { start: number; end: number };
    selectedWindow: { start: number; end: number };
    fullRange: { start: number; end: number };
    sparklineBuckets?: number; // default 24
  };
}

export const buildGraph = (
  assets: BackendAsset[],
  anomalies: Anomaly[],
  opts: BuildGraphOptions = {}
): TopologyGraph => {
  const nodesByKey = new Map<string, TopologyNode>();
  const ipToNodeId = new Map<string, string>();

  // Seed nodes from the asset inventory
  for (const a of assets) {
    const nodeId = a.id || `asset:${a.ipAddress || a.name}`;
    const purdueLevel = purdueLevelToNumber(a.purdueLevel);
    const node: TopologyNode = {
      id: nodeId,
      label: a.name || a.hostname || a.ipAddress || nodeId,
      ip: a.ipAddress,
      purdueLevel,
      zone: deriveZone({ purdueLevel, asset: a, isKnown: true }),
      criticality: criticalityToSeverity(a.criticalityLevel),
      isOnline: Boolean(a.isOnline ?? a.isActive ?? true),
      isKnown: true,
      asset: a,
      anomalyCount: 0,
      worstSeverity: 'NONE',
    };
    nodesByKey.set(nodeId, node);
    if (a.ipAddress) ipToNodeId.set(a.ipAddress, nodeId);
  }

  // Derive edges from anomaly source→dest pairs
  const edgesByKey = new Map<string, TopologyEdge>();
  let unknownIpCount = 0;
  let anomalousEdges = 0;

  const ensureNodeForIp = (ip: string): string => {
    const existing = ipToNodeId.get(ip);
    if (existing) return existing;
    const nodeId = `ip:${ip}`;
    if (!nodesByKey.has(nodeId)) {
      const internal = isPrivateIp(ip);
      nodesByKey.set(nodeId, {
        id: nodeId,
        label: ip,
        ip,
        // Internal unknowns sit mid-stack (Operations) and stay low-risk until
        // an anomaly rolls a worse severity up; only genuinely routable IPs
        // float to the DMZ/External band and read as a potential threat.
        purdueLevel: internal ? 3 : 5,
        zone: internal ? 'ENTERPRISE' : 'EXTERNAL',
        criticality: internal ? 'LOW' : 'HIGH',
        isOnline: true,
        isKnown: false,
        anomalyCount: 0,
        worstSeverity: 'NONE',
      });
      unknownIpCount += 1;
    }
    ipToNodeId.set(ip, nodeId);
    return nodeId;
  };

  for (const an of anomalies) {
    if (!an.sourceIp || !an.destinationIp) continue;
    const src = ensureNodeForIp(an.sourceIp);
    const dst = ensureNodeForIp(an.destinationIp);
    if (src === dst) continue;

    const key = edgeKey(src, dst);
    const sev = normalizeSeverity(an.severity);
    const existing = edgesByKey.get(key);
    if (existing) {
      existing.count += 1;
      existing.severity = worseSeverity(existing.severity, sev);
      existing.anomalyIds.push(an.id);
      if (an.protocol && !existing.protocols.includes(an.protocol)) {
        existing.protocols.push(an.protocol);
      }
    } else {
      edgesByKey.set(key, {
        id: `e:${key}`,
        source: src,
        target: dst,
        severity: sev,
        anomalyIds: [an.id],
        protocols: an.protocol ? [an.protocol] : [],
        count: 1,
      });
      anomalousEdges += 1;
    }

    // Roll worst severity up to both endpoints
    const srcNode = nodesByKey.get(src);
    const dstNode = nodesByKey.get(dst);
    if (srcNode) {
      srcNode.anomalyCount += 1;
      srcNode.worstSeverity = worseSeverity(srcNode.worstSeverity, sev);
    }
    if (dstNode) {
      dstNode.anomalyCount += 1;
      dstNode.worstSeverity = worseSeverity(dstNode.worstSeverity, sev);
    }
  }

  // Add baseline (non-anomalous) connections - these show benign comms like
  // Sensor→PLC Modbus polling so the operator can see normal traffic flowing
  // underneath the red anomaly edges. They do NOT bump anomaly counts.
  if (opts.baselineConnections) {
    for (const bc of opts.baselineConnections) {
      if (!bc.sourceIp || !bc.destinationIp) continue;
      const src = ensureNodeForIp(bc.sourceIp);
      const dst = ensureNodeForIp(bc.destinationIp);
      if (src === dst) continue;
      const key = edgeKey(src, dst);
      const existing = edgesByKey.get(key);
      if (existing) {
        // Already an anomaly edge here - just merge protocol info.
        if (bc.protocol && !existing.protocols.includes(bc.protocol)) {
          existing.protocols.push(bc.protocol);
        }
        continue;
      }
      edgesByKey.set(key, {
        id: `e:${key}`,
        source: src,
        target: dst,
        severity: 'NONE',
        anomalyIds: [],
        protocols: bc.protocol ? [bc.protocol] : [],
        count: 0,
        isBaseline: true,
      });
    }
  }

  // Mark cross-zone edges as conduits (used by the Zones view to style them
  // distinctly and label them with the protocol).
  const nodesList = Array.from(nodesByKey.values());
  const edgesList = Array.from(edgesByKey.values());
  for (const e of edgesList) {
    const s = nodesByKey.get(e.source);
    const t = nodesByKey.get(e.target);
    if (s && t && s.zone !== t.zone) {
      e.isConduit = true;
    }
  }

  // --- Phase-2: attach analytics to each edge -----------------------------
  if (opts.analytics) {
    const { allAnomalies, baselineWindow, selectedWindow, fullRange } = opts.analytics;
    const SPARKLINE_BUCKETS = opts.analytics.sparklineBuckets ?? 24;
    const rangeSpan = Math.max(1, fullRange.end - fullRange.start);

    // Precompute which sparkline buckets belong to the baseline vs selected
    // window so the tooltip can paint them in distinct colors.
    const msToBucket = (ms: number): number => {
      const rel = (ms - fullRange.start) / rangeSpan;
      return Math.max(0, Math.min(SPARKLINE_BUCKETS, Math.round(rel * SPARKLINE_BUCKETS)));
    };
    const baselineBucketRange: [number, number] = [
      msToBucket(baselineWindow.start),
      msToBucket(baselineWindow.end),
    ];
    const windowBucketRange: [number, number] = [
      msToBucket(selectedWindow.start),
      msToBucket(selectedWindow.end),
    ];

    // Build a lookup from undirected edge key → aggregated analytics.
    // We use IPs (not node ids) to match what `edgeKey` logic does above.
    const analyticsByKey = new Map<string, EdgeAnalytics>();

    const resolveKeyFromIps = (srcIp?: string, dstIp?: string): string | null => {
      if (!srcIp || !dstIp) return null;
      const s = ipToNodeId.get(srcIp);
      const d = ipToNodeId.get(dstIp);
      if (!s || !d || s === d) return null;
      return edgeKey(s, d);
    };

    const getOrCreate = (key: string): EdgeAnalytics => {
      let rec = analyticsByKey.get(key);
      if (!rec) {
        rec = {
          baselineCount: 0,
          windowCount: 0,
          totalCount: 0,
          sparkline: new Array(SPARKLINE_BUCKETS).fill(0),
          isNewInWindow: false,
        };
        analyticsByKey.set(key, rec);
      }
      return rec;
    };

    for (const a of allAnomalies) {
      const key = resolveKeyFromIps(a.sourceIp, a.destinationIp);
      if (!key) continue;
      const rec = getOrCreate(key);
      const t = a.detectedAt ? new Date(a.detectedAt).getTime() : NaN;
      if (!Number.isFinite(t)) continue;

      rec.totalCount += 1;
      if (rec.firstSeenAt === undefined || t < rec.firstSeenAt) rec.firstSeenAt = t;
      if (rec.lastSeenAt === undefined || t > rec.lastSeenAt) rec.lastSeenAt = t;

      // bucket for sparkline
      const relative = (t - fullRange.start) / rangeSpan;
      const idx = Math.max(0, Math.min(SPARKLINE_BUCKETS - 1, Math.floor(relative * SPARKLINE_BUCKETS)));
      rec.sparkline[idx] += 1;

      if (t >= baselineWindow.start && t <= baselineWindow.end) rec.baselineCount += 1;
      if (t >= selectedWindow.start && t <= selectedWindow.end) rec.windowCount += 1;
    }

    // Attach to edges
    for (const e of edgesList) {
      const rec = analyticsByKey.get(e.id.replace(/^e:/, ''));
      if (rec) {
        rec.isNewInWindow = rec.windowCount > 0 && rec.baselineCount === 0;
        rec.baselineBucketRange = baselineBucketRange;
        rec.windowBucketRange = windowBucketRange;
        e.analytics = rec;
      } else if (e.isBaseline) {
        // Benign baseline comms (Sensor→PLC polling etc.) - treat as baseline
        // so they never get a "NEW" flag.
        e.analytics = {
          baselineCount: 1,
          windowCount: 0,
          totalCount: 1,
          sparkline: new Array(SPARKLINE_BUCKETS).fill(0),
          isNewInWindow: false,
          baselineBucketRange,
          windowBucketRange,
        };
      } else {
        e.analytics = {
          baselineCount: 0,
          windowCount: 0,
          totalCount: 0,
          sparkline: new Array(SPARKLINE_BUCKETS).fill(0),
          isNewInWindow: false,
          baselineBucketRange,
          windowBucketRange,
        };
      }
    }
  }

  return {
    nodes: nodesList,
    edges: edgesList,
    generatedAt: new Date().toISOString(),
    isDemo: opts.demo,
    stats: {
      assetCount: assets.length,
      unknownIpCount,
      anomalousEdges,
    },
  };
};

// --- Public API -------------------------------------------------------------

export const topologyService = {
  /**
   * Fetch the raw dataset (assets + anomalies + baseline + optional scenario).
   * The UI consumes this and applies its own time-window filtering, then
   * calls `buildGraph()` to produce the visual graph. This lets the timeline
   * scrubber re-render cheaply without re-fetching from the server.
   */
  async getRawData(
    opts: {
      assetLimit?: number;
      anomalyLimit?: number;
      /** ISO-8601 local date-time window passed to observed-connections (live mode). */
      from?: string;
      to?: string;
      /** Max observed connections to request (backend hard-caps at 2000). */
      connectionLimit?: number;
    } = {}
  ): Promise<TopologyRawData> {
    // Fetch the real asset inventory up to a high bound that covers real OT
    // deployments (the old 200 silently hid devices on larger sites). The
    // truncation banner still fires if even this is exceeded, and the edge
    // cap keeps the drawn graph bounded regardless.
    const assetLimit = opts.assetLimit ?? 2000;
    const anomalyLimit = opts.anomalyLimit ?? 1000;
    const connectionLimit = opts.connectionLimit ?? 2000;

    // Track per-source errors so the UI can surface a clear diagnostic panel
    // ("assets 200 OK, anomalies 500, dpi 404") instead of silently falling
    // back to demo and leaving the operator wondering what happened.
    let assetsError = false;
    let anomaliesError = false;
    let observedConnectionsError = false;

    const [assetsRes, anomaliesRes, observedConns] = await Promise.all([
      api.get(`/api/assets`, { params: { page: 0, size: assetLimit } })
        .catch((err) => {
          assetsError = true;
          // eslint-disable-next-line no-console
          console.warn('[topologyService] /api/assets failed:', err);
          return { data: { content: [] as BackendAsset[] } };
        }),
      anomalyService.getRecentAnomalies(anomalyLimit).catch((err) => {
        anomaliesError = true;
        // eslint-disable-next-line no-console
        console.warn('[topologyService] getRecentAnomalies failed:', err);
        return [] as Anomaly[];
      }),
      // Try the aggregated endpoint first; if that 404s (old backend that
      // hasn't been redeployed yet), fall back to deriving pairs from the
      // paged /api/dpi/events endpoint which has been around longer. This
      // means topology will light up with real edges even before the backend
      // has the new `/observed-connections` endpoint.
      dpiService.observedConnections(opts.from, opts.to, connectionLimit).catch(async (err) => {
        // eslint-disable-next-line no-console
        console.warn('[topologyService] /api/dpi/observed-connections failed, falling back to /api/dpi/events:', err);
        try {
          const page = await dpiService.search({ size: 1000, from: opts.from, to: opts.to });
          const pairKey = (a: string, b: string, p: string) => `${a}__${b}__${p}`;
          const byKey = new Map<string, { sourceIp: string; destinationIp: string; protocol: string; count: number; firstSeen?: string; lastSeen?: string }>();
          for (const ev of page.content) {
            if (!ev.sourceIp || !ev.destinationIp) continue;
            const k = pairKey(ev.sourceIp, ev.destinationIp, ev.protocol || 'UNKNOWN');
            const existing = byKey.get(k);
            if (existing) {
              existing.count += 1;
              if (ev.eventTime) {
                if (!existing.firstSeen || ev.eventTime < existing.firstSeen) existing.firstSeen = ev.eventTime;
                if (!existing.lastSeen || ev.eventTime > existing.lastSeen) existing.lastSeen = ev.eventTime;
              }
            } else {
              byKey.set(k, {
                sourceIp: ev.sourceIp,
                destinationIp: ev.destinationIp,
                protocol: ev.protocol || 'UNKNOWN',
                count: 1,
                firstSeen: ev.eventTime || undefined,
                lastSeen: ev.eventTime || undefined,
              });
            }
          }
          return Array.from(byKey.values());
        } catch (fallbackErr) {
          observedConnectionsError = true;
          // eslint-disable-next-line no-console
          console.warn('[topologyService] /api/dpi/events fallback also failed:', fallbackErr);
          return [];
        }
      }),
    ]);

    const assetPayload = (assetsRes as { data: PageResponse<BackendAsset> | BackendAsset[] }).data;
    const assets: BackendAsset[] = Array.isArray(assetPayload)
      ? assetPayload
      : (assetPayload.content ?? []);

    const anomalies: Anomaly[] = Array.isArray(anomaliesRes) ? anomaliesRes : [];

    // Project observed DPI connections into baselineConnections so they
    // become real (non-anomalous) edges on the graph. Each pair renders
    // as a dashed line with its protocol label - exactly what we want
    // for visualising pcap-derived Modbus/S7 traffic.
    const toMs = (s?: string | null): number | undefined => {
      if (!s) return undefined;
      const t = new Date(s).getTime();
      return Number.isFinite(t) ? t : undefined;
    };
    const baselineConnections: BaselineConnection[] = observedConns.map((c) => ({
      sourceIp: c.sourceIp,
      destinationIp: c.destinationIp,
      protocol: c.protocol,
      firstSeen: toMs(c.firstSeen),
      lastSeen: toMs(c.lastSeen),
    }));

    const allEmpty =
      assets.length === 0 && anomalies.length === 0 && baselineConnections.length === 0;
    const allFailed = assetsError && anomaliesError && observedConnectionsError;

    // Never fabricate. If every real source failed (backend unreachable /
    // network down), surface a hard error so the UI shows its error state -
    // we do NOT fall back to a fake attack scenario.
    if (allFailed) {
      throw new Error('Could not reach the backend: assets, anomalies and DPI all failed to load.');
    }

    return {
      assets,
      anomalies,
      baselineConnections,
      isDemo: false,
      generatedAt: new Date().toISOString(),
      diagnostics: {
        assetCount: assets.length,
        anomalyCount: anomalies.length,
        observedConnectionCount: baselineConnections.length,
        assetsError,
        anomaliesError,
        observedConnectionsError,
        allEmpty,
        assetsTruncated: assets.length >= assetLimit,
        observedConnectionsTruncated: baselineConnections.length >= connectionLimit,
      },
    };
  },

  /**
   * One-shot graph fetch (no time filtering). Kept for any caller that does
   * not need the raw dataset.
   */
  async getTopology(
    opts: { assetLimit?: number; anomalyLimit?: number } = {}
  ): Promise<TopologyGraph> {
    const raw = await this.getRawData(opts);
    return buildGraph(raw.assets, raw.anomalies, {
      demo: raw.isDemo,
      baselineConnections: raw.baselineConnections,
    });
  },
};

export default topologyService;
