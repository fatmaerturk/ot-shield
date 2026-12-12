import api from './api';

// ---------- Types (mirror backend DTOs) ----------

export interface TtpTechnique {
  id: string;
  name: string;
  observationCount: number;
  confidence: number;               // 0..100
  evidenceEventIds: string[];
}

export interface TtpTactic {
  id: string;
  name: string;
  order: number;
  techniques: TtpTechnique[];
}

export interface TtpMatrix {
  tactics: TtpTactic[];
}

export interface AttackerIntelSummary {
  ip: string;
  asn: string;
  asnName: string;
  country: string;
  countryName: string;
  firstSeen: string;
  lastSeen: string;
  engagementCount: number;
  distinctDecoysHit: number;
  threatScore: number;
  tags: string[];
  protocols: string[];
  dominantTactic: string | null;
  distinctTechniques: number;
  blocked: boolean;
  quarantined: boolean;
  activitySparkline: number[];
  // Connection-nature classification (real IP intel; not a guaranteed VPN yes/no)
  anonymityCategory?: 'TOR_EXIT' | 'VPN_PROVIDER' | 'HOSTING_DATACENTER' | 'RESIDENTIAL_ISP' | 'INTERNAL' | 'NOT_ASSESSED';
  anonymityLabel?: string;
  anonymityConfidence?: 'HIGH' | 'MEDIUM' | 'LOW' | 'NONE';
  anonymized?: boolean;
  anonymityNote?: string;
  anonymitySignals?: string[];
  // Candidate APT/threat-group TTP overlap (similarity, NOT attribution)
  aptMatch?: boolean;
  aptTopGroup?: string | null;
  aptConfidence?: 'Moderate' | 'Low' | 'Speculative' | null;
}

export interface AttackerPage {
  items: AttackerIntelSummary[];
  total: number;
  page: number;   // 0-based
  size: number;
}

export interface CountryOption {
  code: string;
  name: string;
}

export interface AttackerStats {
  total: number;
  avgScore: number;
  blocked: number;
  totalTechniques: number;
  topTactic: string;
  uniqueCountries: number;
  countries: CountryOption[];
}

export interface BehavioralFingerprint {
  hash: string;
  pattern: string;
  dominantTactics: string[];
  protocolMix: Record<string, number>;
  functionCodeMix: Record<string, number>;
  repetitionScore: number;
  nightRatio: number;
  burstiness: number;
  notableAnomalies: string[];
}

export interface CampaignCluster {
  id: string;
  name: string;
  fingerprintHash: string;
  memberIps: string[];
  sharedAsns: string[];
  targetedDecoyIds: string[];
  topTechniques: string[];
  severityScore: number;
  memberCount: number;
  summary: string;
}

export interface AttackerIntelDetail {
  summary: AttackerIntelSummary;
  ttpMatrix: TtpMatrix;
  fingerprint: BehavioralFingerprint;
  engagementIds: string[];
  campaigns: CampaignCluster[];
  relatedIps: string[];
  iocHighlights: string[];
}

// ---- Candidate APT / threat-group TTP overlap (similarity, NOT attribution) ----
export interface AptTechniqueView {
  id: string;
  label: string;
  ubiquitous: boolean;
}

export interface AptCandidate {
  groupId: string;
  name: string;
  aliases: string[];
  score: number;                 // 0..1
  confidence: 'Moderate' | 'Low' | 'Speculative';
  matchedTechniques: AptTechniqueView[];
  targetedSectors: string[];
  reference: string;
  basis: string;
}

export interface AptOverlap {
  sourceIp: string;
  method: string;
  disclaimer: string;
  totalEvents: number;
  verdict: 'CANDIDATE_OVERLAP' | 'NO_OVERLAP' | 'INSUFFICIENT_DATA';
  summary: string;
  observedTechniques: AptTechniqueView[];
  protocols?: string[];
  candidates: AptCandidate[];
}

export type IocExportFormat = 'STIX' | 'CSV' | 'PLAIN';

export interface IocExportRequest {
  format: IocExportFormat;
  attackerIps?: string[];
  includeCampaigns?: boolean;
  includeTtps?: boolean;
}

export interface IocExportResult {
  id: string;
  format: IocExportFormat;
  generatedAt: string;
  iocCount: number;
  content: string;
  filename: string;
}

export type IntelPushTarget = 'TAXII' | 'MISP' | 'SIEM';

export interface IntelPushRequest {
  target: IntelPushTarget;
  endpoint?: string;
  attackerIps: string[];
  reason?: string;
}

export interface IntelPushResult {
  id: string;
  target: IntelPushTarget;
  // ACCEPTED = really dispatched; FAILED = forwarding off/unconfigured or send
  // failed; UNSUPPORTED = no transport for this target (TAXII/MISP) - nothing sent.
  status: 'ACCEPTED' | 'FAILED' | 'UNSUPPORTED';
  pushedAt: string;
  pushedIocs: number;
  externalRef: string | null;
  message: string;
}

// ---------- API client ----------

export const threatIntelService = {
  // Paginated attacker roll-up (server-side) - the page never pulls all ~3k at once.
  getAttackersPage: (params?: { country?: string; asn?: string; minScore?: number; page?: number; size?: number }) =>
    api.get<AttackerPage>('/api/threat-intel/attackers', { params }).then(r => r.data),

  // Fleet-wide aggregates + country options for the hero and filters.
  getAttackerStats: () =>
    api.get<AttackerStats>('/api/threat-intel/attackers/stats').then(r => r.data),

  // Back-compat convenience: a flat array (top `size`, default 500) for callers
  // that just want a list of attackers (e.g. the outbound IOC feed).
  listAttackers: (params?: { country?: string; asn?: string; minScore?: number; size?: number }) =>
    api.get<AttackerPage>('/api/threat-intel/attackers', { params: { size: 500, ...params } })
      .then(r => r.data.items),

  getAttacker: (ip: string) =>
    api.get<AttackerIntelDetail>(`/api/threat-intel/attackers/${encodeURIComponent(ip)}`).then(r => r.data),

  getMatrix: () =>
    api.get<TtpMatrix>('/api/threat-intel/ttp-matrix').then(r => r.data),

  // Candidate APT / threat-group TTP overlap for one attacker IP (similarity, not attribution).
  getAptOverlap: (ip: string) =>
    api.get<AptOverlap>(`/api/threat-intel/attackers/${encodeURIComponent(ip)}/apt-overlap`).then(r => r.data),

  listCampaigns: () =>
    api.get<CampaignCluster[]>('/api/threat-intel/campaigns').then(r => r.data),

  export: (req: IocExportRequest) =>
    api.post<IocExportResult>('/api/threat-intel/export', req).then(r => r.data),

  push: (req: IntelPushRequest) =>
    api.post<IntelPushResult>('/api/threat-intel/push', req).then(r => r.data),

  // ---- First-party OT threat-intel feed (outbound production) ----
  getFeedSummary: () =>
    api.get<FeedSummary>('/api/threat-intel/feed/summary').then(r => r.data),
  getFeed: () =>
    api.get<string>('/api/threat-intel/feed', { transformResponse: (d) => d }).then(r => r.data),

  // ---- IP connection-nature (Tor / hosting / VPN vs residential) ----
  ipIntelStatus: () =>
    api.get<{ asnDbAvailable: boolean; torNodes: number; torUpdatedAt: string | null }>('/api/threat-intel/ip-intel/status').then(r => r.data),
  classifyIp: (ip: string) =>
    api.get<IpAnonymity>(`/api/threat-intel/ip-intel/classify`, { params: { ip } }).then(r => r.data),
  // Classify many IPs in one request - avoids a per-IP GET burst that stalls
  // behind the browser's 6-connection limit on a high-latency link.
  classifyIpsBatch: (ips: string[]) =>
    api.post<Record<string, IpAnonymity>>(`/api/threat-intel/ip-intel/classify-batch`, ips).then(r => r.data),
};

export interface IpAnonymity {
  category: 'TOR_EXIT' | 'VPN_PROVIDER' | 'HOSTING_DATACENTER' | 'RESIDENTIAL_ISP' | 'INTERNAL' | 'NOT_ASSESSED';
  label: string;
  confidence: 'HIGH' | 'MEDIUM' | 'LOW' | 'NONE';
  anonymized: boolean;
  signals: string[];
  asn: number | null;
  asnOrg: string | null;
  note: string;
}

export interface FeedSummary {
  producedIocs: number;
  highRisk: number;
  countries: number;
  protocols: string[];
  tacticsCovered: number;
  lastUpdated: string | null;
  generatedAt: string;
  formats: string[];
  feedUrl: string;
}
