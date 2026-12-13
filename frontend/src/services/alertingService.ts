import api from './api';

// Mirrors AlertingController / AlertDispatchService on the backend.

export interface AlertingConfig {
  webhookEnabled: boolean;
  webhookConfigured: boolean;   // a URL is stored (the value itself is never returned)
  webhookUrlMasked: string;     // e.g. https://hooks.slack.com/s...XXXX
  minSeverity: string;          // CRITICAL | HIGH | MEDIUM | LOW | INFO
  availableSeverities: string[];
  maxPerSweep: number;
  // Email (SMTP) channel
  emailEnabled: boolean;
  emailConfigured: boolean;     // host + at least one recipient are set
  emailHost: string;
  emailPort: number;
  emailUsername: string;
  emailPasswordSet: boolean;    // a password is stored (never returned)
  emailFrom: string;
  emailTo: string;              // comma-separated recipients
  emailStartTls: boolean;
  // Scheduled digest (reuses the SMTP mailer + recipients)
  digestEnabled: boolean;
  digestCadence: string;        // DAILY | WEEKLY
  digestHour: number;           // 0-23, server-local
  digestLastSent: string;       // ISO date of the last successful send, or ''
  digestSmtpReady: boolean;     // SMTP host + recipient are set
  digestAttachPdf: boolean;     // attach the NIS2 compliance PDF to each digest
}

export interface AlertDelivery {
  id: string;
  channel: string | null;       // WEBHOOK | EMAIL
  status: string | null;        // SENT | FAILED | ...
  subject: string | null;
  recipient: string | null;     // masked webhook target / email recipients
  sentAt: string | null;
  createdAt: string | null;
  errorMessage: string | null;
}

export interface AlertChannelTestResult {
  ok: boolean;
  statusCode?: number;
  target?: string;
  error?: string;
}

export interface AlertTestResult {
  webhook?: AlertChannelTestResult;
  email?: AlertChannelTestResult;
  ok?: boolean;                 // only present when NO channel is configured
  error?: string;
}

export interface AlertingConfigUpdate {
  webhookEnabled?: boolean;
  webhookUrl?: string;          // secret, write-only: omit/blank keeps the stored URL
  minSeverity?: string;
  emailEnabled?: boolean;
  emailHost?: string;
  emailPort?: number;
  emailUsername?: string;
  emailPassword?: string;       // secret, write-only: omit/blank keeps the stored password
  emailFrom?: string;
  emailTo?: string;
  emailStartTls?: boolean;
  digestEnabled?: boolean;
  digestCadence?: string;       // DAILY | WEEKLY
  digestHour?: number;          // 0-23
  digestAttachPdf?: boolean;    // attach the NIS2 compliance PDF to each digest
}

export interface DigestTestResult {
  ok: boolean;
  error?: string;
}

export const alertingService = {
  getConfig: () =>
    api.get<AlertingConfig>('/api/alerting/config').then((r) => r.data),
  updateConfig: (body: AlertingConfigUpdate) =>
    api.put<AlertingConfig>('/api/alerting/config', body).then((r) => r.data),
  test: () =>
    api.post<AlertTestResult>('/api/alerting/test', {}).then((r) => r.data),
  deliveries: (limit = 50) =>
    api.get<AlertDelivery[]>(`/api/alerting/deliveries?limit=${limit}`).then((r) => r.data),
  digestTest: (cadence?: string) =>
    api.post<DigestTestResult>('/api/alerting/digest/test', cadence ? { digestCadence: cadence } : {}).then((r) => r.data),
};

export default alertingService;
