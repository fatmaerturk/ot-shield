import api from './api';

// Mirrors AlertingController / AlertDispatchService on the backend.

export interface AlertingConfig {
  webhookEnabled: boolean;
  webhookConfigured: boolean;   // a URL is stored (the value itself is never returned)
  webhookUrlMasked: string;     // e.g. https://hooks.slack.com/s...XXXX
  minSeverity: string;          // CRITICAL | HIGH | MEDIUM | LOW | INFO
  availableSeverities: string[];
  maxPerSweep: number;
}

export interface AlertDelivery {
  id: string;
  status: string | null;        // SENT | FAILED | ...
  subject: string | null;
  recipient: string | null;     // masked webhook target
  sentAt: string | null;
  createdAt: string | null;
  errorMessage: string | null;
}

export interface AlertTestResult {
  ok: boolean;
  statusCode?: number;
  target?: string;
  error?: string;
}

export interface AlertingConfigUpdate {
  webhookEnabled?: boolean;
  webhookUrl?: string;          // omit/blank keeps the stored URL unchanged
  minSeverity?: string;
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
};

export default alertingService;
