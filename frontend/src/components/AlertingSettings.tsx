import React, { useCallback, useEffect, useState } from 'react';
import {
  alertingService,
  AlertingConfig,
  AlertDelivery,
  AlertTestResult,
} from '../services/alertingService';

/**
 * Real outbound alert-notification config, wired to /api/alerting.
 *
 * Replaces the old cosmetic "Slack webhook / email" fields that wrote to a
 * generic settings bag nobody read. Everything here reflects real backend
 * state: the webhook URL is write-only (shown masked), "Send test" performs an
 * actual HTTP POST, and the delivery log shows genuine SENT/FAILED results.
 */
const card = 'bg-white rounded-2xl ring-1 ring-slate-200/70 shadow-sm p-6';
const sevColor = (s?: string | null) => {
  switch ((s || '').toUpperCase()) {
    case 'SENT': return 'text-emerald-600 bg-emerald-50 ring-emerald-200';
    case 'FAILED': return 'text-rose-600 bg-rose-50 ring-rose-200';
    default: return 'text-slate-600 bg-slate-50 ring-slate-200';
  }
};

const AlertingSettings: React.FC = () => {
  const [cfg, setCfg] = useState<AlertingConfig | null>(null);
  const [deliveries, setDeliveries] = useState<AlertDelivery[]>([]);
  const [loading, setLoading] = useState(true);
  const [urlInput, setUrlInput] = useState('');
  const [savingUrl, setSavingUrl] = useState(false);
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<AlertTestResult | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [emailForm, setEmailForm] = useState({ host: '', port: '587', username: '', from: '', to: '', startTls: true });
  const [emailPassword, setEmailPassword] = useState('');
  const [savingEmail, setSavingEmail] = useState(false);
  const [digestTesting, setDigestTesting] = useState(false);
  const [digestMsg, setDigestMsg] = useState<{ ok: boolean; text: string } | null>(null);

  const loadDeliveries = useCallback(async () => {
    try {
      setDeliveries(await alertingService.deliveries(50));
    } catch {
      /* non-fatal */
    }
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    setErr(null);
    try {
      const c = await alertingService.getConfig();
      setCfg(c);
      setEmailForm({
        host: c.emailHost || '',
        port: String(c.emailPort || 587),
        username: c.emailUsername || '',
        from: c.emailFrom || '',
        to: c.emailTo || '',
        startTls: c.emailStartTls,
      });
      await loadDeliveries();
    } catch (e: any) {
      setErr(e?.response?.status === 403
        ? 'Admin access is required to view alert settings.'
        : 'Could not load alert settings.');
    } finally {
      setLoading(false);
    }
  }, [loadDeliveries]);

  useEffect(() => { load(); }, [load]);

  const patch = async (body: Parameters<typeof alertingService.updateConfig>[0]) => {
    setErr(null);
    try {
      setCfg(await alertingService.updateConfig(body));
    } catch {
      setErr('Could not save. Changes were not applied.');
    }
  };

  const saveUrl = async () => {
    if (!urlInput.trim()) return;
    setSavingUrl(true);
    await patch({ webhookUrl: urlInput.trim() });
    setUrlInput('');
    setSavingUrl(false);
  };

  const saveEmail = async () => {
    setSavingEmail(true);
    await patch({
      emailHost: emailForm.host.trim(),
      emailPort: Number(emailForm.port) || 587,
      emailUsername: emailForm.username.trim(),
      emailFrom: emailForm.from.trim(),
      emailTo: emailForm.to.trim(),
      emailStartTls: emailForm.startTls,
      ...(emailPassword.trim() ? { emailPassword: emailPassword } : {}),
    });
    setEmailPassword('');
    setSavingEmail(false);
  };

  const runDigestTest = async () => {
    setDigestTesting(true);
    setDigestMsg(null);
    try {
      const r = await alertingService.digestTest(cfg?.digestCadence);
      setDigestMsg(r.ok
        ? { ok: true, text: `Digest sent to ${cfg?.emailTo || 'the configured recipients'}.` }
        : { ok: false, text: `Digest failed: ${r.error || 'unknown error'}` });
    } catch (e: any) {
      setDigestMsg({ ok: false, text: e?.response?.data?.error || 'Request failed' });
    } finally {
      setDigestTesting(false);
    }
  };

  const runTest = async () => {
    setTesting(true);
    setTestResult(null);
    try {
      setTestResult(await alertingService.test());
    } catch (e: any) {
      setTestResult({ ok: false, error: e?.response?.data?.error || 'Request failed' });
    } finally {
      setTesting(false);
      loadDeliveries();
    }
  };

  if (loading) {
    return <div className={card}><p className="text-sm text-slate-500">Loading alert settings...</p></div>;
  }
  if (err && !cfg) {
    return <div className={card}><p className="text-sm text-rose-600">{err}</p></div>;
  }

  return (
    <div className="space-y-6">
      {/* Channel */}
      <div className={card}>
        <div className="mb-4">
          <h3 className="text-base font-semibold text-slate-900">Outbound webhook</h3>
          <p className="text-xs text-slate-500 mt-0.5">
            Push new honeypot alerts to Slack, Microsoft Teams, or any endpoint that accepts a
            JSON <code className="text-[11px]">{'{ "text": ... }'}</code> body. Alerts are delivered only while this is on.
          </p>
        </div>

        <label className="flex items-center justify-between py-2">
          <span className="text-sm font-medium text-slate-800">Enable webhook delivery</span>
          <button
            type="button"
            onClick={() => patch({ webhookEnabled: !cfg?.webhookEnabled })}
            className={`relative inline-flex h-6 w-11 items-center rounded-full transition ${cfg?.webhookEnabled ? 'bg-emerald-500' : 'bg-slate-300'}`}
            aria-pressed={!!cfg?.webhookEnabled}
          >
            <span className={`inline-block h-4 w-4 transform rounded-full bg-white transition ${cfg?.webhookEnabled ? 'translate-x-6' : 'translate-x-1'}`} />
          </button>
        </label>

        <div className="mt-4">
          <div className="flex items-center justify-between">
            <label className="text-sm font-medium text-slate-800">Webhook URL</label>
            {cfg?.webhookConfigured ? (
              <span className="text-[11px] font-mono text-slate-500">configured: {cfg.webhookUrlMasked}</span>
            ) : (
              <span className="text-[11px] font-semibold text-amber-600">not configured</span>
            )}
          </div>
          <div className="mt-1.5 flex gap-2">
            <input
              type="url"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder={cfg?.webhookConfigured ? 'Enter a new URL to replace the stored one' : 'https://hooks.slack.com/services/...'}
              className="flex-1 rounded-lg border border-slate-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-400"
            />
            <button
              type="button"
              onClick={saveUrl}
              disabled={!urlInput.trim() || savingUrl}
              className="rounded-lg bg-slate-900 px-4 py-2 text-sm font-semibold text-white disabled:opacity-40"
            >
              {savingUrl ? 'Saving...' : 'Save URL'}
            </button>
          </div>
          <p className="text-[11px] text-slate-400 mt-1">
            The URL is stored server-side and never shown again in full. Leave blank to keep the current one.
          </p>
        </div>

        <div className="mt-4 flex items-end gap-3">
          <div className="flex-1">
            <label className="text-sm font-medium text-slate-800">Minimum severity to send</label>
            <select
              value={cfg?.minSeverity ?? 'HIGH'}
              onChange={(e) => patch({ minSeverity: e.target.value })}
              className="mt-1.5 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-400"
            >
              {(cfg?.availableSeverities ?? ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']).map((s) => (
                <option key={s} value={s}>{s}</option>
              ))}
            </select>
          </div>
          <button
            type="button"
            onClick={runTest}
            disabled={testing || (!cfg?.webhookConfigured && !cfg?.emailConfigured)}
            className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white disabled:opacity-40"
            title={(cfg?.webhookConfigured || cfg?.emailConfigured) ? 'Send a test to every configured channel' : 'Configure a webhook URL or SMTP first'}
          >
            {testing ? 'Sending...' : 'Send test'}
          </button>
        </div>

        {testResult && (
          <div className="mt-3 space-y-2">
            {testResult.ok === false && testResult.error && (
              <div className="rounded-lg px-3 py-2 text-sm ring-1 bg-rose-50 text-rose-700 ring-rose-200">{testResult.error}</div>
            )}
            {testResult.webhook && (
              <div className={`rounded-lg px-3 py-2 text-sm ring-1 ${testResult.webhook.ok ? 'bg-emerald-50 text-emerald-700 ring-emerald-200' : 'bg-rose-50 text-rose-700 ring-rose-200'}`}>
                Webhook: {testResult.webhook.ok
                  ? `delivered${testResult.webhook.statusCode ? ` (HTTP ${testResult.webhook.statusCode})` : ''} to ${testResult.webhook.target || 'the webhook'}`
                  : `failed - ${testResult.webhook.error || 'unknown error'}`}
              </div>
            )}
            {testResult.email && (
              <div className={`rounded-lg px-3 py-2 text-sm ring-1 ${testResult.email.ok ? 'bg-emerald-50 text-emerald-700 ring-emerald-200' : 'bg-rose-50 text-rose-700 ring-rose-200'}`}>
                Email: {testResult.email.ok
                  ? `sent to ${testResult.email.target || 'the recipients'}`
                  : `failed - ${testResult.email.error || 'unknown error'}`}
              </div>
            )}
          </div>
        )}
        {err && cfg && <p className="mt-3 text-xs text-rose-600">{err}</p>}
        <p className="mt-4 text-[11px] text-slate-400">
          Up to {cfg?.maxPerSweep ?? 20} alerts are delivered per minute. Enabling this starts from the
          next alert onward - it does not replay history.
        </p>
      </div>

      {/* Email (SMTP) */}
      <div className={card}>
        <div className="mb-4 flex items-center justify-between">
          <div>
            <h3 className="text-base font-semibold text-slate-900">Email (SMTP)</h3>
            <p className="text-xs text-slate-500 mt-0.5">
              Send the same alerts to a mailbox. Credentials are stored server-side; the password is never shown again.
            </p>
          </div>
          <button
            type="button"
            onClick={() => patch({ emailEnabled: !cfg?.emailEnabled })}
            className={`relative inline-flex h-6 w-11 items-center rounded-full transition ${cfg?.emailEnabled ? 'bg-emerald-500' : 'bg-slate-300'}`}
            aria-pressed={!!cfg?.emailEnabled}
            title={cfg?.emailConfigured ? 'Enable email delivery' : 'Configure SMTP host + recipient first'}
          >
            <span className={`inline-block h-4 w-4 transform rounded-full bg-white transition ${cfg?.emailEnabled ? 'translate-x-6' : 'translate-x-1'}`} />
          </button>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <div className="sm:col-span-2">
            <label className="text-sm font-medium text-slate-800">SMTP host</label>
            <input type="text" value={emailForm.host} onChange={(e) => setEmailForm({ ...emailForm, host: e.target.value })}
              placeholder="smtp.example.com"
              className="mt-1.5 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-400" />
          </div>
          <div>
            <label className="text-sm font-medium text-slate-800">Port</label>
            <input type="number" value={emailForm.port} onChange={(e) => setEmailForm({ ...emailForm, port: e.target.value })}
              placeholder="587"
              className="mt-1.5 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-400" />
          </div>
          <div>
            <label className="text-sm font-medium text-slate-800">Username</label>
            <input type="text" value={emailForm.username} onChange={(e) => setEmailForm({ ...emailForm, username: e.target.value })}
              autoComplete="off"
              className="mt-1.5 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-400" />
          </div>
          <div>
            <label className="text-sm font-medium text-slate-800">Password</label>
            <input type="password" value={emailPassword} onChange={(e) => setEmailPassword(e.target.value)}
              autoComplete="new-password"
              placeholder={cfg?.emailPasswordSet ? 'stored - leave blank to keep' : 'SMTP password'}
              className="mt-1.5 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-400" />
          </div>
          <div className="flex items-end">
            <label className="flex items-center gap-2 text-sm text-slate-700 pb-2">
              <input type="checkbox" checked={emailForm.startTls} onChange={(e) => setEmailForm({ ...emailForm, startTls: e.target.checked })} />
              STARTTLS
            </label>
          </div>
          <div>
            <label className="text-sm font-medium text-slate-800">From</label>
            <input type="email" value={emailForm.from} onChange={(e) => setEmailForm({ ...emailForm, from: e.target.value })}
              placeholder="alerts@example.com"
              className="mt-1.5 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-400" />
          </div>
          <div className="sm:col-span-2">
            <label className="text-sm font-medium text-slate-800">Recipients</label>
            <input type="text" value={emailForm.to} onChange={(e) => setEmailForm({ ...emailForm, to: e.target.value })}
              placeholder="soc@example.com, ciso@example.com"
              className="mt-1.5 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-400" />
          </div>
        </div>

        <div className="mt-4 flex items-center gap-3">
          <button type="button" onClick={saveEmail} disabled={savingEmail}
            className="rounded-lg bg-slate-900 px-4 py-2 text-sm font-semibold text-white disabled:opacity-40">
            {savingEmail ? 'Saving...' : 'Save SMTP settings'}
          </button>
          <span className="text-[11px] text-slate-400">
            {cfg?.emailConfigured ? 'Configured. Use "Send test" above to verify.' : 'Needs at least a host and one recipient.'}
            {' '}Port 465 uses implicit SSL; other ports use STARTTLS.
          </span>
        </div>
      </div>

      {/* Scheduled digest */}
      <div className={card}>
        <div className="mb-4 flex items-center justify-between">
          <div>
            <h3 className="text-base font-semibold text-slate-900">Scheduled digest</h3>
            <p className="text-xs text-slate-500 mt-0.5">
              Email a summary of real attack activity + NIS2 posture on a schedule. Uses the SMTP recipients above.
            </p>
          </div>
          <button
            type="button"
            onClick={() => patch({ digestEnabled: !cfg?.digestEnabled })}
            className={`relative inline-flex h-6 w-11 items-center rounded-full transition ${cfg?.digestEnabled ? 'bg-emerald-500' : 'bg-slate-300'}`}
            aria-pressed={!!cfg?.digestEnabled}
            title={cfg?.digestSmtpReady ? 'Enable the scheduled digest' : 'Configure SMTP first'}
          >
            <span className={`inline-block h-4 w-4 transform rounded-full bg-white transition ${cfg?.digestEnabled ? 'translate-x-6' : 'translate-x-1'}`} />
          </button>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <div>
            <label className="text-sm font-medium text-slate-800">Cadence</label>
            <select
              value={cfg?.digestCadence || 'DAILY'}
              onChange={(e) => patch({ digestCadence: e.target.value })}
              className="mt-1.5 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-400"
            >
              <option value="DAILY">Daily</option>
              <option value="WEEKLY">Weekly</option>
            </select>
          </div>
          <div>
            <label className="text-sm font-medium text-slate-800">Send at hour (0-23)</label>
            <input
              type="number" min={0} max={23}
              value={cfg?.digestHour ?? 8}
              onChange={(e) => {
                const h = Math.max(0, Math.min(23, Number(e.target.value) || 0));
                patch({ digestHour: h });
              }}
              className="mt-1.5 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-400"
            />
          </div>
          <div className="flex flex-col justify-end">
            <span className="text-[11px] text-slate-400 pb-2">
              {cfg?.digestLastSent ? `Last sent: ${cfg.digestLastSent}` : 'Not sent yet'} - server local time.
            </span>
          </div>
        </div>

        <div className="mt-4 flex items-center justify-between rounded-lg bg-slate-50 px-3 py-2.5">
          <div>
            <span className="text-sm font-medium text-slate-800">Attach NIS2 PDF report</span>
            <p className="text-[11px] text-slate-400">The same live compliance posture PDF as the download, attached to each digest.</p>
          </div>
          <button
            type="button"
            onClick={() => patch({ digestAttachPdf: !cfg?.digestAttachPdf })}
            className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition ${cfg?.digestAttachPdf ? 'bg-emerald-500' : 'bg-slate-300'}`}
            aria-pressed={!!cfg?.digestAttachPdf}
          >
            <span className={`inline-block h-4 w-4 transform rounded-full bg-white transition ${cfg?.digestAttachPdf ? 'translate-x-6' : 'translate-x-1'}`} />
          </button>
        </div>

        <div className="mt-4 flex items-center gap-3">
          <button
            type="button"
            onClick={runDigestTest}
            disabled={digestTesting || !cfg?.digestSmtpReady}
            className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white disabled:opacity-40"
            title={cfg?.digestSmtpReady ? 'Build and send a digest now' : 'Configure SMTP first'}
          >
            {digestTesting ? 'Sending...' : 'Send digest now'}
          </button>
          <span className="text-[11px] text-slate-400">Figures are real; zero means no activity. Nothing is simulated.</span>
        </div>
        {digestMsg && (
          <div className={`mt-3 rounded-lg px-3 py-2 text-sm ring-1 ${digestMsg.ok ? 'bg-emerald-50 text-emerald-700 ring-emerald-200' : 'bg-rose-50 text-rose-700 ring-rose-200'}`}>
            {digestMsg.text}
          </div>
        )}
      </div>

      {/* Delivery log */}
      <div className={card}>
        <div className="mb-4 flex items-center justify-between">
          <div>
            <h3 className="text-base font-semibold text-slate-900">Delivery log</h3>
            <p className="text-xs text-slate-500 mt-0.5">Real send results - what actually left the system.</p>
          </div>
          <button type="button" onClick={loadDeliveries} className="text-xs font-semibold text-indigo-600">Refresh</button>
        </div>
        {deliveries.length === 0 ? (
          <p className="text-sm text-slate-500">No deliveries yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left text-[11px] uppercase tracking-wide text-slate-400">
                  <th className="pb-2 pr-3 font-semibold">Status</th>
                  <th className="pb-2 pr-3 font-semibold">Channel</th>
                  <th className="pb-2 pr-3 font-semibold">Alert</th>
                  <th className="pb-2 pr-3 font-semibold">When</th>
                  <th className="pb-2 font-semibold">Detail</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {deliveries.map((d) => (
                  <tr key={d.id} className="align-top">
                    <td className="py-2 pr-3">
                      <span className={`inline-block rounded px-2 py-0.5 text-[11px] font-semibold ring-1 ${sevColor(d.status)}`}>{d.status || '-'}</span>
                    </td>
                    <td className="py-2 pr-3 text-slate-500 text-[11px] font-medium">{d.channel || '-'}</td>
                    <td className="py-2 pr-3 text-slate-700 max-w-[20rem] truncate" title={d.subject || ''}>{d.subject || '-'}</td>
                    <td className="py-2 pr-3 text-slate-500 whitespace-nowrap">{(d.sentAt || d.createdAt || '').replace('T', ' ').slice(0, 19) || '-'}</td>
                    <td className="py-2 text-slate-500">{d.errorMessage || d.recipient || '-'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};

export default AlertingSettings;
