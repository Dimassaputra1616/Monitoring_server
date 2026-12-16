"use client";

import React, { useCallback, useEffect, useState } from "react";
import { Pencil, Plus, Send, Trash2 } from "lucide-react";
import { api } from "@/lib/api";
import { useVisibilityPolling } from "@/lib/use-visibility-polling";
import { formatRelativeTime, getMetricTypeLabel } from "@/lib/format";
import type {
  AlertLogItem,
  AlertMetricType,
  AlertRuleItem,
  ServerNode,
} from "@/lib/types";
import { SeverityBadge } from "@/components/StatusBadge";
import { ConfirmModal } from "@/components/ConfirmModal";
import { useAuth } from "@/lib/auth-context";

export default function AlertRulesPage() {
  const { user } = useAuth();
  const canOperate = user?.role === "admin" || user?.role === "operator";
  const [rules, setRules] = useState<AlertRuleItem[]>([]);
  const [logs, setLogs] = useState<AlertLogItem[]>([]);
  const [servers, setServers] = useState<ServerNode[]>([]);
  const [loading, setLoading] = useState(true);
  const [showCreateForm, setShowCreateForm] = useState(false);
  const [editingRule, setEditingRule] = useState<AlertRuleItem | null>(null);
  const [deletingRule, setDeletingRule] = useState<AlertRuleItem | null>(null);
  const [deletingBusy, setDeletingBusy] = useState(false);
  const [testNotice, setTestNotice] = useState<string | null>(null);

  const [name, setName] = useState("");
  const [serverId, setServerId] = useState("");
  const [metricType, setMetricType] = useState<AlertMetricType>("cpu_usage");
  const [threshold, setThreshold] = useState("85");
  const [durationMinutes, setDurationMinutes] = useState("3");
  const [severity, setSeverity] = useState<"medium" | "high" | "critical">("high");
  const [channelType, setChannelType] = useState<"n8n" | "telegram" | "webhook">("n8n");
  const [webhookUrl, setWebhookUrl] = useState("");
  const [cooldownMinutes, setCooldownMinutes] = useState("15");

  const loadData = useCallback(async (silent = false) => {
    if (!silent) {
      setLoading(true);
    }
    try {
      const [rulesRes, logsRes, srvRes] = await Promise.all([
        api.listAlertRules(),
        api.listAlertLogs(1),
        api.listServers(),
      ]);
      setRules(rulesRes.data);
      setLogs(logsRes.data);
      setServers(srvRes.data);
    } finally {
      if (!silent) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  useVisibilityPolling(() => loadData(true), 30000, !showCreateForm && deletingRule === null);

  const resetForm = () => {
    setEditingRule(null);
    setName("");
    setServerId("");
    setMetricType("cpu_usage");
    setThreshold("85");
    setDurationMinutes("3");
    setSeverity("high");
    setChannelType("n8n");
    setWebhookUrl("");
    setCooldownMinutes("15");
  };

  const handleStartEdit = (rule: AlertRuleItem) => {
    setEditingRule(rule);
    setName(rule.name);
    setServerId(rule.server_id || "");
    setMetricType(rule.metric_type);
    setThreshold(String(rule.threshold));
    setDurationMinutes(String(rule.duration_minutes));
    setSeverity(rule.severity);
    setChannelType(rule.channel_type);
    setWebhookUrl(rule.webhook_url);
    setCooldownMinutes(String(rule.cooldown_minutes));
    setShowCreateForm(true);
  };

  const handleCreateOrUpdate = async (e: React.FormEvent) => {
    e.preventDefault();
    const payload = {
      server_id: serverId || null,
      name: name.trim(),
      metric_type: metricType,
      operator: ">",
      threshold: Number.parseFloat(threshold) || 0,
      duration_minutes: Number.parseInt(durationMinutes, 10) || 1,
      severity,
      channel_type: channelType,
      webhook_url: webhookUrl.trim(),
      cooldown_minutes: Number.parseInt(cooldownMinutes, 10) || 15,
    };

    if (editingRule) {
      await api.updateAlertRule(editingRule.id, payload);
    } else {
      await api.createAlertRule({ ...payload, is_active: true });
    }
    resetForm();
    setShowCreateForm(false);
    await loadData();
  };

  const handleToggle = async (rule: AlertRuleItem) => {
    await api.updateAlertRule(rule.id, { is_active: !rule.is_active });
    await loadData();
  };

  const handleConfirmDelete = async () => {
    if (!deletingRule) return;
    setDeletingBusy(true);
    try {
      await api.deleteAlertRule(deletingRule.id);
      setDeletingRule(null);
      await loadData();
    } finally {
      setDeletingBusy(false);
    }
  };

  const handleTest = async (rule: AlertRuleItem) => {
    setTestNotice(`Sending test webhook for "${rule.name}"...`);
    try {
      const res = await api.testAlertRule(rule.id);
      setTestNotice(
        `Webhook test "${rule.name}": ${res.data.status.toUpperCase()} ${
          res.data.http_status_code ? `(HTTP ${res.data.http_status_code})` : ""
        }`
      );
      await loadData();
    } catch (err) {
      setTestNotice(err instanceof Error ? err.message : "Test webhook gagal.");
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-lg font-semibold tracking-tight text-[#111827]">
            Alerts &amp; Webhooks
          </h1>
          <p className="text-xs text-[#3f4a5a]">
            Threshold rules, anti-spam cooldowns, and n8n / Telegram webhook escalation.
          </p>
        </div>
        {canOperate && (
          <button
            type="button"
            onClick={() => {
              if (showCreateForm) {
                resetForm();
                setShowCreateForm(false);
              } else {
                resetForm();
                setShowCreateForm(true);
              }
            }}
            className="inline-flex items-center gap-1.5 rounded-md bg-[#111827] px-3 py-1.5 text-xs font-medium text-white hover:bg-[#1f2937]"
          >
            <Plus className="h-3.5 w-3.5" />
            {showCreateForm ? "Close" : "New Rule"}
          </button>
        )}
      </div>

      {testNotice && (
        <div
          role="status"
          className="rounded-md border border-[#e4e7ec] bg-white px-4 py-2.5 font-mono text-xs text-[#111827]"
        >
          {testNotice}
        </div>
      )}

      {showCreateForm && (
        <form
          onSubmit={(e) => void handleCreateOrUpdate(e)}
          className="rounded-lg border border-[#d0d5dd] bg-white p-5 space-y-4"
        >
          <h2 className="text-sm font-semibold text-[#111827]">
            {editingRule ? `Edit Alert Rule — ${editingRule.name}` : "Create Alert Rule"}
          </h2>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
            <div>
              <label htmlFor="rule-name" className="block text-xs text-[#344054] mb-1">
                Rule Name *
              </label>
              <input
                id="rule-name"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="High CPU > 85% (3m)"
                className="w-full rounded-md border border-[#d0d5dd] bg-white px-3 py-1.5 text-xs text-[#111827] focus:border-[#111827] focus:outline-none"
              />
            </div>
            <div>
              <label htmlFor="rule-scope" className="block text-xs text-[#344054] mb-1">
                Scope
              </label>
              <select
                id="rule-scope"
                value={serverId}
                onChange={(e) => setServerId(e.target.value)}
                className="w-full rounded-md border border-[#d0d5dd] bg-white px-3 py-1.5 text-xs text-[#111827] focus:border-[#111827] focus:outline-none"
              >
                <option value="">All Servers</option>
                {servers.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name} ({s.ip_address || "no-ip"})
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="rule-metric" className="block text-xs text-[#344054] mb-1">
                Trigger
              </label>
              <select
                id="rule-metric"
                value={metricType}
                onChange={(e) => setMetricType(e.target.value as AlertMetricType)}
                className="w-full rounded-md border border-[#d0d5dd] bg-white px-3 py-1.5 text-xs text-[#111827] focus:border-[#111827] focus:outline-none"
              >
                <option value="cpu_usage">CPU Usage (%)</option>
                <option value="ram_usage">RAM Usage (%)</option>
                <option value="disk_usage">Disk Usage (%)</option>
                <option value="ssh_bruteforce">Failed SSH Logins / Min</option>
                <option value="service_inactive">Critical Service Down</option>
                <option value="server_offline">Server Offline (Minutes)</option>
                <option value="new_open_port">Unauthorized Open Port</option>
                <option value="file_modified">FIM File Modified</option>
                <option value="network_target_down">Network Probe Down</option>
                <option value="network_latency_high">Network Latency High (ms)</option>
                <option value="ssl_expiring_soon">SSL Certificate Expiring (Days)</option>
              </select>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
            <div>
              <label htmlFor="rule-thresh" className="block text-xs text-[#344054] mb-1">
                Threshold (&gt;)
              </label>
              <input
                id="rule-thresh"
                type="number"
                step="0.1"
                required
                value={threshold}
                onChange={(e) => setThreshold(e.target.value)}
                className="w-full rounded-md border border-[#d0d5dd] bg-white px-3 py-1.5 font-mono text-xs text-[#111827] focus:border-[#111827] focus:outline-none"
              />
            </div>
            <div>
              <label htmlFor="rule-dur" className="block text-xs text-[#344054] mb-1">
                Consecutive (min)
              </label>
              <input
                id="rule-dur"
                type="number"
                min={1}
                max={60}
                value={durationMinutes}
                onChange={(e) => setDurationMinutes(e.target.value)}
                className="w-full rounded-md border border-[#d0d5dd] bg-white px-3 py-1.5 font-mono text-xs text-[#111827] focus:border-[#111827] focus:outline-none"
              />
            </div>
            <div>
              <label htmlFor="rule-cool" className="block text-xs text-[#344054] mb-1">
                Cooldown (min)
              </label>
              <input
                id="rule-cool"
                type="number"
                min={0}
                value={cooldownMinutes}
                onChange={(e) => setCooldownMinutes(e.target.value)}
                className="w-full rounded-md border border-[#d0d5dd] bg-white px-3 py-1.5 font-mono text-xs text-[#111827] focus:border-[#111827] focus:outline-none"
              />
            </div>
            <div>
              <label htmlFor="rule-sev" className="block text-xs text-[#344054] mb-1">
                Severity
              </label>
              <select
                id="rule-sev"
                value={severity}
                onChange={(e) => setSeverity(e.target.value as "medium" | "high" | "critical")}
                className="w-full rounded-md border border-[#d0d5dd] bg-white px-3 py-1.5 text-xs text-[#111827] focus:border-[#111827] focus:outline-none"
              >
                <option value="medium">Medium</option>
                <option value="high">High</option>
                <option value="critical">Critical</option>
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-4">
            <div>
              <label htmlFor="rule-chan" className="block text-xs text-[#344054] mb-1">
                Channel
              </label>
              <select
                id="rule-chan"
                value={channelType}
                onChange={(e) => setChannelType(e.target.value as "n8n" | "telegram" | "webhook")}
                className="w-full rounded-md border border-[#d0d5dd] bg-white px-3 py-1.5 text-xs text-[#111827] focus:border-[#111827] focus:outline-none"
              >
                <option value="n8n">n8n Webhook</option>
                <option value="telegram">Telegram</option>
                <option value="webhook">JSON Webhook</option>
              </select>
            </div>
            <div className="sm:col-span-3">
              <label htmlFor="rule-url" className="block text-xs text-[#344054] mb-1">
                Webhook URL *
              </label>
              <input
                id="rule-url"
                type="url"
                required
                value={webhookUrl}
                onChange={(e) => setWebhookUrl(e.target.value)}
                placeholder="https://n8n.example.com/webhook/sentinelpulse-alerts"
                className="w-full rounded-md border border-[#d0d5dd] bg-white px-3 py-1.5 font-mono text-xs text-[#111827] focus:border-[#111827] focus:outline-none"
              />
            </div>
          </div>

          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => {
                resetForm();
                setShowCreateForm(false);
              }}
              className="rounded-md border border-[#e4e7ec] bg-white px-3.5 py-1.5 text-xs font-medium text-[#344054] hover:bg-[#f9fafb]"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="rounded-md bg-[#111827] px-4 py-1.5 text-xs font-medium text-white hover:bg-[#1f2937]"
            >
              {editingRule ? "Update Rule" : "Save Rule"}
            </button>
          </div>
        </form>
      )}

      {/* Rules Table */}
      <section className="rounded-lg border border-[#e4e7ec] bg-white overflow-x-auto">
        <div className="border-b border-[#e4e7ec] px-4 py-3">
          <h2 className="text-sm font-semibold text-[#111827]">
            Escalation Rules ({rules.length})
          </h2>
        </div>

        {loading ? (
          <div className="p-6 text-center text-xs text-[#3f4a5a]">
            Loading rules...
          </div>
        ) : (
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[#e4e7ec] bg-[#f9fafb] text-[11px] font-medium text-[#3f4a5a]">
                <th className="px-4 py-2.5">RULE</th>
                <th className="px-4 py-2.5">SCOPE</th>
                <th className="px-4 py-2.5">CONDITION</th>
                <th className="px-4 py-2.5">COOLDOWN</th>
                <th className="px-4 py-2.5">CHANNEL</th>
                <th className="px-4 py-2.5 text-right">ACTIONS</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#e4e7ec]">
              {rules.map((rule) => (
                <tr key={rule.id} className={rule.is_active ? "hover:bg-[#f9fafb]" : "opacity-50"}>
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-2">
                      <SeverityBadge severity={rule.severity} />
                      <span className="font-medium text-[#111827]">{rule.name}</span>
                    </div>
                  </td>
                  <td className="px-4 py-3 font-mono text-[#475467]">
                    {rule.server ? rule.server.name : "All"}
                  </td>
                  <td className="px-4 py-3 font-mono text-[#344054]">
                    {getMetricTypeLabel(rule.metric_type)} {rule.operator} {rule.threshold} (
                    {rule.duration_minutes}m)
                  </td>
                  <td className="px-4 py-3 font-mono text-[#3f4a5a]">{rule.cooldown_minutes}m</td>
                  <td className="px-4 py-3 font-mono text-[#344054] uppercase">{rule.channel_type}</td>
                  <td className="px-4 py-3 text-right">
                    <div className="inline-flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => handleStartEdit(rule)}
                        title="Edit alert rule"
                        className="inline-flex items-center gap-1 rounded border border-[#e4e7ec] bg-white px-2 py-1 text-[11px] font-medium text-[#344054] hover:bg-[#f9fafb] hover:border-[#d0d5dd]"
                      >
                        <Pencil className="h-3 w-3" /> Edit
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleTest(rule)}
                        title="Send test webhook payload"
                        className="inline-flex items-center gap-1 rounded border border-[#e4e7ec] bg-white px-2 py-1 text-[11px] font-medium text-[#344054] hover:bg-[#f9fafb] hover:border-[#d0d5dd]"
                      >
                        <Send className="h-3 w-3" /> Test
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleToggle(rule)}
                        className="rounded border border-[#e4e7ec] bg-white px-2 py-1 text-[11px] font-medium text-[#344054] hover:bg-[#f9fafb] hover:border-[#d0d5dd]"
                      >
                        {rule.is_active ? "Pause" : "Enable"}
                      </button>
                      <button
                        type="button"
                        onClick={() => setDeletingRule(rule)}
                        aria-label={`Delete rule ${rule.name}`}
                        className="rounded border border-[#e4e7ec] bg-white p-1 text-[#3f4a5a] hover:border-rose-300 hover:bg-rose-50 hover:text-rose-700"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      {/* Delivery Logs */}
      <section className="rounded-lg border border-[#e4e7ec] bg-white overflow-x-auto">
        <div className="border-b border-[#e4e7ec] px-4 py-3">
          <h2 className="text-sm font-semibold text-[#111827]">
            Delivery Audit Log
          </h2>
        </div>
        {logs.length === 0 ? (
          <div className="p-6 text-center text-xs text-[#3f4a5a]">
            No webhook deliveries recorded yet.
          </div>
        ) : (
          <table className="w-full text-left font-mono text-xs">
            <thead>
              <tr className="border-b border-[#e4e7ec] bg-[#f9fafb] text-[11px] text-[#3f4a5a]">
                <th className="px-4 py-2.5 font-medium">TIME</th>
                <th className="px-4 py-2.5 font-medium">SERVER</th>
                <th className="px-4 py-2.5 font-medium">VALUE</th>
                <th className="px-4 py-2.5 font-medium">MESSAGE</th>
                <th className="px-4 py-2.5 text-right font-medium">STATUS</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#e4e7ec]">
              {logs.map((log) => (
                <tr key={log.id} className="hover:bg-[#f9fafb]">
                  <td className="px-4 py-2.5 text-[#3f4a5a] whitespace-nowrap">
                    {formatRelativeTime(log.triggered_at)}
                  </td>
                  <td className="px-4 py-2.5 text-[#111827] font-medium">
                    {log.server?.name || "Node"}
                  </td>
                  <td className="px-4 py-2.5 text-amber-700 whitespace-nowrap">
                    {log.metric_value}
                  </td>
                  <td className="px-4 py-2.5 text-[#475467] max-w-md truncate">
                    {log.message}
                  </td>
                  <td className="px-4 py-2.5 text-right whitespace-nowrap">
                    <span
                      className={
                        log.status === "sent"
                          ? "text-emerald-700 font-medium"
                          : "text-rose-700 font-medium"
                      }
                    >
                      {log.status.toUpperCase()}{" "}
                      {log.http_status_code ? `(${log.http_status_code})` : ""}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <ConfirmModal
        isOpen={deletingRule !== null}
        title={`Delete Alert Rule — ${deletingRule?.name || ""}`}
        description="Aturan eskalasi ini akan dihapus permanen dan tidak akan lagi memicu notifikasi webhook."
        confirmLabel="Delete Rule"
        variant="danger"
        busy={deletingBusy}
        onCancel={() => setDeletingRule(null)}
        onConfirm={() => void handleConfirmDelete()}
      />
    </div>
  );
}
