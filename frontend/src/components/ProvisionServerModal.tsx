"use client";

import React, { useEffect, useRef, useState } from "react";
import { Check, Copy, KeyRound, Plus, Terminal, X } from "lucide-react";
import { api } from "@/lib/api";
import type { ProvisioningInfo, ServerNode } from "@/lib/types";

interface ProvisionServerModalProps {
  isOpen: boolean;
  initialProvisioning?: { server: ServerNode; info: ProvisioningInfo } | null;
  onClose: () => void;
  onCreated: (server: ServerNode) => void;
}

export function ProvisionServerModal({
  isOpen,
  initialProvisioning = null,
  onClose,
  onCreated,
}: ProvisionServerModalProps) {
  const closeBtnRef = useRef<HTMLButtonElement>(null);
  const [name, setName] = useState("");
  const [hostname, setHostname] = useState("");
  const [ipAddress, setIpAddress] = useState("");
  const [servicesInput, setServicesInput] = useState("ssh,nginx,postgresql,docker");
  const [portsInput, setPortsInput] = useState("22,80,443");
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [provisionResult, setProvisionResult] = useState<{
    server: ServerNode;
    info: ProvisioningInfo;
  } | null>(initialProvisioning);
  const [osTab, setOsTab] = useState<"linux" | "windows">("linux");
  const [copiedField, setCopiedField] = useState<"key" | "cmd" | null>(null);

  useEffect(() => {
    setProvisionResult(initialProvisioning);
    setErrorMsg(null);
    if (isOpen) {
      setTimeout(() => closeBtnRef.current?.focus(), 20);
    }
  }, [isOpen, initialProvisioning]);

  if (!isOpen) return null;

  const handleCopy = async (text: string, field: "key" | "cmd") => {
    await navigator.clipboard.writeText(text);
    setCopiedField(field);
    setTimeout(() => setCopiedField(null), 2000);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setIsSubmitting(true);

    try {
      const services = servicesInput
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const ports = portsInput
        .split(",")
        .map((p) => Number.parseInt(p.trim(), 10))
        .filter((n) => !Number.isNaN(n) && n >= 1 && n <= 65535);

      const res = await api.createServer({
        name: name.trim(),
        hostname: hostname.trim() || undefined,
        ip_address: ipAddress.trim() || undefined,
        monitored_services: services.length > 0 ? services : ["ssh"],
        allowed_ports: ports.length > 0 ? ports : undefined,
      });

      setProvisionResult({ server: res.data, info: res.provisioning });
      onCreated(res.data);
      setName("");
      setHostname("");
      setIpAddress("");
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Gagal mendaftarkan server.");
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="provision-modal-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#111827]/40 p-4"
    >
      <div className="w-full max-w-xl rounded-lg border border-[#e4e7ec] bg-white shadow-xl">
        <div className="flex items-center justify-between border-b border-[#e4e7ec] px-5 py-3.5">
          <h2 id="provision-modal-title" className="text-sm font-semibold text-[#111827]">
            {provisionResult
              ? `Agent Provisioning — ${provisionResult.server.name}`
              : "Add Server / PC Node"}
          </h2>
          <button
            ref={closeBtnRef}
            type="button"
            onClick={onClose}
            aria-label="Close modal"
            className="rounded p-1 text-[#3f4a5a] hover:bg-[#f9fafb] hover:text-[#111827] focus:outline-none focus:ring-2 focus:ring-[#111827]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {provisionResult ? (
          <div className="space-y-4 p-5">
            <div className="rounded-md border border-amber-200 bg-amber-50 p-3 text-xs text-amber-800">
              Simpan <strong>API Key</strong> ini sekarang. Backend hanya menyimpan hash{" "}
              <code>SHA-256</code> dan tidak akan menampilkan plain key lagi.
            </div>

            <div>
              <label className="block text-xs font-medium text-[#344054] mb-1.5">
                Server Bearer API Key
              </label>
              <div className="flex items-center gap-2">
                <div className="flex-1 overflow-x-auto rounded-md border border-[#e4e7ec] bg-[#f9fafb] px-3 py-2 font-mono text-xs text-[#111827]">
                  <KeyRound className="inline h-3.5 w-3.5 mr-1.5 text-[#3f4a5a]" aria-hidden="true" />
                  {provisionResult.info.api_key}
                </div>
                <button
                  type="button"
                  onClick={() => void handleCopy(provisionResult.info.api_key, "key")}
                  className="inline-flex items-center gap-1.5 rounded-md border border-[#e4e7ec] bg-white px-3 py-2 text-xs font-medium text-[#344054] hover:bg-[#f9fafb]"
                >
                  {copiedField === "key" ? (
                    <Check className="h-3.5 w-3.5 text-emerald-600" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                  {copiedField === "key" ? "Copied" : "Copy"}
                </button>
              </div>
            </div>

            <div>
              <div className="mb-2 flex items-center justify-between">
                <label className="block text-xs font-medium text-[#344054]">
                  {osTab === "windows"
                    ? "Silent Install (Windows 10/11 / Server — PowerShell Admin)"
                    : "One-Liner Install Script (Ubuntu / Debian)"}
                </label>
                <div className="inline-flex rounded-md border border-[#e4e7ec] bg-[#f9fafb] p-0.5 text-[11px]">
                  <button
                    type="button"
                    onClick={() => setOsTab("linux")}
                    className={`rounded px-2 py-0.5 font-medium ${
                      osTab === "linux" ? "bg-white text-[#111827] shadow-xs" : "text-[#3f4a5a]"
                    }`}
                  >
                    Linux
                  </button>
                  <button
                    type="button"
                    onClick={() => setOsTab("windows")}
                    className={`rounded px-2 py-0.5 font-medium ${
                      osTab === "windows" ? "bg-white text-[#111827] shadow-xs" : "text-[#3f4a5a]"
                    }`}
                  >
                    Windows (Silent)
                  </button>
                </div>
              </div>
              <div className="rounded-md border border-[#e4e7ec] bg-[#f9fafb] p-3">
                <pre className="overflow-x-auto whitespace-pre-wrap break-all font-mono text-xs text-[#111827]">
                  {osTab === "windows"
                    ? provisionResult.info.windows_install_command || ""
                    : provisionResult.info.install_command}
                </pre>
              </div>
              <button
                type="button"
                onClick={() =>
                  void handleCopy(
                    osTab === "windows"
                      ? provisionResult.info.windows_install_command || ""
                      : provisionResult.info.install_command,
                    "cmd"
                  )
                }
                className="mt-2 inline-flex items-center gap-1.5 rounded-md border border-[#e4e7ec] bg-white px-3 py-1.5 text-xs font-medium text-[#344054] hover:bg-[#f9fafb]"
              >
                {copiedField === "cmd" ? (
                  <Check className="h-3.5 w-3.5 text-emerald-600" />
                ) : (
                  <Terminal className="h-3.5 w-3.5" />
                )}
                {copiedField === "cmd" ? "Installer Copied" : "Copy Install Command"}
              </button>
            </div>

            <div className="flex justify-end border-t border-[#e4e7ec] pt-4">
              <button
                type="button"
                onClick={onClose}
                className="rounded-md bg-[#111827] px-4 py-1.5 text-xs font-medium text-white hover:bg-[#1f2937]"
              >
                Done
              </button>
            </div>
          </div>
        ) : (
          <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4 p-5">
            {errorMsg && (
              <div
                role="alert"
                className="rounded-md border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-700"
              >
                {errorMsg}
              </div>
            )}

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label htmlFor="srv-name" className="block text-xs font-medium text-[#344054] mb-1">
                  Server Alias Name *
                </label>
                <input
                  id="srv-name"
                  required
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="prod-web-01"
                  className="w-full rounded-md border border-[#d0d5dd] bg-white px-3 py-2 font-mono text-xs text-[#111827] focus:border-[#111827] focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="srv-ip" className="block text-xs font-medium text-[#344054] mb-1">
                  IP Address
                </label>
                <input
                  id="srv-ip"
                  value={ipAddress}
                  onChange={(e) => setIpAddress(e.target.value)}
                  placeholder="103.150.191.14"
                  className="w-full rounded-md border border-[#d0d5dd] bg-white px-3 py-2 font-mono text-xs text-[#111827] focus:border-[#111827] focus:outline-none"
                />
              </div>
            </div>

            <div>
              <label htmlFor="srv-host" className="block text-xs font-medium text-[#344054] mb-1">
                Hostname (optional)
              </label>
              <input
                id="srv-host"
                value={hostname}
                onChange={(e) => setHostname(e.target.value)}
                placeholder="web-01.jkt.internal"
                className="w-full rounded-md border border-[#d0d5dd] bg-white px-3 py-2 font-mono text-xs text-[#111827] focus:border-[#111827] focus:outline-none"
              />
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label htmlFor="srv-services" className="block text-xs font-medium text-[#344054] mb-1">
                  Monitored Services (CSV)
                </label>
                <input
                  id="srv-services"
                  value={servicesInput}
                  onChange={(e) => setServicesInput(e.target.value)}
                  className="w-full rounded-md border border-[#d0d5dd] bg-white px-3 py-2 font-mono text-xs text-[#111827] focus:border-[#111827] focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="srv-ports" className="block text-xs font-medium text-[#344054] mb-1">
                  Allowed Open Ports (CSV)
                </label>
                <input
                  id="srv-ports"
                  value={portsInput}
                  onChange={(e) => setPortsInput(e.target.value)}
                  className="w-full rounded-md border border-[#d0d5dd] bg-white px-3 py-2 font-mono text-xs text-[#111827] focus:border-[#111827] focus:outline-none"
                />
              </div>
            </div>

            <div className="flex items-center justify-end gap-2 border-t border-[#e4e7ec] pt-4">
              <button
                type="button"
                onClick={onClose}
                className="rounded-md border border-[#e4e7ec] bg-white px-3.5 py-1.5 text-xs font-medium text-[#344054] hover:bg-[#f9fafb]"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={isSubmitting}
                className="inline-flex items-center gap-1.5 rounded-md bg-[#111827] px-3.5 py-1.5 text-xs font-medium text-white hover:bg-[#1f2937] disabled:opacity-50"
              >
                <Plus className="h-3.5 w-3.5" />
                {isSubmitting ? "Provisioning..." : "Create & Generate Key"}
              </button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
}
