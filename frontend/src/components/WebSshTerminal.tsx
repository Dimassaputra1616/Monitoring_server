"use client";

import React, { useEffect, useRef, useState } from "react";
import { Terminal as TerminalIcon, Unplug, X } from "lucide-react";
import { AUTH_TOKEN_KEY } from "@/lib/api";
import "@xterm/xterm/css/xterm.css";

interface WebSshTerminalProps {
  isOpen?: boolean;
  embedded?: boolean;
  serverId: string;
  serverName: string;
  defaultHost: string;
  onClose?: () => void;
}

export function WebSshTerminal({
  isOpen = true,
  embedded = false,
  serverId,
  serverName,
  defaultHost,
  onClose,
}: WebSshTerminalProps) {
  const termContainerRef = useRef<HTMLDivElement>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const xtermRef = useRef<import("@xterm/xterm").Terminal | null>(null);
  const fitAddonRef = useRef<import("@xterm/addon-fit").FitAddon | null>(null);

  const [host, setHost] = useState(defaultHost);
  const [port, setPort] = useState("22");
  const [username, setUsername] = useState("root");
  const [authMode, setAuthMode] = useState<"password" | "key">("password");
  const [password, setPassword] = useState("");
  const [privateKey, setPrivateKey] = useState("");
  const [status, setStatus] = useState<"idle" | "connecting" | "connected" | "error" | "closed">("idle");
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    setHost(defaultHost);
  }, [defaultHost]);

  const cleanupSession = () => {
    if (wsRef.current) {
      try {
        wsRef.current.close();
      } catch {
        // ignore
      }
      wsRef.current = null;
    }
    if (xtermRef.current) {
      xtermRef.current.dispose();
      xtermRef.current = null;
    }
    fitAddonRef.current = null;
  };

  useEffect(() => {
    if (!isOpen) {
      cleanupSession();
      setStatus("idle");
      setErrorMsg(null);
      setPassword("");
    }
    return () => {
      cleanupSession();
    };
  }, [isOpen]);

  useEffect(() => {
    const onResize = () => {
      if (fitAddonRef.current && xtermRef.current && wsRef.current?.readyState === WebSocket.OPEN) {
        fitAddonRef.current.fit();
        wsRef.current.send(
          JSON.stringify({
            type: "resize",
            cols: xtermRef.current.cols,
            rows: xtermRef.current.rows,
          })
        );
      }
    };
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);

  if (!isOpen) return null;

  const handleConnect = async (e: React.FormEvent) => {
    e.preventDefault();
    cleanupSession();
    setErrorMsg(null);
    setStatus("connecting");

    const token = typeof window !== "undefined" ? window.localStorage.getItem(AUTH_TOKEN_KEY) : null;
    if (!token) {
      setStatus("error");
      setErrorMsg("Session token missing. Please re-login.");
      return;
    }

    const [{ Terminal }, { FitAddon }] = await Promise.all([
      import("@xterm/xterm"),
      import("@xterm/addon-fit"),
    ]);

    if (!termContainerRef.current) return;
    termContainerRef.current.innerHTML = "";

    const term = new Terminal({
      cursorBlink: true,
      fontSize: 13,
      fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace",
      theme: {
        background: "#0b0f17",
        foreground: "#e2e8f0",
        cursor: "#f8fafc",
      },
    });
    const fitAddon = new FitAddon();
    term.loadAddon(fitAddon);
    term.open(termContainerRef.current);
    fitAddon.fit();

    xtermRef.current = term;
    fitAddonRef.current = fitAddon;

    const wsProto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${wsProto}//${window.location.host}/ws/ssh`);
    wsRef.current = ws;

    ws.onopen = () => {
      ws.send(
        JSON.stringify({
          type: "connect",
          token,
          serverId,
          host: host.trim(),
          port: Number.parseInt(port, 10) || 22,
          username: username.trim(),
          password: authMode === "password" ? password : undefined,
          privateKey: authMode === "key" ? privateKey : undefined,
          cols: term.cols,
          rows: term.rows,
        })
      );
    };

    ws.onmessage = (event) => {
      try {
        const msg = JSON.parse(event.data);
        if (msg.type === "status" && msg.status === "connected") {
          setStatus("connected");
          fitAddon.fit();
          term.focus();
          return;
        }
        if (msg.type === "data" && typeof msg.data === "string") {
          const binary = atob(msg.data);
          const bytes = new Uint8Array(binary.length);
          for (let i = 0; i < binary.length; i++) {
            bytes[i] = binary.charCodeAt(i);
          }
          term.write(bytes);
          return;
        }
        if (msg.type === "error") {
          setStatus("error");
          setErrorMsg(String(msg.message || "SSH connection error"));
          return;
        }
        if (msg.type === "status" && msg.status === "closed") {
          setStatus("closed");
          term.writeln("\r\n\x1b[33m[Session closed]\x1b[0m");
        }
      } catch {
        // ignore malformed frames
      }
    };

    ws.onerror = () => {
      setStatus("error");
      setErrorMsg("WebSocket SSH gateway connection failed.");
    };

    ws.onclose = () => {
      setStatus((prev) => (prev === "error" ? "error" : "closed"));
    };

    term.onData((data) => {
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: "data", data }));
      }
    });
  };

  const handleDisconnect = () => {
    cleanupSession();
    setStatus("closed");
  };

  const content = (
    <div
      className={
        embedded
          ? "flex h-[calc(100vh-13.5rem)] min-h-[520px] w-full flex-col overflow-hidden rounded-lg border border-[#e4e7ec] bg-white"
          : "flex h-[82vh] w-full max-w-5xl flex-col overflow-hidden rounded-xl border border-[#e4e7ec] bg-white shadow-2xl"
      }
    >
        {/* Header */}
        <div className="flex items-center justify-between border-b border-[#e4e7ec] px-4 py-3">
          <div className="flex items-center gap-2.5">
            <span className="flex h-7 w-7 items-center justify-center rounded-md bg-[#111827] text-white">
              <TerminalIcon className="h-3.5 w-3.5" />
            </span>
            <div>
              <h2 className="text-sm font-semibold text-[#111827]">
                Web SSH Terminal — {serverName}
              </h2>
              <p className="font-mono text-[11px] text-[#3f4a5a]">
                {host || "no-host"}:{port} · Status:{" "}
                <span
                  className={
                    status === "connected"
                      ? "font-semibold text-emerald-700"
                      : status === "error"
                        ? "font-semibold text-rose-700"
                        : "text-[#3f4a5a]"
                  }
                >
                  {status.toUpperCase()}
                </span>
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            {status === "connected" && (
              <button
                type="button"
                onClick={handleDisconnect}
                className="inline-flex items-center gap-1 rounded-md border border-rose-200 bg-rose-50 px-2.5 py-1 text-xs font-medium text-rose-700 hover:bg-rose-100"
              >
                <Unplug className="h-3.5 w-3.5" />
                Disconnect
              </button>
            )}
            {!embedded && onClose && (
              <button
                type="button"
                onClick={onClose}
                aria-label="Close SSH Terminal"
                className="rounded p-1 text-[#3f4a5a] hover:bg-[#f9fafb] hover:text-[#111827]"
              >
                <X className="h-4 w-4" />
              </button>
            )}
          </div>
        </div>

        {/* Connection Bar */}
        {status !== "connected" && (
          <form
            onSubmit={(e) => void handleConnect(e)}
            className="border-b border-[#e4e7ec] bg-[#f9fafb] p-4 space-y-3"
          >
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-5">
              <div className="sm:col-span-2">
                <label className="block text-[11px] font-medium text-[#344054] mb-1">
                  Host / IP
                </label>
                <input
                  required
                  value={host}
                  onChange={(e) => setHost(e.target.value)}
                  placeholder="10.62.38.215"
                  className="w-full rounded-md border border-[#d0d5dd] bg-white px-2.5 py-1.5 font-mono text-xs text-[#111827]"
                />
              </div>
              <div>
                <label className="block text-[11px] font-medium text-[#344054] mb-1">Port</label>
                <input
                  type="number"
                  required
                  min={1}
                  max={65535}
                  value={port}
                  onChange={(e) => setPort(e.target.value)}
                  className="w-full rounded-md border border-[#d0d5dd] bg-white px-2.5 py-1.5 font-mono text-xs text-[#111827]"
                />
              </div>
              <div>
                <label className="block text-[11px] font-medium text-[#344054] mb-1">
                  SSH User
                </label>
                <input
                  required
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="root"
                  className="w-full rounded-md border border-[#d0d5dd] bg-white px-2.5 py-1.5 font-mono text-xs text-[#111827]"
                />
              </div>
              <div>
                <label className="block text-[11px] font-medium text-[#344054] mb-1">Auth</label>
                <select
                  value={authMode}
                  onChange={(e) => setAuthMode(e.target.value as "password" | "key")}
                  className="w-full rounded-md border border-[#d0d5dd] bg-white px-2.5 py-1.5 text-xs text-[#111827]"
                >
                  <option value="password">Password</option>
                  <option value="key">Private Key</option>
                </select>
              </div>
            </div>

            <div className="flex flex-wrap items-end gap-3">
              {authMode === "password" ? (
                <div className="flex-1 min-w-[220px]">
                  <label className="block text-[11px] font-medium text-[#344054] mb-1">
                    SSH Password
                  </label>
                  <input
                    type="password"
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="Enter SSH password"
                    className="w-full rounded-md border border-[#d0d5dd] bg-white px-2.5 py-1.5 text-xs text-[#111827]"
                  />
                </div>
              ) : (
                <div className="flex-1 min-w-[260px]">
                  <label className="block text-[11px] font-medium text-[#344054] mb-1">
                    PEM Private Key
                  </label>
                  <textarea
                    rows={2}
                    required
                    value={privateKey}
                    onChange={(e) => setPrivateKey(e.target.value)}
                    placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                    className="w-full rounded-md border border-[#d0d5dd] bg-white px-2.5 py-1.5 font-mono text-[11px] text-[#111827]"
                  />
                </div>
              )}

              <button
                type="submit"
                disabled={status === "connecting"}
                className="rounded-md bg-[#111827] px-4 py-1.5 text-xs font-medium text-white hover:bg-[#1f2937] disabled:opacity-50"
              >
                {status === "connecting" ? "Connecting..." : "Connect SSH"}
              </button>
            </div>

            {errorMsg && (
              <div className="rounded-md border border-rose-200 bg-rose-50 px-3 py-1.5 text-xs text-rose-700">
                {errorMsg}
              </div>
            )}
          </form>
        )}

        {/* Terminal Viewport */}
        <div
          ref={termContainerRef}
          className="flex-1 overflow-hidden bg-[#0b0f17] p-2"
        />
    </div>
  );

  if (embedded) {
    return content;
  }

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={`Web SSH Terminal — ${serverName}`}
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4"
    >
      {content}
    </div>
  );
}
