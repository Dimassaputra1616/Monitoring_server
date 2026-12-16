"use client";

import React, { useMemo, useState } from "react";
import { formatShortTimestamp } from "@/lib/format";
import type { MetricSeriesPoint } from "@/lib/types";

interface TelemetryChartProps {
  series: MetricSeriesPoint[];
  range: "1h" | "24h" | "7d";
  mode?: "resources" | "network";
}

function buildSmoothPath(points: Array<{ x: number; y: number }>): string {
  if (points.length === 0) return "";
  if (points.length === 1) return `M ${points[0].x.toFixed(1)} ${points[0].y.toFixed(1)}`;

  let d = `M ${points[0].x.toFixed(1)} ${points[0].y.toFixed(1)}`;
  for (let i = 0; i < points.length - 1; i++) {
    const p0 = points[i];
    const p1 = points[i + 1];
    const midX = ((p0.x + p1.x) / 2).toFixed(1);
    d += ` C ${midX} ${p0.y.toFixed(1)}, ${midX} ${p1.y.toFixed(1)}, ${p1.x.toFixed(1)} ${p1.y.toFixed(1)}`;
  }
  return d;
}

export function TelemetryChart({
  series,
  range,
  mode = "resources",
}: TelemetryChartProps) {
  const [hoverIndex, setHoverIndex] = useState<number | null>(null);

  const width = 780;
  const height = 248;
  const padLeft = 48;
  const padRight = 16;
  const padTop = 18;
  const padBottom = 30;
  const innerW = width - padLeft - padRight;
  const innerH = height - padTop - padBottom;
  const baselineY = padTop + innerH;

  const chartGeometry = useMemo(() => {
    if (series.length === 0) {
      return {
        maxTraffic: 100,
        primaryPoints: [] as Array<{ x: number; y: number }>,
        secondaryPoints: [] as Array<{ x: number; y: number }>,
        tertiaryPoints: [] as Array<{ x: number; y: number }>,
        primaryPath: "",
        secondaryPath: "",
        tertiaryPath: "",
        primaryArea: "",
        yTicks: [0, 25, 50, 75, 85, 100],
        getX: (_idx: number) => padLeft + innerW / 2,
        getY: (_val: number) => padTop + innerH,
      };
    }

    const getX = (idx: number) =>
      series.length === 1
        ? padLeft + innerW / 2
        : padLeft + (idx / (series.length - 1)) * innerW;

    const maxTraffic =
      mode === "network"
        ? Math.max(
            100,
            ...series.map((p) => Math.max(p.net_rx_kbps ?? 0, p.net_tx_kbps ?? 0))
          ) * 1.15
        : 100;

    const getY = (val: number) => {
      const clamped = Math.max(0, Math.min(maxTraffic, val));
      return padTop + innerH - (clamped / maxTraffic) * innerH;
    };

    const primaryPoints = series.map((pt, i) => ({
      x: getX(i),
      y: getY(mode === "network" ? (pt.net_rx_kbps ?? 0) : pt.cpu_usage),
    }));
    const secondaryPoints = series.map((pt, i) => ({
      x: getX(i),
      y: getY(mode === "network" ? (pt.net_tx_kbps ?? 0) : pt.ram_usage),
    }));
    const tertiaryPoints = series.map((pt, i) => ({
      x: getX(i),
      y: getY(pt.disk_usage),
    }));

    const primaryPath = buildSmoothPath(primaryPoints);
    const secondaryPath = buildSmoothPath(secondaryPoints);
    const tertiaryPath = mode === "resources" ? buildSmoothPath(tertiaryPoints) : "";
    const primaryArea =
      primaryPoints.length > 0
        ? `${primaryPath} L ${primaryPoints[primaryPoints.length - 1].x.toFixed(1)} ${baselineY} L ${primaryPoints[0].x.toFixed(1)} ${baselineY} Z`
        : "";

    const yTicks =
      mode === "network"
        ? [0, Math.round(maxTraffic * 0.33), Math.round(maxTraffic * 0.66), Math.round(maxTraffic)]
        : [0, 25, 50, 75, 85, 100];

    return {
      maxTraffic,
      primaryPoints,
      secondaryPoints,
      tertiaryPoints,
      primaryPath,
      secondaryPath,
      tertiaryPath,
      primaryArea,
      yTicks,
      getX,
      getY,
    };
  }, [series, mode, innerW, innerH, baselineY]);

  if (series.length === 0) {
    return (
      <div
        role="status"
        className="flex h-64 items-center justify-center rounded-lg border border-dashed border-[#e5e7eb] bg-[#f8fafc] p-6 text-xs text-[#3f4a5a]"
      >
        Belum ada sampel telemetri pada rentang waktu ini.
      </div>
    );
  }

  const {
    primaryPoints,
    secondaryPoints,
    tertiaryPoints,
    primaryPath,
    secondaryPath,
    tertiaryPath,
    primaryArea,
    yTicks,
    getX,
    getY,
  } = chartGeometry;

  const activeIdx =
    hoverIndex !== null && series[hoverIndex] ? hoverIndex : series.length - 1;
  const activePoint = series[activeIdx];

  const gradId = mode === "network" ? "netAreaGrad" : "cpuAreaGrad";

  return (
    <figure className="space-y-3">
      {/* Legend & Live Readout Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#e5e7eb] bg-[#f8fafc] px-3.5 py-2 font-mono text-xs">
        <div className="flex flex-wrap items-center gap-4">
          {mode === "network" ? (
            <>
              <span className="inline-flex items-center gap-1.5 text-[#0f172a]">
                <span className="h-2 w-2 rounded-full bg-[#0f172a]" aria-hidden="true" />
                RX <strong className="tabular-nums">{(activePoint.net_rx_kbps ?? 0).toFixed(1)} kbps</strong>
              </span>
              <span className="inline-flex items-center gap-1.5 text-[#334155]">
                <span className="h-2 w-2 rounded-full bg-[#64748b]" aria-hidden="true" />
                TX <strong className="tabular-nums">{(activePoint.net_tx_kbps ?? 0).toFixed(1)} kbps</strong>
              </span>
              <span className="text-[#3f4a5a]">
                TCP Estab <strong className="text-[#0f172a]">{activePoint.tcp_established ?? 0}</strong>
              </span>
            </>
          ) : (
            <>
              <span className="inline-flex items-center gap-1.5 text-[#0f172a]">
                <span className="h-2 w-2 rounded-full bg-[#0f172a]" aria-hidden="true" />
                CPU <strong className="tabular-nums">{activePoint.cpu_usage.toFixed(1)}%</strong>
              </span>
              <span className="inline-flex items-center gap-1.5 text-[#334155]">
                <span className="h-2 w-2 rounded-full bg-[#64748b]" aria-hidden="true" />
                RAM <strong className="tabular-nums">{activePoint.ram_usage.toFixed(1)}%</strong>
              </span>
              <span className="inline-flex items-center gap-1.5 text-[#3f4a5a]">
                <span className="h-2 w-2 rounded-full bg-[#94a3b8]" aria-hidden="true" />
                Disk <strong className="tabular-nums">{activePoint.disk_usage.toFixed(1)}%</strong>
              </span>
              <span className="text-[#3f4a5a]">
                Load <span className="text-[#0f172a]">{activePoint.load_average}</span>
              </span>
            </>
          )}
        </div>
        <span className="text-[#3f4a5a]">
          {formatShortTimestamp(activePoint.timestamp, range)}
        </span>
      </div>

      {/* Smooth Interactive SVG Area Chart */}
      <div className="relative overflow-hidden rounded-lg border border-[#e5e7eb] bg-white p-2">
        <svg
          viewBox={`0 0 ${width} ${height}`}
          className="h-64 w-full select-none"
          role="img"
          aria-label={
            mode === "network"
              ? `Grafik traffic jaringan RX dan TX (${range})`
              : `Grafik penggunaan CPU, RAM, dan Disk (${range})`
          }
          onMouseLeave={() => setHoverIndex(null)}
        >
          <defs>
            <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#0f172a" stopOpacity="0.14" />
              <stop offset="100%" stopColor="#0f172a" stopOpacity="0.0" />
            </linearGradient>
          </defs>

          {yTicks.map((tick) => {
            const y = getY(tick);
            const isDanger = mode === "resources" && tick === 85;
            return (
              <g key={tick}>
                <line
                  x1={padLeft}
                  y1={y}
                  x2={width - padRight}
                  y2={y}
                  stroke={isDanger ? "#fca5a5" : "#f1f5f9"}
                  strokeDasharray={isDanger ? "4 4" : undefined}
                  strokeWidth={1}
                />
                <text
                  x={padLeft - 8}
                  y={y + 3}
                  textAnchor="end"
                  className={`font-mono text-[10px] ${
                    isDanger ? "fill-rose-600 font-medium" : "fill-[#475467]"
                  }`}
                >
                  {mode === "network" ? `${tick}` : `${tick}%`}
                </text>
              </g>
            );
          })}

          {primaryArea && <path d={primaryArea} fill={`url(#${gradId})`} />}

          {mode === "resources" && (
            <path
              d={tertiaryPath}
              fill="none"
              stroke="#94a3b8"
              strokeWidth={1.5}
              strokeDasharray="3 3"
            />
          )}

          <path
            d={secondaryPath}
            fill="none"
            stroke="#64748b"
            strokeWidth={1.75}
            strokeDasharray={mode === "network" ? "4 3" : undefined}
          />

          <path d={primaryPath} fill="none" stroke="#0f172a" strokeWidth={2.25} />

          {/* Active Hover Vertical Guide & Points */}
          {hoverIndex !== null && series[hoverIndex] && (
            <g>
              <line
                x1={primaryPoints[hoverIndex].x}
                y1={padTop}
                x2={primaryPoints[hoverIndex].x}
                y2={baselineY}
                stroke="#cbd5e1"
                strokeDasharray="3 3"
                strokeWidth={1}
              />
              <circle
                cx={secondaryPoints[hoverIndex].x}
                cy={secondaryPoints[hoverIndex].y}
                r={3.5}
                fill="#ffffff"
                stroke="#64748b"
                strokeWidth={2}
              />
              <circle
                cx={primaryPoints[hoverIndex].x}
                cy={primaryPoints[hoverIndex].y}
                r={4.5}
                fill="#ffffff"
                stroke="#0f172a"
                strokeWidth={2.25}
              />
            </g>
          )}

          {/* X-axis timestamps */}
          {[0, Math.floor(series.length / 2), series.length - 1]
            .filter((v, i, arr) => arr.indexOf(v) === i && series[v])
            .map((idx) => (
              <text
                key={idx}
                x={getX(idx)}
                y={height - 8}
                textAnchor={
                  idx === 0 ? "start" : idx === series.length - 1 ? "end" : "middle"
                }
                className="fill-[#475467] font-mono text-[10px]"
              >
                {formatShortTimestamp(series[idx].timestamp, range)}
              </text>
            ))}

          {/* Invisible hit zones */}
          {series.map((pt, idx) => {
            const colWidth = innerW / Math.max(1, series.length);
            return (
              <rect
                key={pt.timestamp + idx}
                x={getX(idx) - colWidth / 2}
                y={padTop}
                width={Math.max(4, colWidth)}
                height={innerH}
                fill="transparent"
                onMouseEnter={() => setHoverIndex(idx)}
              />
            );
          })}
        </svg>

        {/* Floating Tooltip Card */}
        {hoverIndex !== null && series[hoverIndex] && (
          <div
            className="pointer-events-none absolute top-3 right-4 rounded-lg border border-[#e5e7eb] bg-[#0f172a] px-3 py-2 font-mono text-[11px] text-white shadow-lg"
          >
            <div className="text-slate-300 mb-1">
              {formatShortTimestamp(activePoint.timestamp, range)}
            </div>
            {mode === "network" ? (
              <div className="space-y-0.5">
                <div>RX: {(activePoint.net_rx_kbps ?? 0).toFixed(1)} kbps</div>
                <div className="text-slate-300">TX: {(activePoint.net_tx_kbps ?? 0).toFixed(1)} kbps</div>
              </div>
            ) : (
              <div className="space-y-0.5">
                <div>CPU: {activePoint.cpu_usage.toFixed(1)}%</div>
                <div className="text-slate-300">RAM: {activePoint.ram_usage.toFixed(1)}%</div>
                <div className="text-slate-400">Disk: {activePoint.disk_usage.toFixed(1)}%</div>
              </div>
            )}
          </div>
        )}
      </div>
    </figure>
  );
}
