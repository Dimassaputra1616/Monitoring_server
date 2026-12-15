"use client";

import React, { useState } from "react";
import { formatShortTimestamp } from "@/lib/format";
import type { MetricSeriesPoint } from "@/lib/types";

interface TelemetryChartProps {
  series: MetricSeriesPoint[];
  range: "1h" | "24h" | "7d";
}

export function TelemetryChart({ series, range }: TelemetryChartProps) {
  const [hoverIndex, setHoverIndex] = useState<number | null>(null);

  if (series.length === 0) {
    return (
      <div
        role="status"
        className="flex h-60 items-center justify-center rounded-md border border-[#e4e7ec] bg-[#f9fafb] p-6 text-xs text-[#3f4a5a]"
      >
        Belum ada sampel metrik pada rentang waktu ini.
      </div>
    );
  }

  const width = 760;
  const height = 240;
  const padLeft = 40;
  const padRight = 16;
  const padTop = 16;
  const padBottom = 28;
  const innerW = width - padLeft - padRight;
  const innerH = height - padTop - padBottom;

  const getX = (idx: number) =>
    series.length === 1
      ? padLeft + innerW / 2
      : padLeft + (idx / (series.length - 1)) * innerW;

  const getY = (pct: number) => {
    const clamped = Math.max(0, Math.min(100, pct));
    return padTop + innerH - (clamped / 100) * innerH;
  };

  const buildPath = (key: "cpu_usage" | "ram_usage" | "disk_usage") =>
    series
      .map((pt, idx) => `${idx === 0 ? "M" : "L"} ${getX(idx).toFixed(1)} ${getY(pt[key]).toFixed(1)}`)
      .join(" ");

  const activePoint =
    hoverIndex !== null && series[hoverIndex]
      ? series[hoverIndex]
      : series[series.length - 1];

  return (
    <figure className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-[#e4e7ec] bg-[#f9fafb] px-3 py-2 font-mono text-xs">
        <div className="flex flex-wrap items-center gap-4">
          <span className="inline-flex items-center gap-1.5 text-[#111827]">
            <span className="h-2 w-2 rounded-full bg-[#0f172a]" aria-hidden="true" />
            CPU <strong className="tabular-nums">{activePoint.cpu_usage.toFixed(1)}%</strong>
          </span>
          <span className="inline-flex items-center gap-1.5 text-[#111827]">
            <span className="h-2 w-2 rounded-full bg-[#475467]" aria-hidden="true" />
            RAM <strong className="tabular-nums">{activePoint.ram_usage.toFixed(1)}%</strong>
          </span>
          <span className="inline-flex items-center gap-1.5 text-[#111827]">
            <span className="h-2 w-2 rounded-full bg-[#94a3b8]" aria-hidden="true" />
            Disk <strong className="tabular-nums">{activePoint.disk_usage.toFixed(1)}%</strong>
          </span>
          <span className="text-[#3f4a5a]">
            Load <span className="text-[#111827]">{activePoint.load_average}</span>
          </span>
        </div>
        <span className="text-[#3f4a5a]">
          {formatShortTimestamp(activePoint.timestamp, range)}
        </span>
      </div>

      <div className="relative overflow-hidden rounded-md border border-[#e4e7ec] bg-white p-2">
        <svg
          viewBox={`0 0 ${width} ${height}`}
          className="h-60 w-full select-none"
          role="img"
          aria-label={`Grafik deret waktu penggunaan CPU, RAM, dan Disk (${range})`}
          onMouseLeave={() => setHoverIndex(null)}
        >
          {[0, 25, 50, 75, 85, 100].map((tick) => {
            const y = getY(tick);
            const isDanger = tick === 85;
            return (
              <g key={tick}>
                <line
                  x1={padLeft}
                  y1={y}
                  x2={width - padRight}
                  y2={y}
                  stroke={isDanger ? "#fca5a5" : "#eaecf0"}
                  strokeDasharray={isDanger ? "4 4" : undefined}
                  strokeWidth={1}
                />
                <text
                  x={padLeft - 6}
                  y={y + 3}
                  textAnchor="end"
                  className={`font-mono text-[10px] ${
                    isDanger ? "fill-rose-600" : "fill-[#3f4a5a]"
                  }`}
                >
                  {tick}%
                </text>
              </g>
            );
          })}

          <path
            d={buildPath("disk_usage")}
            fill="none"
            stroke="#94a3b8"
            strokeWidth={1.5}
            strokeDasharray="3 2"
          />

          <path
            d={buildPath("ram_usage")}
            fill="none"
            stroke="#475467"
            strokeWidth={1.75}
          />

          <path
            d={buildPath("cpu_usage")}
            fill="none"
            stroke="#0f172a"
            strokeWidth={2}
          />

          {hoverIndex !== null && series[hoverIndex] && (
            <g>
              <line
                x1={getX(hoverIndex)}
                y1={padTop}
                x2={getX(hoverIndex)}
                y2={height - padBottom}
                stroke="#d0d5dd"
                strokeWidth={1}
              />
              <circle
                cx={getX(hoverIndex)}
                cy={getY(series[hoverIndex].cpu_usage)}
                r={3}
                fill="#0f172a"
              />
              <circle
                cx={getX(hoverIndex)}
                cy={getY(series[hoverIndex].ram_usage)}
                r={3}
                fill="#475467"
              />
            </g>
          )}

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
                className="fill-[#3f4a5a] font-mono text-[10px]"
              >
                {formatShortTimestamp(series[idx].timestamp, range)}
              </text>
            ))}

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
      </div>
      <figcaption className="sr-only">
        Sampel terbaru: CPU {activePoint.cpu_usage}%, RAM {activePoint.ram_usage}%, Disk{" "}
        {activePoint.disk_usage}%. Garis putus merah menandai ambang batas peringatan 85%.
      </figcaption>
    </figure>
  );
}
