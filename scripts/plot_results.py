#!/usr/bin/env python3
"""Render dependency-free SVG plots from an experiment aggregate.json.

Usage:
    python scripts/plot_results.py --out-dir results/20261226-...
    python scripts/plot_results.py --out-dir results/... --metric completion_time_ms_max

The script reads <out-dir>/aggregate.json written by run_experiments.py and
writes SVG bar charts with median values and min/max error whiskers under
<out-dir>/plots/. Each chart shows one metric across all scenarios so the
baseline, loss, delay and churn runs can be compared in a report.
"""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path


def _format_value(value: float, metric: str) -> str:
    if metric.endswith("ratio") or "share" in metric:
        return f"{value:.3f}"
    if metric.endswith("_ms") or metric.endswith("_ms_max"):
        return f"{value:.0f} ms"
    if metric.endswith("_kbps"):
        return f"{value:.1f} kbps"
    if abs(value) >= 100:
        return f"{value:.0f}"
    return f"{value:.2f}"


def _nice_ceiling(value: float) -> float:
    if value <= 0:
        return 1.0
    magnitude = 10 ** math.floor(math.log10(value))
    for multiplier in (1, 2, 2.5, 5, 10):
        candidate = multiplier * magnitude
        if candidate >= value:
            return candidate
    return 10 * magnitude


def render_metric_svg(
    title: str,
    series: list[tuple[str, dict]],
    metric: str,
    output_path: Path,
) -> None:
    """Write one bar/whisker SVG for a metric across scenarios."""
    if not series:
        return
    width, height = 760, 400
    left, right, top, bottom = 80, 30, 50, 80
    plot_w = width - left - right
    plot_h = height - top - bottom
    max_value = max(
        max(stats["max"], stats["median"]) for _, stats in series
    )
    scale_max = _nice_ceiling(max_value * 1.15)
    slot = plot_w / len(series)
    bar_width = min(90.0, slot * 0.55)

    def y_pos(value: float) -> float:
        return top + plot_h - (value / scale_max) * plot_h

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}">',
        f'<rect width="{width}" height="{height}" fill="#ffffff"/>',
        f'<text x="{width / 2}" y="28" text-anchor="middle" '
        f'font-family="Arial, sans-serif" font-size="18" font-weight="bold">{title}</text>',
    ]
    # Horizontal grid lines and y-axis labels.
    ticks = 5
    for i in range(ticks + 1):
        value = scale_max * i / ticks
        y = y_pos(value)
        parts.append(
            f'<line x1="{left}" y1="{y:.1f}" x2="{width - right}" y2="{y:.1f}" '
            f'stroke="#dddddd" stroke-width="1"/>'
        )
        parts.append(
            f'<text x="{left - 8}" y="{y + 4:.1f}" text-anchor="end" '
            f'font-family="Arial, sans-serif" font-size="12" fill="#333333">'
            f'{_format_value(value, metric).replace(" ms", "").replace(" kbps", "")}</text>'
        )

    colors = ["#4477aa", "#cc6677", "#228833", "#aa3377", "#66ccee"]
    for index, (scenario, stats) in enumerate(series):
        center = left + slot * (index + 0.5)
        median = stats["median"]
        low = stats["min"]
        high = stats["max"]
        bar_top = y_pos(median)
        bar_h = top + plot_h - bar_top
        color = colors[index % len(colors)]
        parts.append(
            f'<rect x="{center - bar_width / 2:.1f}" y="{bar_top:.1f}" '
            f'width="{bar_width:.1f}" height="{bar_h:.1f}" fill="{color}" '
            f'opacity="0.85"/>'
        )
        # Min/max whiskers (range across repeated seeds).
        for value in (low, high):
            y = y_pos(value)
            parts.append(
                f'<line x1="{center - bar_width / 2:.1f}" y1="{y:.1f}" '
                f'x2="{center + bar_width / 2:.1f}" y2="{y:.1f}" '
                f'stroke="#222222" stroke-width="1.5"/>'
            )
        parts.append(
            f'<line x1="{center:.1f}" y1="{y_pos(low):.1f}" '
            f'x2="{center:.1f}" y2="{y_pos(high):.1f}" '
            f'stroke="#222222" stroke-width="1.5"/>'
        )
        parts.append(
            f'<text x="{center:.1f}" y="{bar_top - 8:.1f}" text-anchor="middle" '
            f'font-family="Arial, sans-serif" font-size="12">'
            f'{_format_value(median, metric)}</text>'
        )
        parts.append(
            f'<text x="{center:.1f}" y="{height - bottom + 22}" text-anchor="middle" '
            f'font-family="Arial, sans-serif" font-size="13">{scenario}</text>'
        )
    parts.append(
        f'<text x="{width / 2}" y="{height - 14}" text-anchor="middle" '
        f'font-family="Arial, sans-serif" font-size="11" fill="#555555">'
        f'Bars = median across seeds; whiskers = min/max range</text>'
    )
    parts.append("</svg>")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(parts), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Plot aggregate P2P-CASP metrics as SVG")
    parser.add_argument("--out-dir", required=True, help="Directory with aggregate.json")
    parser.add_argument(
        "--metrics",
        default="completion_time_ms_max,duplicate_chunk_ratio,server_outbound_kbps,delay_share_3_4_for_delayed_clients",
        help="Comma-separated aggregate metric keys to plot",
    )
    args = parser.parse_args()
    out_dir = Path(args.out_dir)
    aggregate_path = out_dir / "aggregate.json"
    if not aggregate_path.exists():
        print(f"Missing {aggregate_path}; run run_experiments.py first.")
        return 1
    aggregates = json.loads(aggregate_path.read_text(encoding="utf-8"))
    plots_dir = out_dir / "plots"
    for metric in [m.strip() for m in args.metrics.split(",") if m.strip()]:
        series = []
        for scenario, entry in aggregates.items():
            stats = entry.get("metrics", {}).get(metric)
            if stats:
                series.append((scenario, stats))
        if not series:
            continue
        safe_name = metric.replace("/", "_")
        render_metric_svg(
            f"P2P-CASP: {metric}",
            series,
            metric,
            plots_dir / f"{safe_name}.svg",
        )
        print(f"wrote {plots_dir / f'{safe_name}.svg'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
