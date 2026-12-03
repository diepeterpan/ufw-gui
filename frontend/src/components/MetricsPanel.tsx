import { useCallback, useEffect, useState } from "react";
import { useToast } from "./Toast";

interface MetricsPanelProps {
  authHeaders: Record<string, string>;
  pollingPaused?: boolean;
  onBack: () => void;
}

type SortKey =
  | "calls"
  | "rpm_1m"
  | "total_cpu_ms"
  | "total_children_cpu_ms"
  | "avg_elapsed_ms"
  | "p95_elapsed_ms"
  | "max_elapsed_ms"
  | "total_rchar"
  | "total_wchar";

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  let val = bytes;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val.toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`;
}

function MetricsPanel({ authHeaders, pollingPaused = false, onBack }: MetricsPanelProps) {
  const { showToast } = useToast();
  const [data, setData] = useState<any>(null);
  const [disabled, setDisabled] = useState(false);
  const [loading, setLoading] = useState(true);
  const [sortBy, setSortBy] = useState<SortKey>("total_cpu_ms");
  const [filter, setFilter] = useState("");

  const fetchMetrics = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch("/api/admin/metrics", { headers: authHeaders });
      if (res.status === 404) {
        setDisabled(true);
        setData(null);
        return;
      }
      if (!res.ok) {
        showToast(`Failed to load metrics (HTTP ${res.status})`, "error");
        return;
      }
      setDisabled(false);
      setData(await res.json());
    } catch {
      showToast("Failed to reach backend for metrics.", "error");
    } finally {
      setLoading(false);
    }
  }, [authHeaders, showToast]);

  useEffect(() => {
    fetchMetrics();
  }, [fetchMetrics]);

  useEffect(() => {
    if (pollingPaused || disabled) return;
    const interval = window.setInterval(() => {
      if (!document.hidden) fetchMetrics();
    }, 5000);
    const onVisibility = () => {
      if (!document.hidden) fetchMetrics();
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      window.clearInterval(interval);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [pollingPaused, disabled, fetchMetrics]);

  const handleReset = async () => {
    try {
      const res = await fetch("/api/admin/metrics/reset", {
        method: "POST",
        headers: authHeaders,
      });
      if (res.ok) {
        showToast("Metrics counters reset.", "success");
        fetchMetrics();
      } else {
        showToast(`Failed to reset metrics (HTTP ${res.status})`, "error");
      }
    } catch {
      showToast("Failed to reset metrics.", "error");
    }
  };

  const proc = data?.process || {};
  const io = proc.io || {};
  const needle = filter.trim().toLowerCase();
  const endpoints = [...(data?.endpoints || [])]
    .filter((ep: any) =>
      needle
        ? `${ep.method} ${ep.path}`.toLowerCase().includes(needle)
        : true
    )
    .sort((a: any, b: any) => Number(b[sortBy] || 0) - Number(a[sortBy] || 0));

  return (
    <div className="wide-pane">
      <section className="glass-card">
        <div className="ufw-status-row" style={{ marginBottom: "14px", gap: "10px", flexWrap: "wrap" }}>
          <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
            <h2 style={{ margin: 0 }}>API Performance Metrics</h2>
            <button type="button" className="btn-slate" onClick={onBack}>
              Back to Dashboard
            </button>
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
            <button type="button" className="btn-primary" onClick={fetchMetrics} disabled={loading}>
              {loading ? "Refreshing..." : "Refresh"}
            </button>
            {!disabled && (
              <button type="button" className="btn-warning" onClick={handleReset}>
                Reset Counters
              </button>
            )}
          </div>
        </div>

        {disabled && (
          <div className="recovery-alert" role="note">
            API metrics collection is currently disabled. Set{" "}
            <code>UFW_GUI_ENABLE_METRICS=true</code> in the backend environment and restart the
            container to enable in-memory collection.
          </div>
        )}

        {!disabled && data && (
          <>
            <div
              style={{
                display: "grid",
                gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))",
                gap: "10px",
                marginBottom: "16px",
              }}
            >
              <div className="glass-card" style={{ padding: "10px 12px" }}>
                <div style={{ fontSize: "0.8em", color: "var(--text-muted)" }}>Process CPU (Self / Child)</div>
                <div style={{ fontSize: "1.05em", fontWeight: 600 }}>
                  {proc.self_cpu_seconds}s / {proc.children_cpu_seconds}s ({proc.avg_total_cpu_pct}%)
                </div>
              </div>
              <div className="glass-card" style={{ padding: "10px 12px" }}>
                <div style={{ fontSize: "0.8em", color: "var(--text-muted)" }}>Memory (Max RSS)</div>
                <div style={{ fontSize: "1.05em", fontWeight: 600 }}>{proc.max_rss_mb} MB</div>
              </div>
              <div className="glass-card" style={{ padding: "10px 12px" }}>
                <div style={{ fontSize: "0.8em", color: "var(--text-muted)" }}>Process I/O (R / W)</div>
                <div style={{ fontSize: "1.05em", fontWeight: 600 }}>
                  {formatBytes(io.rchar || 0)} / {formatBytes(io.wchar || 0)}
                </div>
              </div>
              <div className="glass-card" style={{ padding: "10px 12px" }}>
                <div style={{ fontSize: "0.8em", color: "var(--text-muted)" }}>Calls / Uptime</div>
                <div style={{ fontSize: "1.05em", fontWeight: 600 }}>
                  {data.total_calls} ({data.uptime_seconds}s)
                </div>
              </div>
            </div>

            <div style={{ display: "flex", gap: "10px", marginBottom: "12px", flexWrap: "wrap" }}>
              <input
                type="text"
                className="toolbar-control"
                placeholder="Filter endpoint..."
                value={filter}
                onChange={(e) => setFilter(e.target.value)}
                style={{ minWidth: "220px" }}
              />
              <button
                type="button"
                className="btn-slate"
                disabled={!needle}
                onClick={() => setFilter("")}
              >
                Reset
              </button>
              <select
                className="toolbar-control"
                aria-label="Sort metrics by"
                value={sortBy}
                onChange={(e) => setSortBy(e.target.value as SortKey)}
              >
                <option value="total_cpu_ms">Sort: Total Self CPU (ms)</option>
                <option value="total_children_cpu_ms">Sort: Total Child CPU (ms)</option>
                <option value="calls">Sort: Call Count</option>
                <option value="rpm_1m">Sort: Calls / Min (1m)</option>
                <option value="p95_elapsed_ms">Sort: P95 Latency (ms)</option>
                <option value="max_elapsed_ms">Sort: Max Latency (ms)</option>
                <option value="avg_elapsed_ms">Sort: Avg Latency (ms)</option>
                <option value="total_rchar">Sort: Read Bytes</option>
                <option value="total_wchar">Sort: Write Bytes</option>
              </select>
            </div>

            <div className="table-scroll">
              <table className="rules-table">
                <thead>
                  <tr>
                    <th>Endpoint</th>
                    <th>Calls</th>
                    <th>RPM (1m / 5m)</th>
                    <th>Elapsed Avg / P95 / Max</th>
                    <th>Self CPU (ms)</th>
                    <th>Child CPU (ms)</th>
                    <th>I/O Read / Write</th>
                    <th>Errors (4xx/5xx)</th>
                  </tr>
                </thead>
                <tbody>
                  {endpoints.length === 0 ? (
                    <tr>
                      <td colSpan={8} className="empty">
                        No API calls recorded in this window yet.
                      </td>
                    </tr>
                  ) : (
                    endpoints.map((ep: any) => (
                      <tr key={`${ep.method}-${ep.path}`}>
                        <td>
                          <code>
                            {ep.method} {ep.path}
                          </code>
                        </td>
                        <td>{ep.calls}</td>
                        <td>
                          {ep.rpm_1m} / {ep.rpm_5m}
                        </td>
                        <td>
                          {ep.avg_elapsed_ms} / {ep.p95_elapsed_ms} / {ep.max_elapsed_ms} ms
                        </td>
                        <td>{ep.total_cpu_ms}</td>
                        <td>{ep.total_children_cpu_ms}</td>
                        <td>
                          {formatBytes(ep.total_rchar)} / {formatBytes(ep.total_wchar)}
                        </td>
                        <td>
                          {ep.errors_4xx} / {ep.errors_5xx}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>

            <h3 style={{ marginTop: "20px", marginBottom: "10px" }}>Subprocesses</h3>
            <div className="table-scroll">
              <table className="rules-table">
                <thead>
                  <tr>
                    <th>Binary</th>
                    <th>Calls</th>
                    <th>Avg Elapsed (ms)</th>
                    <th>Max Elapsed (ms)</th>
                    <th>Total Elapsed (ms)</th>
                    <th>Errors</th>
                  </tr>
                </thead>
                <tbody>
                  {(data.subprocesses || []).length === 0 ? (
                    <tr>
                      <td colSpan={6} className="empty">
                        No subprocess calls recorded in this window yet.
                      </td>
                    </tr>
                  ) : (
                    (data.subprocesses || []).map((sp: any) => (
                      <tr key={sp.binary}>
                        <td><code>{sp.binary}</code></td>
                        <td>{sp.calls}</td>
                        <td>{sp.avg_elapsed_ms}</td>
                        <td>{sp.max_elapsed_ms}</td>
                        <td>{sp.total_elapsed_ms}</td>
                        <td>{sp.errors}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </>
        )}
      </section>
    </div>
  );
}

export default MetricsPanel;
