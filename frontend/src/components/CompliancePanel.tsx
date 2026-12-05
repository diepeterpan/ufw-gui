import { useCallback, useEffect, useState } from "react";

interface CompliancePanelProps {
  token: string;
  onNotify: (msg: string, type?: "success" | "error") => void;
}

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

export default function CompliancePanel({ token, onNotify }: CompliancePanelProps) {
  const [tab, setTab] = useState<"overview" | "rules" | "exposure" | "archive">("overview");
  const [staleDays, setStaleDays] = useState<number>(30);
  const [snapshot, setSnapshot] = useState<any | null>(null);
  const [loading, setLoading] = useState(false);
  const [generating, setGenerating] = useState(false);
  const [confirmDeleteReport, setConfirmDeleteReport] = useState<any | null>(null);
  const [deleting, setDeleting] = useState(false);

  const authHeaders: Record<string, string> = {
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
  };

  const loadSnapshot = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch(`/api/compliance/report?stale_days=${staleDays}`, {
        headers: authHeaders,
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data?.detail || `HTTP ${res.status}`);
      setSnapshot(data);
    } catch (err: any) {
      onNotify(err?.message || "Failed to load compliance report", "error");
    } finally {
      setLoading(false);
    }
  }, [staleDays, token]);

  useEffect(() => {
    loadSnapshot();
  }, [loadSnapshot]);

  const downloadSavedReport = async (reportId: string, filename: string) => {
    try {
      const res = await fetch(`/api/compliance/reports/${encodeURIComponent(reportId)}/download`, {
        headers: authHeaders,
      });
      if (!res.ok) {
        const errData = await res.json().catch(() => ({}));
        throw new Error(errData?.detail || `Download failed (HTTP ${res.status})`);
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename || "compliance-report.pdf";
      a.click();
      URL.revokeObjectURL(url);
    } catch (err: any) {
      onNotify(err?.message || "Failed to download report", "error");
    }
  };

  const handleGenerateAndDownload = async () => {
    setGenerating(true);
    try {
      const res = await fetch(`/api/compliance/reports/generate?stale_days=${staleDays}`, {
        method: "POST",
        headers: authHeaders,
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data?.detail || `HTTP ${res.status}`);
      const created = data?.report;
      onNotify(`Compliance report ${created?.filename || ""} archived.`, "success");
      if (created?.id) {
        await downloadSavedReport(created.id, created.filename);
      }
      await loadSnapshot();
    } catch (err: any) {
      onNotify(err?.message || "Failed to generate compliance PDF", "error");
    } finally {
      setGenerating(false);
    }
  };

  const handleDeleteReport = async () => {
    if (!confirmDeleteReport) return;
    setDeleting(true);
    try {
      const res = await fetch(`/api/compliance/reports/${encodeURIComponent(confirmDeleteReport.id)}`, {
        method: "DELETE",
        headers: authHeaders,
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data?.detail || `HTTP ${res.status}`);
      onNotify(`Deleted archived report ${confirmDeleteReport.filename}`, "success");
      setConfirmDeleteReport(null);
      await loadSnapshot();
    } catch (err: any) {
      onNotify(err?.message || "Failed to delete report", "error");
    } finally {
      setDeleting(false);
    }
  };

  const archiveReports: any[] = snapshot?.archive?.reports || [];
  const missingReports: any[] = snapshot?.archive?.missing_or_tampered || [];
  const findings: any[] = snapshot?.findings || [];
  const zeroHitRules: any[] = snapshot?.zero_hit_rules || [];
  const staleDisabled: any[] = snapshot?.stale_disabled || [];
  const unmatchedPorts: any[] = snapshot?.exposure?.unmatched_host_ports || [];
  const dockerPorts: any[] = snapshot?.exposure?.docker_nat_ports || [];

  const score = Number(snapshot?.posture_score ?? 0);
  const scoreColor = score >= 85 ? "#16a34a" : score >= 60 ? "#d97706" : "#dc2626";

  return (
    <div className="wide-pane">
      <div className="sub-nav">
        <button
          type="button"
          className={tab === "overview" ? "sub-nav-btn active" : "sub-nav-btn"}
          onClick={() => setTab("overview")}
        >
          Overview &amp; Findings ({findings.length})
        </button>
        <button
          type="button"
          className={tab === "rules" ? "sub-nav-btn active" : "sub-nav-btn"}
          onClick={() => setTab("rules")}
        >
          Rule Analysis ({zeroHitRules.length} 0-Hit)
        </button>
        <button
          type="button"
          className={tab === "exposure" ? "sub-nav-btn active" : "sub-nav-btn"}
          onClick={() => setTab("exposure")}
        >
          Exposure ({unmatchedPorts.length + dockerPorts.length})
        </button>
        <button
          type="button"
          className={tab === "archive" ? "sub-nav-btn active" : "sub-nav-btn"}
          onClick={() => setTab("archive")}
        >
          Archived Reports ({archiveReports.length})
        </button>
      </div>

      <section className="glass-card" style={{ marginTop: 0 }}>
        <div className="ufw-status-row" style={{ marginBottom: "12px", gap: "12px", flexWrap: "wrap" }}>
          <div style={{ display: "flex", alignItems: "center", gap: "12px", flexWrap: "wrap" }}>
            <h2 style={{ margin: 0 }}>Audit &amp; Compliance</h2>
            {snapshot && (
              <span
                className="badge"
                style={{
                  background: `${scoreColor}22`,
                  color: scoreColor,
                  fontWeight: 700,
                }}
              >
                Posture: {score}/100 ({snapshot.posture_grade})
              </span>
            )}
            {snapshot?.uptime?.human && (
              <span className="badge" title="Kernel iptables hit counters reset on firewall reload or host reboot">
                Host Uptime: {snapshot.uptime.human}
              </span>
            )}
          </div>

          <div className="ufw-status-actions" style={{ flexWrap: "wrap" }}>
            <label style={{ display: "inline-flex", alignItems: "center", gap: "6px", fontSize: "0.88rem" }}>
              <span>Stale Disabled:</span>
              <select
                className="toolbar-control"
                value={staleDays}
                onChange={(e) => setStaleDays(Number(e.target.value))}
                style={{ width: "auto" }}
              >
                <option value={7}>7 days</option>
                <option value={30}>30 days</option>
                <option value={90}>90 days</option>
              </select>
            </label>
            <button type="button" className="btn-slate" onClick={loadSnapshot} disabled={loading}>
              {loading ? "Refreshing..." : "Refresh"}
            </button>
            <button
              type="button"
              className="btn-primary"
              onClick={handleGenerateAndDownload}
              disabled={generating || !snapshot}
            >
              {generating ? "Generating PDF..." : "Generate & Download PDF"}
            </button>
          </div>
        </div>

        {missingReports.length > 0 && (
          <div className="diagnostic-box" role="alert" style={{ marginBottom: "14px" }}>
            <strong>Archive Integrity Alert:</strong> {missingReports.length} previously archived compliance report(s) are missing or modified on disk:{" "}
            {missingReports.map((m) => `${m.filename} (${m.status})`).join(", ")}. This is recorded in newly generated PDF reports.
          </div>
        )}

        {!snapshot ? (
          <p style={{ color: "var(--text-muted)" }}>{loading ? "Evaluating firewall posture..." : "No data available."}</p>
        ) : (
          <>
            {tab === "overview" && (
              <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
                <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(210px, 1fr))", gap: "10px" }}>
                  <div className="glass-card" style={{ margin: 0, padding: "12px" }}>
                    <div style={{ fontSize: "0.8rem", color: "var(--text-muted)" }}>UFW Status &amp; Policy</div>
                    <div style={{ fontWeight: 700, marginTop: "4px" }}>
                      {String(snapshot.ufw?.status || "unknown").toUpperCase()} ({snapshot.ufw?.defaults?.incoming || "?"} in)
                    </div>
                  </div>
                  <div className="glass-card" style={{ margin: 0, padding: "12px" }}>
                    <div style={{ fontSize: "0.8rem", color: "var(--text-muted)" }}>Active / 0-Hit Rules</div>
                    <div style={{ fontWeight: 700, marginTop: "4px" }}>
                      {snapshot.summary?.active_rules ?? 0} active ({snapshot.summary?.zero_hit_rules ?? 0} with 0 hits)
                    </div>
                  </div>
                  <div className="glass-card" style={{ margin: 0, padding: "12px" }}>
                    <div style={{ fontSize: "0.8rem", color: "var(--text-muted)" }}>Disabled / Stale (&ge;{staleDays}d)</div>
                    <div style={{ fontWeight: 700, marginTop: "4px" }}>
                      {snapshot.summary?.disabled_rules ?? 0} disabled ({snapshot.summary?.stale_disabled_rules ?? 0} stale)
                    </div>
                  </div>
                  <div className="glass-card" style={{ margin: 0, padding: "12px" }}>
                    <div style={{ fontSize: "0.8rem", color: "var(--text-muted)" }}>Curated Blocklists</div>
                    <div style={{ fontWeight: 700, marginTop: "4px" }}>
                      {snapshot.blocklists?.feed_count ?? 0} feed(s) / {(snapshot.blocklists?.total_entries ?? 0).toLocaleString()} CIDRs
                    </div>
                  </div>
                </div>

                <div className="table-container">
                  <table className="log-table">
                    <thead>
                      <tr>
                        <th>Severity</th>
                        <th>Finding</th>
                        <th>Recommendation / Detail</th>
                      </tr>
                    </thead>
                    <tbody>
                      {findings.map((f, idx) => (
                        <tr key={idx}>
                          <td>
                            <span
                              className="badge"
                              style={{
                                textTransform: "uppercase",
                                background:
                                  f.severity === "critical" || f.severity === "high"
                                    ? "rgba(220,38,38,0.18)"
                                    : f.severity === "medium"
                                      ? "rgba(217,119,6,0.18)"
                                      : "rgba(59,130,246,0.15)",
                                color:
                                  f.severity === "critical" || f.severity === "high"
                                    ? "#dc2626"
                                    : f.severity === "medium"
                                      ? "#d97706"
                                      : "var(--accent-blue)",
                              }}
                            >
                              {f.severity}
                            </span>
                          </td>
                          <td><strong>{f.title}</strong></td>
                          <td>{f.detail}</td>
                        </tr>
                      ))}
                      {findings.length === 0 && (
                        <tr>
                          <td colSpan={3} className="empty">No security posture findings detected.</td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {tab === "rules" && (
              <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
                <p style={{ margin: 0, fontSize: "0.88rem", color: "var(--text-muted)" }}>
                  Host uptime: <strong>{snapshot.uptime?.human}</strong>. Kernel <code>iptables</code> hit counters reset on firewall reload or host reboot and exclude <code>RELATED,ESTABLISHED</code> / Docker NAT traffic.
                </p>
                <div className="table-container">
                  <table className="log-table">
                    <thead>
                      <tr>
                        <th>#</th>
                        <th>To</th>
                        <th>Action</th>
                        <th>From</th>
                        <th>Comment</th>
                        <th>Hits (Since Reload/Boot)</th>
                      </tr>
                    </thead>
                    <tbody>
                      {zeroHitRules.map((zr) => (
                        <tr key={zr.id}>
                          <td>{zr.id}</td>
                          <td>{zr.to}</td>
                          <td>{zr.action}</td>
                          <td>{zr.from}</td>
                          <td>{zr.comment || "-"}</td>
                          <td className="mono">0 pkts</td>
                        </tr>
                      ))}
                      {zeroHitRules.length === 0 && (
                        <tr>
                          <td colSpan={6} className="empty">All active UFW rules have recorded hits.</td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>

                {staleDisabled.length > 0 && (
                  <div className="table-container">
                    <table className="log-table">
                      <thead>
                        <tr>
                          <th>Stale Disabled Rule (&ge;{staleDays}d)</th>
                          <th>Action</th>
                          <th>From</th>
                          <th>Age</th>
                        </tr>
                      </thead>
                      <tbody>
                        {staleDisabled.map((sr) => (
                          <tr key={sr.id}>
                            <td>{sr.to}</td>
                            <td>{sr.action}</td>
                            <td>{sr.from}</td>
                            <td>{sr.age_days} days</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            )}

            {tab === "exposure" && (
              <div className="table-container">
                <table className="log-table">
                  <thead>
                    <tr>
                      <th>Type</th>
                      <th>Address : Port / Proto</th>
                      <th>Process</th>
                      <th>Note</th>
                    </tr>
                  </thead>
                  <tbody>
                    {unmatchedPorts.map((p, i) => (
                      <tr key={`host-${i}`}>
                        <td><span className="badge">Host Listening</span></td>
                        <td className="mono">{p.address}:{p.port}/{p.proto}</td>
                        <td>{p.process}</td>
                        <td>No explicit UFW rule (governed by default incoming policy)</td>
                      </tr>
                    ))}
                    {dockerPorts.map((p, i) => (
                      <tr key={`docker-${i}`}>
                        <td><span className="badge" style={{ background: "rgba(217,119,6,0.18)", color: "#d97706" }}>Docker NAT</span></td>
                        <td className="mono">{p.address}:{p.port}/{p.proto}</td>
                        <td>{p.process}</td>
                        <td>Bypasses UFW input chain via Docker PREROUTING/DOCKER NAT</td>
                      </tr>
                    ))}
                    {unmatchedPorts.length === 0 && dockerPorts.length === 0 && (
                      <tr>
                        <td colSpan={4} className="empty">No unmatched public host ports or Docker NAT exposures detected.</td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            )}

            {tab === "archive" && (
              <div className="table-container">
                <table className="log-table">
                  <thead>
                    <tr>
                      <th>Generated</th>
                      <th>By</th>
                      <th>Score</th>
                      <th>Host Uptime</th>
                      <th>File</th>
                      <th>Size</th>
                      <th>Integrity</th>
                      <th>Manage</th>
                    </tr>
                  </thead>
                  <tbody>
                    {archiveReports.map((rep) => (
                      <tr key={rep.id}>
                        <td style={{ fontSize: "0.85em" }}>{new Date(rep.generated_at).toLocaleString()}</td>
                        <td>{rep.generated_by}</td>
                        <td className="mono">{rep.posture_score}/100</td>
                        <td>{rep.uptime_human}</td>
                        <td><code>{rep.filename}</code></td>
                        <td className="mono">{formatBytes(rep.size_bytes)}</td>
                        <td>
                          {rep.status === "available" ? (
                            <span className="badge-allow">Available</span>
                          ) : (
                            <span className="badge" style={{ background: "rgba(220,38,38,0.18)", color: "#dc2626", textTransform: "uppercase" }}>
                              {rep.status}
                            </span>
                          )}
                        </td>
                        <td className="rule-actions">
                          <button
                            type="button"
                            className="btn-mini-edit"
                            disabled={rep.status !== "available"}
                            onClick={() => downloadSavedReport(rep.id, rep.filename)}
                          >
                            Download
                          </button>
                          <button
                            type="button"
                            className="btn-mini-ban"
                            onClick={() => setConfirmDeleteReport(rep)}
                          >
                            Delete
                          </button>
                        </td>
                      </tr>
                    ))}
                    {archiveReports.length === 0 && (
                      <tr>
                        <td colSpan={8} className="empty">
                          No archived compliance reports yet. Click <strong>Generate &amp; Download PDF</strong> to create one.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            )}
          </>
        )}
      </section>

      {confirmDeleteReport && (
        <div className="modal-backdrop" onClick={() => setConfirmDeleteReport(null)}>
          <div className="modal-card" style={{ maxWidth: "440px" }} onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Delete Archived Report?</h3>
              <button
                type="button"
                className="modal-close"
                onClick={() => setConfirmDeleteReport(null)}
                aria-label="Close"
              >
                ×
              </button>
            </div>
            <p style={{ fontSize: "0.9rem", color: "var(--text-muted)" }}>
              Delete <code>{confirmDeleteReport.filename}</code> from the report archive and database? This action is recorded in the audit log.
            </p>
            <div className="modal-actions">
              <button type="button" className="btn-slate" onClick={() => setConfirmDeleteReport(null)}>
                Cancel
              </button>
              <button
                type="button"
                className="btn-mini-ban"
                onClick={handleDeleteReport}
                disabled={deleting}
              >
                {deleting ? "Deleting..." : "Delete"}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
