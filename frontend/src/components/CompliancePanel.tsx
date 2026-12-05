import { useCallback, useEffect, useMemo, useState } from "react";
import { useI18n } from "../i18n";
import { formatBytes, formatDateTime } from "../utils/format";
import { useToast } from "./Toast";

interface CompliancePanelProps {
  token: string;
  apiJson: (url: string, method: string, body?: any) => Promise<{ ok: boolean; error?: string; data?: any }>;
}

export default function CompliancePanel({ token, apiJson }: CompliancePanelProps) {
  const { t } = useI18n();
  const { showToast } = useToast();
  const [tab, setTab] = useState<"overview" | "rules" | "exposure" | "archive">("overview");
  const [staleDays, setStaleDays] = useState<number>(30);
  const [snapshot, setSnapshot] = useState<any | null>(null);
  const [loading, setLoading] = useState(false);
  const [generating, setGenerating] = useState(false);
  const [confirmDeleteReport, setConfirmDeleteReport] = useState<any | null>(null);
  const [deleting, setDeleting] = useState(false);

  const [findingsFilter, setFindingsFilter] = useState("");
  const [rulesFilter, setRulesFilter] = useState("");
  const [exposureFilter, setExposureFilter] = useState("");
  const [archiveFilter, setArchiveFilter] = useState("");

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
      showToast(err?.message || "Failed to load compliance report", "error");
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
      showToast(err?.message || "Failed to download report", "error");
    }
  };

  const handleGenerateAndDownload = async () => {
    setGenerating(true);
    try {
      const res = await apiJson(`/api/compliance/reports/generate?stale_days=${staleDays}`, "POST");
      if (!res.ok) {
        showToast(res.error || "Failed to generate compliance PDF", "error");
        return;
      }
      const created = res.data?.report;
      showToast(`Compliance report ${created?.filename || ""} archived.`, "success");
      if (created?.id) {
        await downloadSavedReport(created.id, created.filename);
      }
      await loadSnapshot();
    } finally {
      setGenerating(false);
    }
  };

  const handleDeleteReport = async () => {
    if (!confirmDeleteReport) return;
    setDeleting(true);
    try {
      const res = await apiJson(`/api/compliance/reports/${encodeURIComponent(confirmDeleteReport.id)}`, "DELETE");
      if (!res.ok) {
        showToast(res.error || "Failed to delete report", "error");
        return;
      }
      showToast(`Deleted archived report ${confirmDeleteReport.filename}`, "success");
      setConfirmDeleteReport(null);
      await loadSnapshot();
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

  const findingsNeedle = findingsFilter.trim().toLowerCase();
  const filteredFindings = useMemo(
    () =>
      findingsNeedle
        ? findings.filter((f) =>
            [f.severity, f.title, f.detail].join(" ").toLowerCase().includes(findingsNeedle)
          )
        : findings,
    [findings, findingsNeedle]
  );

  const rulesNeedle = rulesFilter.trim().toLowerCase();
  const filteredZeroHit = useMemo(
    () =>
      rulesNeedle
        ? zeroHitRules.filter((zr) =>
            [zr.id, zr.to, zr.action, zr.from, zr.comment].join(" ").toLowerCase().includes(rulesNeedle)
          )
        : zeroHitRules,
    [zeroHitRules, rulesNeedle]
  );

  const exposureNeedle = exposureFilter.trim().toLowerCase();
  const filteredExposure = useMemo(() => {
    const combined = [
      ...unmatchedPorts.map((p) => ({ ...p, kind: "Host Listening", note: "No explicit UFW rule (governed by default incoming policy)" })),
      ...dockerPorts.map((p) => ({ ...p, kind: "Docker NAT", note: "Bypasses UFW input chain via Docker PREROUTING/DOCKER NAT" })),
    ];
    return exposureNeedle
      ? combined.filter((p) =>
          [p.kind, p.address, p.port, p.proto, p.process, p.note].join(" ").toLowerCase().includes(exposureNeedle)
        )
      : combined;
  }, [unmatchedPorts, dockerPorts, exposureNeedle]);

  const archiveNeedle = archiveFilter.trim().toLowerCase();
  const filteredArchive = useMemo(
    () =>
      archiveNeedle
        ? archiveReports.filter((r) =>
            [r.generated_by, r.filename, r.status, r.posture_score, r.uptime_human]
              .join(" ")
              .toLowerCase()
              .includes(archiveNeedle)
          )
        : archiveReports,
    [archiveReports, archiveNeedle]
  );

  const score = Number(snapshot?.posture_score ?? 0);
  const scoreBadgeClass = score >= 85 ? "badge-ok" : score >= 60 ? "badge-warn" : "badge-danger";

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
            <h2 style={{ margin: 0 }}>{t("compliance.title")}</h2>
            {snapshot && (
              <span className={scoreBadgeClass}>
                Posture: {score}/100 ({snapshot.posture_grade})
              </span>
            )}
            {snapshot?.uptime?.human && (
              <span className="badge-muted" title="Kernel iptables hit counters reset on firewall reload or host reboot">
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
              {loading ? "Refreshing..." : t("compliance.refresh")}
            </button>
            <button
              type="button"
              className="btn-primary"
              onClick={handleGenerateAndDownload}
              disabled={generating || !snapshot}
            >
              {generating ? "Generating PDF..." : t("compliance.generate_pdf")}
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

                <div className="ufw-status-row" style={{ gap: "12px", flexWrap: "wrap" }}>
                  <h3 style={{ margin: 0 }}>Findings</h3>
                  <div className="ufw-status-actions">
                    <input
                      className="toolbar-control"
                      value={findingsFilter}
                      onChange={(e) => setFindingsFilter(e.target.value)}
                      placeholder="Filter findings..."
                    />
                    <button
                      type="button"
                      className="btn-slate"
                      disabled={!findingsNeedle}
                      onClick={() => setFindingsFilter("")}
                    >
                      {t("common.reset")}
                    </button>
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
                      {filteredFindings.map((f, idx) => {
                        const sevClass =
                          f.severity === "critical" || f.severity === "high"
                            ? "badge-danger"
                            : f.severity === "medium"
                              ? "badge-warn"
                              : "badge-muted";
                        return (
                          <tr key={idx}>
                            <td>
                              <span className={sevClass} style={{ textTransform: "uppercase" }}>
                                {f.severity}
                              </span>
                            </td>
                            <td><strong>{f.title}</strong></td>
                            <td>{f.detail}</td>
                          </tr>
                        );
                      })}
                      {filteredFindings.length === 0 && (
                        <tr>
                          <td colSpan={3} className="empty">
                            {findingsNeedle ? "No matching findings." : "No security posture findings detected."}
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {tab === "rules" && (
              <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
                <div className="ufw-status-row" style={{ gap: "12px", flexWrap: "wrap" }}>
                  <p style={{ margin: 0, fontSize: "0.88rem", color: "var(--text-muted)" }}>
                    Host uptime: <strong>{snapshot.uptime?.human}</strong>. Kernel <code>iptables</code> hit counters reset on firewall reload or host reboot.
                  </p>
                  <div className="ufw-status-actions">
                    <input
                      className="toolbar-control"
                      value={rulesFilter}
                      onChange={(e) => setRulesFilter(e.target.value)}
                      placeholder="Filter 0-hit rules..."
                    />
                    <button
                      type="button"
                      className="btn-slate"
                      disabled={!rulesNeedle}
                      onClick={() => setRulesFilter("")}
                    >
                      {t("common.reset")}
                    </button>
                  </div>
                </div>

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
                      {filteredZeroHit.map((zr) => (
                        <tr key={zr.id}>
                          <td>{zr.id}</td>
                          <td>{zr.to}</td>
                          <td>{zr.action}</td>
                          <td>{zr.from}</td>
                          <td>{zr.comment || "-"}</td>
                          <td className="mono">0 pkts</td>
                        </tr>
                      ))}
                      {filteredZeroHit.length === 0 && (
                        <tr>
                          <td colSpan={6} className="empty">
                            {rulesNeedle ? "No matching 0-hit rules." : "All active UFW rules have recorded hits."}
                          </td>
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
              <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
                <div className="ufw-status-row" style={{ gap: "12px", flexWrap: "wrap" }}>
                  <h3 style={{ margin: 0 }}>Listening &amp; Docker NAT Exposure</h3>
                  <div className="ufw-status-actions">
                    <input
                      className="toolbar-control"
                      value={exposureFilter}
                      onChange={(e) => setExposureFilter(e.target.value)}
                      placeholder="Filter exposure..."
                    />
                    <button
                      type="button"
                      className="btn-slate"
                      disabled={!exposureNeedle}
                      onClick={() => setExposureFilter("")}
                    >
                      {t("common.reset")}
                    </button>
                  </div>
                </div>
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
                      {filteredExposure.map((p, i) => (
                        <tr key={`${p.kind}-${i}`}>
                          <td>
                            <span className={p.kind === "Docker NAT" ? "badge-warn" : "badge-muted"}>
                              {p.kind}
                            </span>
                          </td>
                          <td className="mono">{p.address}:{p.port}/{p.proto}</td>
                          <td>{p.process}</td>
                          <td>{p.note}</td>
                        </tr>
                      ))}
                      {filteredExposure.length === 0 && (
                        <tr>
                          <td colSpan={4} className="empty">
                            {exposureNeedle
                              ? "No matching exposures."
                              : "No unmatched public host ports or Docker NAT exposures detected."}
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {tab === "archive" && (
              <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
                <div className="ufw-status-row" style={{ gap: "12px", flexWrap: "wrap" }}>
                  <h3 style={{ margin: 0 }}>Archived Reports</h3>
                  <div className="ufw-status-actions">
                    <input
                      className="toolbar-control"
                      value={archiveFilter}
                      onChange={(e) => setArchiveFilter(e.target.value)}
                      placeholder="Filter reports..."
                    />
                    <button
                      type="button"
                      className="btn-slate"
                      disabled={!archiveNeedle}
                      onClick={() => setArchiveFilter("")}
                    >
                      {t("common.reset")}
                    </button>
                  </div>
                </div>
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
                      {filteredArchive.map((rep) => (
                        <tr key={rep.id}>
                          <td style={{ fontSize: "0.85em" }}>{formatDateTime(rep.generated_at)}</td>
                          <td>{rep.generated_by}</td>
                          <td className="mono">{rep.posture_score}/100</td>
                          <td>{rep.uptime_human}</td>
                          <td><code>{rep.filename}</code></td>
                          <td className="mono">{formatBytes(rep.size_bytes)}</td>
                          <td>
                            {rep.status === "available" ? (
                              <span className="badge-ok">Available</span>
                            ) : (
                              <span className="badge-danger" style={{ textTransform: "uppercase" }}>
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
                              {t("common.delete")}
                            </button>
                          </td>
                        </tr>
                      ))}
                      {filteredArchive.length === 0 && (
                        <tr>
                          <td colSpan={8} className="empty">
                            {archiveNeedle
                              ? "No matching archived reports."
                              : "No archived compliance reports yet. Click Generate & Download PDF to create one."}
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </>
        )}
      </section>

      {confirmDeleteReport && (
        <div className="modal-backdrop" onClick={() => setConfirmDeleteReport(null)}>
          <div className="modal-card modal-card--sm" onClick={(e) => e.stopPropagation()}>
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
                {t("common.cancel")}
              </button>
              <button
                type="button"
                className="btn-danger"
                onClick={handleDeleteReport}
                disabled={deleting}
              >
                {deleting ? "Deleting..." : t("common.delete")}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
