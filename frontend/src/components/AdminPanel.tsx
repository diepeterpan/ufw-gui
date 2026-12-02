import { useState } from "react";
import { useI18n } from "../i18n";
import LiveDropsTable from "./LiveDropsTable";

interface AdminPanelProps {
  auditLogs: any[];
  fwLogs: any[];
  logSource?: string;
  logEventFilter?: string;
  onLogEventFilterChange?: (val: string) => void;
  stats: any[];
  apiAction: (url: string, method: string, body?: any) => void;
}

function AdminPanel({
  auditLogs,
  fwLogs,
  logSource,
  logEventFilter,
  onLogEventFilterChange,
  stats,
  apiAction,
}: AdminPanelProps) {
  const { t } = useI18n();
  const [adminTab, setAdminTab] = useState<"audit" | "drops">("drops");
  const [auditFilter, setAuditFilter] = useState("");
  const auditNeedle = auditFilter.trim().toLowerCase();
  const filteredAuditLogs = auditNeedle
    ? auditLogs.filter((l: any) =>
        [l.ts, l.user, l.action, l.details]
          .map((v) => String(v || "").toLowerCase())
          .some((v) => v.includes(auditNeedle))
      )
    : auditLogs;

  return (
    <div className="wide-pane">
      <div className="sub-nav">
        <button
          className={adminTab === "drops" ? "sub-nav-btn active" : "sub-nav-btn"}
          onClick={() => setAdminTab("drops")}
        >
          Firewall
        </button>
        <button
          className={adminTab === "audit" ? "sub-nav-btn active" : "sub-nav-btn"}
          onClick={() => setAdminTab("audit")}
        >
          Audit
        </button>
      </div>

      {adminTab === "drops" && (
          <LiveDropsTable
            logs={fwLogs}
            logSource={logSource}
            logEventFilter={logEventFilter}
            onLogEventFilterChange={onLogEventFilterChange}
            apiAction={apiAction}
          />
      )}

      {adminTab === "audit" && (
      <>
      <section className="glass-card">
        <div className="ufw-status-row" style={{ marginBottom: "12px" }}>
          <h2 style={{ margin: 0 }}>Audit</h2>
          <div className="ufw-status-actions">
            <input
              className="toolbar-control"
              value={auditFilter}
              onChange={(e) => setAuditFilter(e.target.value)}
              placeholder="Filter audit..."
            />
            <button
              type="button"
              className="btn-slate"
              disabled={!auditNeedle}
              onClick={() => setAuditFilter("")}
            >
              Reset
            </button>
          </div>
        </div>
        <div className="table-container">
          <table className="log-table">
            <thead>
              <tr>
                <th>{t("admin.time")}</th>
                <th>{t("admin.user")}</th>
                <th>{t("admin.action")}</th>
                <th>{t("admin.details")}</th>
              </tr>
            </thead>
            <tbody>
              {filteredAuditLogs.map((l: any, i: number) => (
                <tr key={i}>
                  <td style={{ whiteSpace: "nowrap" }}>
                    {l.ts ? l.ts.replace("T", " ").slice(0, 19) : ""}
                  </td>
                  <td>{l.user}</td>
                  <td>
                    <b>{l.action}</b>
                  </td>
                  <td style={{ fontSize: "0.85em" }}>{l.details}</td>
                </tr>
              ))}
              {filteredAuditLogs.length === 0 && (
                <tr>
                  <td colSpan={4} className="empty">
                    {t("admin.no_logs")}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
      </>
      )}
    </div>
  );
}

export default AdminPanel;
