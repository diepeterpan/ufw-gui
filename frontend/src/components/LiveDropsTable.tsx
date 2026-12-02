import { useState } from "react";
import { useI18n } from "../i18n";

interface LiveDropsTableProps {
  logs: any[];
  logSource?: string;
  logEventFilter?: string;
  onLogEventFilterChange?: (val: string) => void;
  apiAction: (url: string, method: string, body?: any) => void;
}

function LiveDropsTable({
  logs,
  logSource = "none",
  logEventFilter = "blocks",
  onLogEventFilterChange,
  apiAction,
}: LiveDropsTableProps) {
  const { t } = useI18n();
  const [filter, setFilter] = useState("");
  const needle = filter.trim().toLowerCase();
  const filteredLogs = needle
    ? logs.filter((l: any) =>
        [l.time, l.event, l.src, l.dst, l.proto, l.port]
          .map((v) => String(v || "").toLowerCase())
          .some((v) => v.includes(needle))
      )
    : logs;

  const sourceLabel =
    logSource === "journalctl"
      ? "journalctl"
      : logSource === "rsyslog"
        ? "rsyslog (/var/log/ufw.log)"
        : logSource === "dmesg"
          ? "dmesg"
          : "none (unavailable)";

  return (
    <section className="glass-card">
      <div className="ufw-status-row" style={{ marginBottom: "12px" }}>
        <div>
          <h2 style={{ margin: 0 }}>Firewall</h2>
          <span style={{ fontSize: "0.85em", color: "var(--text-muted)" }}>
            Log Source: <strong>{sourceLabel}</strong>
          </span>
        </div>

        <div className="ufw-status-actions" style={{ flexWrap: "wrap" }}>
          {onLogEventFilterChange && (
            <>
              <label htmlFor="ufw-event-filter" style={{ fontSize: "0.85em", color: "var(--text-muted)" }}>
                Events:
              </label>
              <select
                id="ufw-event-filter"
                className="toolbar-control"
                value={logEventFilter}
                onChange={(e) => onLogEventFilterChange(e.target.value)}
              >
                <option value="blocks">Blocks &amp; Rejects</option>
                <option value="allow">Allow &amp; Audit</option>
                <option value="all">All</option>
              </select>
            </>
          )}
          <input
            className="toolbar-control"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder="Filter entries..."
          />
          <button
            type="button"
            className="btn-slate"
            disabled={!needle}
            onClick={() => setFilter("")}
          >
            Reset
          </button>
        </div>
      </div>
      <div className="table-container">
        <table className="log-table">
          <thead>
            <tr>
              <th>{t("drops.time")}</th>
              <th>Event</th>
              <th>{t("drops.source")}</th>
              <th>Destination IP</th>
              <th>{t("drops.proto")}</th>
              <th>{t("drops.port")}</th>
              <th>{t("drops.action")}</th>
            </tr>
          </thead>
          <tbody>
            {filteredLogs.map((l: any, i: number) => (
              <tr key={i}>
                <td>{l.time}</td>
                <td>{l.event || "BLOCK"}</td>
                <td className="text-danger">{l.src}</td>
                <td>{l.dst || "-"}</td>
                <td>{l.proto}</td>
                <td>{l.port || "-"}</td>
                <td>
                  <button
                    className="btn-mini-ban"
                    onClick={() => apiAction("/api/ban", "POST", { ip: l.src })}
                  >
                    {t("drops.ban")}
                  </button>
                </td>
              </tr>
            ))}
            {filteredLogs.length === 0 && (
              <tr>
                <td colSpan={7} className="empty">
                  {t("drops.empty")}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}

export default LiveDropsTable;
