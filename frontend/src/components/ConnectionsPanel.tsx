import { useMemo, useState } from "react";

interface MatchedRule {
  id: string;
  action: string;
  to: string;
  from: string;
  interface?: string;
  in_interface?: string;
  out_interface?: string;
  log_mode?: string;
  comment?: string;
}

interface ConnectionRow {
  proto: string;
  state: string;
  local_address: string;
  local_port: number | null;
  peer_address: string;
  peer_port: number | null;
  process: string;
  pid: number | null;
  container: string;
  is_loopback: boolean;
  matched_rules?: MatchedRule[];
  match_status?: "allow" | "deny" | "none";
}

interface ConnectionsPanelProps {
  connectionsData: {
    scanned_at?: string;
    cached?: boolean;
    warnings?: string[];
    rows?: ConnectionRow[];
  } | null;
  onRefresh: () => Promise<void>;
}

type SortKey = "proto" | "state" | "local" | "peer" | "process" | "container" | "matched";

function ConnectionsPanel({
  connectionsData,
  onRefresh,
}: ConnectionsPanelProps) {
  const [filter, setFilter] = useState("");
  const [refreshing, setRefreshing] = useState(false);
  const [sortBy, setSortBy] = useState<SortKey>("local");
  const [sortDir, setSortDir] = useState<"asc" | "desc">("asc");
  const [selectedRule, setSelectedRule] = useState<MatchedRule | null>(null);

  const rows: ConnectionRow[] = connectionsData?.rows || [];
  const warnings: string[] = connectionsData?.warnings || [];

  const handleSort = (col: SortKey) => {
    if (sortBy === col) {
      setSortDir((prev) => (prev === "asc" ? "desc" : "asc"));
    } else {
      setSortBy(col);
      setSortDir("asc");
    }
  };

  const sortIndicator = (col: SortKey) => {
    if (sortBy !== col) return "";
    return sortDir === "asc" ? " ▲" : " ▼";
  };

  const needle = filter.trim().toLowerCase();
  const filteredRows = useMemo(() => {
    const base = needle
      ? rows.filter((r) => {
          const ruleText = (r.matched_rules || [])
            .map((m) => `[${m.id}] ${m.action} ${m.comment || ""}`)
            .join(" ");
          return [
            r.proto,
            r.state,
            r.local_address,
            r.peer_address,
            r.process,
            r.container,
            ruleText,
          ]
            .map((v) => String(v || "").toLowerCase())
            .some((v) => v.includes(needle));
        })
      : rows;

    const dir = sortDir === "asc" ? 1 : -1;
    return [...base].sort((a, b) => {
      if (sortBy === "local") {
        const pa = a.local_port ?? -1;
        const pb = b.local_port ?? -1;
        if (pa !== pb) return (pa - pb) * dir;
        return a.local_address.localeCompare(b.local_address) * dir;
      }
      if (sortBy === "peer") {
        const pa = a.peer_port ?? -1;
        const pb = b.peer_port ?? -1;
        if (pa !== pb) return (pa - pb) * dir;
        return a.peer_address.localeCompare(b.peer_address) * dir;
      }
      if (sortBy === "matched") {
        const ra = (a.matched_rules || []).map((m) => `[${m.id}] ${m.action}`).join(", ");
        const rb = (b.matched_rules || []).map((m) => `[${m.id}] ${m.action}`).join(", ");
        return ra.localeCompare(rb) * dir;
      }
      return String(a[sortBy] || "").localeCompare(String(b[sortBy] || "")) * dir;
    });
  }, [rows, needle, sortBy, sortDir]);

  const scannedLabel = connectionsData?.scanned_at
    ? new Date(connectionsData.scanned_at).toLocaleString()
    : "Never";

  return (
    <section className="glass-card wide-pane" style={{ marginTop: 0 }}>
      <div className="ufw-status-row" style={{ marginBottom: "12px", gap: "12px", flexWrap: "wrap" }}>
        <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
          <h2 style={{ margin: 0 }}>Active Connections</h2>
          <span style={{ fontSize: "0.85em", color: "var(--text-muted)" }}>
            Last scan: {scannedLabel}
            {connectionsData?.cached ? " (cached 10s)" : ""}
          </span>
        </div>

        <div className="ufw-status-actions" style={{ flexWrap: "wrap" }}>
          <input
            className="toolbar-control"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder="Filter connections..."
          />
          <button
            type="button"
            className="btn-slate"
            disabled={!needle}
            onClick={() => setFilter("")}
          >
            Reset
          </button>
          <button
            type="button"
            className="btn-primary"
            disabled={refreshing}
            onClick={async () => {
              setRefreshing(true);
              try {
                await onRefresh();
              } finally {
                setRefreshing(false);
              }
            }}
          >
            {refreshing ? "Scanning..." : "Rescan"}
          </button>
        </div>
      </div>

      {warnings.length > 0 && (
        <div className="diagnostic-box" role="alert" style={{ marginBottom: "12px" }}>
          <ul>
            {warnings.map((w, idx) => (
              <li key={idx}>{w}</li>
            ))}
          </ul>
        </div>
      )}

      <div className="table-container">
        <table className="log-table">
          <thead>
            <tr>
              <th onClick={() => handleSort("proto")} style={{ cursor: "pointer" }}>
                Proto{sortIndicator("proto")}
              </th>
              <th onClick={() => handleSort("state")} style={{ cursor: "pointer" }}>
                State{sortIndicator("state")}
              </th>
              <th onClick={() => handleSort("local")} style={{ cursor: "pointer" }}>
                Local{sortIndicator("local")}
              </th>
              <th onClick={() => handleSort("peer")} style={{ cursor: "pointer" }}>
                Remote Peer{sortIndicator("peer")}
              </th>
              <th onClick={() => handleSort("process")} style={{ cursor: "pointer" }}>
                Process{sortIndicator("process")}
              </th>
              <th onClick={() => handleSort("container")} style={{ cursor: "pointer" }}>
                Container / Host{sortIndicator("container")}
              </th>
              <th onClick={() => handleSort("matched")} style={{ cursor: "pointer" }}>
                UFW Rule{sortIndicator("matched")}
              </th>
            </tr>
          </thead>
          <tbody>
            {filteredRows.map((r, idx) => {
              const rowClass =
                r.match_status === "allow"
                  ? "port-match-allow"
                  : r.match_status === "deny"
                    ? "port-match-deny"
                    : "";
              const matched = r.matched_rules || [];

              return (
                <tr
                  key={`${r.proto}-${r.local_address}-${r.peer_address}-${idx}`}
                  className={rowClass || undefined}
                >
                  <td>{r.proto.toUpperCase()}</td>
                  <td>{r.state}</td>
                  <td className="rule-target">{r.local_address}</td>
                  <td className="rule-target">{r.peer_address}</td>
                  <td>{r.process}</td>
                  <td>{r.container}</td>
                  <td>
                    {matched.length > 0 ? (
                      <div style={{ display: "flex", flexWrap: "wrap", gap: "4px" }}>
                        {matched.map((m) => {
                          const isAllow =
                            m.action.toUpperCase().includes("ALLOW") ||
                            m.action.toUpperCase().includes("LIMIT");
                          return (
                            <button
                              key={`${m.id}-${m.to}`}
                              type="button"
                              className={`${isAllow ? "badge-allow" : "badge-deny"} badge-clickable`}
                              title="View firewall rule details"
                              onClick={() => setSelectedRule(m)}
                            >
                              [{m.id}] {m.action}
                            </button>
                          );
                        })}
                      </div>
                    ) : (
                      <span style={{ color: "var(--text-muted)" }}>No rule</span>
                    )}
                  </td>
                </tr>
              );
            })}
            {filteredRows.length === 0 && (
              <tr>
                <td colSpan={7} className="empty">
                  No active connections found.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {selectedRule && (
        <div className="modal-backdrop" onClick={() => setSelectedRule(null)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Rule Details [{selectedRule.id}]</h3>
              <button
                type="button"
                className="modal-close"
                onClick={() => setSelectedRule(null)}
                aria-label="Close"
              >
                ×
              </button>
            </div>
            <div className="add-form-col" style={{ gap: "10px" }}>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "8px" }}>
                <div className="add-form-col">
                  <label>ID</label>
                  <input readOnly value={`[${selectedRule.id}]`} />
                </div>
                <div className="add-form-col">
                  <label>Action</label>
                  <input readOnly value={selectedRule.action || "-"} />
                </div>
              </div>
              <div className="add-form-col">
                <label>To</label>
                <input readOnly value={selectedRule.to || "-"} />
              </div>
              <div className="add-form-col">
                <label>From</label>
                <input readOnly value={selectedRule.from || "-"} />
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "8px" }}>
                <div className="add-form-col">
                  <label>Interface</label>
                  <input
                    readOnly
                    value={
                      selectedRule.in_interface || selectedRule.out_interface
                        ? [
                            selectedRule.in_interface ? `in: ${selectedRule.in_interface}` : "",
                            selectedRule.out_interface ? `out: ${selectedRule.out_interface}` : "",
                          ]
                            .filter(Boolean)
                            .join(" / ")
                        : selectedRule.interface || "Any"
                    }
                  />
                </div>
                <div className="add-form-col">
                  <label>Log</label>
                  <input readOnly value={selectedRule.log_mode || "None"} />
                </div>
              </div>
              <div className="add-form-col">
                <label>Comment</label>
                <input readOnly value={selectedRule.comment || "-"} />
              </div>
              <div className="modal-actions">
                <button
                  type="button"
                  className="btn-primary"
                  onClick={() => setSelectedRule(null)}
                >
                  Close
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}

export default ConnectionsPanel;
