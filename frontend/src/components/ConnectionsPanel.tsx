import { useMemo, useState } from "react";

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

type SortKey = "proto" | "state" | "local" | "peer" | "process" | "container";

function ConnectionsPanel({
  connectionsData,
  onRefresh,
}: ConnectionsPanelProps) {
  const [filter, setFilter] = useState("");
  const [refreshing, setRefreshing] = useState(false);
  const [sortBy, setSortBy] = useState<SortKey>("local");
  const [sortDir, setSortDir] = useState<"asc" | "desc">("asc");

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
      ? rows.filter((r) =>
          [
            r.proto,
            r.state,
            r.local_address,
            r.peer_address,
            r.process,
            r.container,
          ]
            .map((v) => String(v || "").toLowerCase())
            .some((v) => v.includes(needle))
        )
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
            </tr>
          </thead>
          <tbody>
            {filteredRows.map((r, idx) => (
              <tr key={`${r.proto}-${r.local_address}-${r.peer_address}-${idx}`}>
                <td>{r.proto.toUpperCase()}</td>
                <td>{r.state}</td>
                <td className="rule-target">{r.local_address}</td>
                <td className="rule-target">{r.peer_address}</td>
                <td>{r.process}</td>
                <td>{r.container}</td>
              </tr>
            ))}
            {filteredRows.length === 0 && (
              <tr>
                <td colSpan={6} className="empty">
                  No active connections found.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}

export default ConnectionsPanel;
