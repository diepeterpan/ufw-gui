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
  direction?: "in" | "out";
  matched_rules?: MatchedRule[];
  match_status?: "allow" | "deny" | "none";
  bytes_in?: number | null;
  bytes_out?: number | null;
  packets_in?: number | null;
  packets_out?: number | null;
  counter_source?: string | null;
}

interface DockerConnectionRow {
  proto: string;
  direction?: "in" | "out";
  state: string;
  client_address: string;
  host_address: string;
  host_port: number | null;
  container_address: string;
  container_port: number | null;
  container: string;
  bytes_in?: number | null;
  bytes_out?: number | null;
  packets_in?: number | null;
  packets_out?: number | null;
  counter_source?: string | null;
}

interface ConnectionsPanelProps {
  connectionsData: {
    scanned_at?: string;
    cached?: boolean;
    conntrack_acct_enabled?: boolean;
    warnings?: string[];
    rows?: ConnectionRow[];
    docker_rows?: DockerConnectionRow[];
  } | null;
  defaults?: {
    incoming?: string;
    outgoing?: string;
    routed?: string;
  };
  showCounters?: boolean;
  onToggleCounters?: () => void;
  onRefresh: () => Promise<void>;
}

type SortKey =
  | "proto"
  | "direction"
  | "state"
  | "local"
  | "peer"
  | "process"
  | "container"
  | "traffic"
  | "matched";

type DockerSortKey =
  | "proto"
  | "direction"
  | "state"
  | "client"
  | "host"
  | "target"
  | "container"
  | "traffic";

function formatTrafficBytes(bytes?: number | null): string {
  if (bytes === null || bytes === undefined) return "-";
  if (bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let val = bytes;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val.toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`;
}

function renderTrafficCell(row: {
  bytes_in?: number | null;
  bytes_out?: number | null;
  packets_in?: number | null;
  packets_out?: number | null;
  counter_source?: string | null;
}) {
  const hasIn = row.bytes_in !== null && row.bytes_in !== undefined;
  const hasOut = row.bytes_out !== null && row.bytes_out !== undefined;
  if (!hasIn && !hasOut) {
    return (
      <span
        style={{ color: "var(--text-muted)" }}
        title="Traffic counters unavailable for this socket/protocol"
      >
        N/A
      </span>
    );
  }
  const pktIn = row.packets_in ?? 0;
  const pktOut = row.packets_out ?? 0;
  const srcLabel = row.counter_source ? ` (${row.counter_source})` : "";
  const tooltip = `In: ${pktIn} pkts (${row.bytes_in ?? 0} B) | Out: ${pktOut} pkts (${row.bytes_out ?? 0} B)${srcLabel}`;
  return (
    <span title={tooltip} style={{ whiteSpace: "nowrap", fontSize: "0.88em" }}>
      ↓ {formatTrafficBytes(row.bytes_in)} / ↑ {formatTrafficBytes(row.bytes_out)}
    </span>
  );
}

function ConnectionsPanel({
  connectionsData,
  defaults,
  showCounters = false,
  onToggleCounters,
  onRefresh,
}: ConnectionsPanelProps) {
  const [connTab, setConnTab] = useState<"host" | "docker">("host");
  const [filter, setFilter] = useState("");
  const [refreshing, setRefreshing] = useState(false);
  const [sortBy, setSortBy] = useState<SortKey>("local");
  const [sortDir, setSortDir] = useState<"asc" | "desc">("asc");
  const [dockerSortBy, setDockerSortBy] = useState<DockerSortKey>("host");
  const [dockerSortDir, setDockerSortDir] = useState<"asc" | "desc">("asc");
  const [selectedRule, setSelectedRule] = useState<MatchedRule | null>(null);

  const rows: ConnectionRow[] = connectionsData?.rows || [];
  const dockerRows: DockerConnectionRow[] = connectionsData?.docker_rows || [];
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
            r.direction || "",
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
      if (sortBy === "traffic") {
        const ta = (a.bytes_in ?? -1) + (a.bytes_out ?? -1);
        const tb = (b.bytes_in ?? -1) + (b.bytes_out ?? -1);
        return (ta - tb) * dir;
      }
      if (sortBy === "matched") {
        const minId = (row: ConnectionRow) => {
          const ids = (row.matched_rules || [])
            .map((m) => Number(m.id))
            .filter((n) => Number.isFinite(n));
          return ids.length > 0 ? Math.min(...ids) : Number.MAX_SAFE_INTEGER;
        };
        const idA = minId(a);
        const idB = minId(b);
        if (idA !== idB) return (idA - idB) * dir;
        const label = (row: ConnectionRow) => {
          if ((row.matched_rules || []).length > 0) {
            return (row.matched_rules || []).map((m) => `[${m.id}] ${m.action}`).join(", ");
          }
          const pol = (row.direction === "in" ? defaults?.incoming : defaults?.outgoing)
            ?.trim()
            .toLowerCase();
          return pol && ["allow", "deny", "reject"].includes(pol)
            ? `Default: ${pol.toUpperCase()}`
            : "No rule";
        };
        return label(a).localeCompare(label(b)) * dir;
      }
      return String(a[sortBy] || "").localeCompare(String(b[sortBy] || "")) * dir;
    });
  }, [rows, needle, sortBy, sortDir]);

  const handleDockerSort = (col: DockerSortKey) => {
    if (dockerSortBy === col) {
      setDockerSortDir((prev) => (prev === "asc" ? "desc" : "asc"));
    } else {
      setDockerSortBy(col);
      setDockerSortDir("asc");
    }
  };

  const dockerSortIndicator = (col: DockerSortKey) => {
    if (dockerSortBy !== col) return "";
    return dockerSortDir === "asc" ? " ▲" : " ▼";
  };

  const filteredDockerRows = useMemo(() => {
    const base = needle
      ? dockerRows.filter((r) =>
          [
            r.proto,
            r.direction || "",
            r.state,
            r.client_address,
            r.host_address,
            r.container_address,
            r.container,
          ]
            .map((v) => String(v || "").toLowerCase())
            .some((v) => v.includes(needle))
        )
      : dockerRows;

    const dir = dockerSortDir === "asc" ? 1 : -1;
    return [...base].sort((a, b) => {
      if (dockerSortBy === "host") {
        const pa = a.host_port ?? -1;
        const pb = b.host_port ?? -1;
        if (pa !== pb) return (pa - pb) * dir;
        return a.host_address.localeCompare(b.host_address) * dir;
      }
      if (dockerSortBy === "target") {
        const pa = a.container_port ?? -1;
        const pb = b.container_port ?? -1;
        if (pa !== pb) return (pa - pb) * dir;
        return a.container_address.localeCompare(b.container_address) * dir;
      }
      if (dockerSortBy === "traffic") {
        const ta = (a.bytes_in ?? -1) + (a.bytes_out ?? -1);
        const tb = (b.bytes_in ?? -1) + (b.bytes_out ?? -1);
        return (ta - tb) * dir;
      }
      if (dockerSortBy === "client") {
        return a.client_address.localeCompare(b.client_address) * dir;
      }
      return String(a[dockerSortBy] || "").localeCompare(String(b[dockerSortBy] || "")) * dir;
    });
  }, [dockerRows, needle, dockerSortBy, dockerSortDir]);

  const scannedLabel = connectionsData?.scanned_at
    ? new Date(connectionsData.scanned_at).toLocaleString()
    : "Never";

  return (
    <div className="wide-pane">
      <div className="sub-nav">
        <button
          type="button"
          className={connTab === "host" ? "sub-nav-btn active" : "sub-nav-btn"}
          onClick={() => setConnTab("host")}
        >
          Host Connections ({rows.length})
        </button>
        <button
          type="button"
          className={connTab === "docker" ? "sub-nav-btn active" : "sub-nav-btn"}
          onClick={() => setConnTab("docker")}
        >
          Docker-Proxy ({dockerRows.length})
        </button>
      </div>

      <section className="glass-card" style={{ marginTop: 0 }}>
        <div className="ufw-status-row" style={{ marginBottom: "12px", gap: "12px", flexWrap: "wrap" }}>
          <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
            <h2 style={{ margin: 0 }}>
              {connTab === "host" ? "Host Connections" : "Docker-Proxy / NAT Connections"}
            </h2>
            <span style={{ fontSize: "0.85em", color: "var(--text-muted)" }}>
              Last scan: {scannedLabel}
              {connectionsData?.cached ? ` (cached ${showCounters ? "5s" : "10s"})` : ""}
            </span>
          </div>

        <div className="ufw-status-actions" style={{ flexWrap: "wrap" }}>
          {onToggleCounters && (
            <button
              type="button"
              className={showCounters ? "btn-primary" : "btn-slate"}
              onClick={onToggleCounters}
              title="Toggle per-connection byte & packet counters (5s cache when On)"
            >
              {showCounters ? "Counters: On" : "Counters: Off"}
            </button>
          )}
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

      {connTab === "docker" && (
        <p className="recovery-notice" role="note" style={{ marginBottom: "12px", fontSize: "0.9em" }}>
          Docker bridge-published ports are DNAT&apos;d via Docker&apos;s <code>PREROUTING</code> /{" "}
          <code>DOCKER</code> chains and bypass <code>ufw-user-input</code>.
        </p>
      )}

      {connTab === "host" ? (
      <div className="table-container">
        <table className="log-table">
          <thead>
            <tr>
              <th onClick={() => handleSort("proto")} style={{ cursor: "pointer" }}>
                Proto{sortIndicator("proto")}
              </th>
              <th onClick={() => handleSort("direction")} style={{ cursor: "pointer" }}>
                Direction{sortIndicator("direction")}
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
              {showCounters && (
                <th onClick={() => handleSort("traffic")} style={{ cursor: "pointer" }}>
                  Traffic{sortIndicator("traffic")}
                </th>
              )}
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
                  <td>
                    <span
                      className={r.direction === "in" ? "badge-allow" : "badge"}
                      title={
                        r.direction === "in"
                          ? "Inbound (local port is listening)"
                          : "Outbound (ephemeral/client local port)"
                      }
                    >
                      {(r.direction || "out").toUpperCase()}
                    </span>
                  </td>
                  <td>{r.state}</td>
                  <td className="rule-target">{r.local_address}</td>
                  <td className="rule-target">{r.peer_address}</td>
                  <td>{r.process}</td>
                  <td>{r.container}</td>
                  {showCounters && <td>{renderTrafficCell(r)}</td>}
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
                    ) : (() => {
                      const defPolicy = (
                        r.direction === "in" ? defaults?.incoming : defaults?.outgoing
                      )
                        ?.trim()
                        .toLowerCase();
                      if (defPolicy && ["allow", "deny", "reject"].includes(defPolicy)) {
                        return (
                          <span
                            className={defPolicy === "allow" ? "badge-allow" : "badge-deny"}
                            title={`No explicit rule matched; governed by UFW default ${
                              r.direction === "in" ? "incoming" : "outgoing"
                            } policy`}
                          >
                            Default: {defPolicy.toUpperCase()}
                          </span>
                        );
                      }
                      return <span style={{ color: "var(--text-muted)" }}>No rule</span>;
                    })()}
                  </td>
                </tr>
              );
            })}
            {filteredRows.length === 0 && (
              <tr>
                <td colSpan={showCounters ? 9 : 8} className="empty">
                  {connectionsData ? "No active connections found." : "Loading active connections..."}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      ) : (
      <div>
        {showCounters && connectionsData && connectionsData.conntrack_acct_enabled === false && (
          <p className="recovery-alert" role="note" style={{ marginBottom: "12px" }}>
            Host kernel accounting is disabled (<code>net.netfilter.nf_conntrack_acct=0</code>), so
            Docker-Proxy counters show <code>N/A</code>. To enable for new connections, run{" "}
            <code>sudo sysctl -w net.netfilter.nf_conntrack_acct=1</code> on the host (cannot be set
            via Docker Compose with <code>network_mode: host</code>).{" "}
            <strong>Note:</strong> adds 32 B/flow RAM and minor per-packet CPU overhead (only
            significant on high-PPS multi-10Gb/s routers; revert anytime with <code>=0</code>).
          </p>
        )}
      <div className="table-container">
        <table className="log-table">
          <thead>
            <tr>
              <th onClick={() => handleDockerSort("proto")} style={{ cursor: "pointer" }}>
                Proto{dockerSortIndicator("proto")}
              </th>
              <th onClick={() => handleDockerSort("direction")} style={{ cursor: "pointer" }}>
                Direction{dockerSortIndicator("direction")}
              </th>
              <th onClick={() => handleDockerSort("state")} style={{ cursor: "pointer" }}>
                State{dockerSortIndicator("state")}
              </th>
              <th onClick={() => handleDockerSort("client")} style={{ cursor: "pointer" }}>
                Remote Client{dockerSortIndicator("client")}
              </th>
              <th onClick={() => handleDockerSort("host")} style={{ cursor: "pointer" }}>
                Host Published{dockerSortIndicator("host")}
              </th>
              <th onClick={() => handleDockerSort("target")} style={{ cursor: "pointer" }}>
                Container Target{dockerSortIndicator("target")}
              </th>
              <th onClick={() => handleDockerSort("container")} style={{ cursor: "pointer" }}>
                Container{dockerSortIndicator("container")}
              </th>
              {showCounters && (
                <th onClick={() => handleDockerSort("traffic")} style={{ cursor: "pointer" }}>
                  Traffic{dockerSortIndicator("traffic")}
                </th>
              )}
              <th>Firewall Path</th>
            </tr>
          </thead>
          <tbody>
            {filteredDockerRows.map((r, idx) => (
              <tr key={`${r.proto}-${r.client_address}-${r.container_address}-${idx}`}>
                <td>{r.proto.toUpperCase()}</td>
                <td>
                  <span
                    className={(r.direction || "in") === "in" ? "badge-allow" : "badge"}
                    title={
                      (r.direction || "in") === "in"
                        ? "Inbound DNAT to container"
                        : "Outbound SNAT/MASQUERADE from container"
                    }
                  >
                    {(r.direction || "in").toUpperCase()}
                  </span>
                </td>
                <td>{r.state}</td>
                <td className="rule-target">{r.client_address}</td>
                <td className="rule-target">{r.host_address}</td>
                <td className="rule-target">{r.container_address}</td>
                <td>{r.container}</td>
                {showCounters && <td>{renderTrafficCell(r)}</td>}
                <td>
                  <span className="badge">Bypasses UFW (Docker NAT)</span>
                </td>
              </tr>
            ))}
            {filteredDockerRows.length === 0 && (
              <tr>
                <td colSpan={showCounters ? 9 : 8} className="empty">
                  {connectionsData
                    ? "No active Docker-Proxy / NAT connections found."
                    : "Loading Docker-Proxy / NAT connections..."}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      </div>
      )}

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
    </div>
  );
}

export default ConnectionsPanel;
