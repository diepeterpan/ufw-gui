import { useState } from "react";
import RuleModal, { type RuleFormData } from "./RuleModal";

interface MatchedRule {
  id: string | number;
  action: string;
  to: string;
  from: string;
  interface?: string;
  in_interface?: string;
  out_interface?: string;
  log_mode?: string;
  comment?: string;
}

interface PortRow {
  proto: string;
  state: string;
  local_address: string;
  port: number | null;
  process: string;
  pid: number | null;
  container: string;
  is_loopback: boolean;
  matched_rules?: MatchedRule[];
  match_status?: "allow" | "deny" | "none";
}

interface PortsPanelProps {
  portsData: {
    scanned_at?: string | null;
    cached?: boolean;
    warnings?: string[];
    rows?: PortRow[];
  } | null;
  defaults?: {
    incoming?: string;
    outgoing?: string;
    routed?: string;
  };
  apps?: string[];
  interfaces?: string[];
  onRefresh: () => Promise<void>;
  apiAction: (url: string, method: string, body?: any) => void;
}

type SortKey = "proto" | "state" | "local_address" | "process" | "container" | "firewall";

function lowestRuleId(row: PortRow): number {
  const ids = (row.matched_rules || [])
    .map((m) => Number(m.id))
    .filter((n) => Number.isFinite(n));
  return ids.length > 0 ? Math.min(...ids) : Number.MAX_SAFE_INTEGER;
}

function firewallSortKey(row: PortRow): [number, number, string] {
  const isDockerProxy = /^docker-proxy\b/i.test(String(row.process || "").trim());
  if (isDockerProxy) return [1, Number.MAX_SAFE_INTEGER, "Bypasses UFW (Docker NAT)"];
  if (row.is_loopback) return [2, Number.MAX_SAFE_INTEGER, "Loopback (N/A)"];
  const minId = lowestRuleId(row);
  if (minId !== Number.MAX_SAFE_INTEGER) {
    return [0, minId, ""];
  }
  return [3, Number.MAX_SAFE_INTEGER, row.match_status || "none"];
}

function comparePortRows(a: PortRow, b: PortRow, key: SortKey): number {
  switch (key) {
    case "proto":
      return a.proto.localeCompare(b.proto);
    case "state":
      return a.state.localeCompare(b.state);
    case "local_address": {
      const portA = a.port ?? Number.MAX_SAFE_INTEGER;
      const portB = b.port ?? Number.MAX_SAFE_INTEGER;
      if (portA !== portB) return portA - portB;
      return a.local_address.localeCompare(b.local_address);
    }
    case "process":
      return a.process.localeCompare(b.process, undefined, { numeric: true, sensitivity: "base" });
    case "container":
      return a.container.localeCompare(b.container, undefined, { numeric: true, sensitivity: "base" });
    case "firewall": {
      const [gA, idA, lblA] = firewallSortKey(a);
      const [gB, idB, lblB] = firewallSortKey(b);
      if (gA !== gB) return gA - gB;
      if (idA !== idB) return idA - idB;
      return lblA.localeCompare(lblB);
    }
  }
}

function PortsPanel({
  portsData,
  defaults,
  apps = [],
  interfaces = [],
  onRefresh,
  apiAction,
}: PortsPanelProps) {
  const [filter, setFilter] = useState("");
  const [sortKey, setSortKey] = useState<SortKey | null>(null);
  const [sortDir, setSortDir] = useState<"asc" | "desc">("asc");
  const [refreshing, setRefreshing] = useState(false);
  const [modalOpen, setModalOpen] = useState(false);
  const [modalInitialData, setModalInitialData] = useState<RuleFormData | undefined>(undefined);
  const [selectedRule, setSelectedRule] = useState<MatchedRule | null>(null);

  const rows = portsData?.rows || [];
  const warnings = portsData?.warnings || [];
  const needle = filter.trim().toLowerCase();

  const filteredRows = needle
    ? rows.filter((row) => {
        const ruleText = (row.matched_rules || [])
          .map((m) => `[${m.id}] ${m.action} ${m.to} ${m.comment || ""}`)
          .join(" ");
        return [
          row.proto,
          row.state,
          row.local_address,
          row.process,
          row.container,
          ruleText,
        ]
          .map((v) => String(v || "").toLowerCase())
          .some((v) => v.includes(needle));
      })
    : rows;

  const sortedRows = sortKey
    ? [...filteredRows].sort((a, b) => {
        const cmp = comparePortRows(a, b, sortKey);
        return sortDir === "asc" ? cmp : -cmp;
      })
    : filteredRows;

  const handleSort = (key: SortKey) => {
    if (sortKey === key) {
      setSortDir((prev) => (prev === "asc" ? "desc" : "asc"));
    } else {
      setSortKey(key);
      setSortDir("asc");
    }
  };

  const handleRescan = async () => {
    setRefreshing(true);
    try {
      await onRefresh();
    } finally {
      setRefreshing(false);
    }
  };

  const openAddModalForPort = (row: PortRow) => {
    const protoLow = String(row.proto || "").toLowerCase();
    const proto = protoLow.startsWith("tcp")
      ? "tcp"
      : protoLow.startsWith("udp")
        ? "udp"
        : "";
    const containerBase =
      row.container &&
      row.container !== "host" &&
      !row.container.startsWith("unknown") &&
      !row.container.startsWith("host /")
        ? row.container.split(" (")[0]
        : "";
    const procBase =
      row.process && row.process !== "-" ? row.process.replace(/\(\d+\)$/, "") : "";

    setModalInitialData({
      action: "allow",
      port: row.port != null ? String(row.port) : "",
      proto,
      ip: "",
      src_ip: "",
      src_port: "",
      dst_ip: "",
      interface: "",
      in_interface: "",
      out_interface: "",
      comment: containerBase || procBase,
      app: "",
      direction: "in",
      log_mode: "",
    });
    setModalOpen(true);
  };

  const handleModalSubmit = (data: RuleFormData) => {
    apiAction("/api/rule", "POST", data);
    setModalOpen(false);
  };

  const scannedLabel = portsData?.scanned_at
    ? portsData.scanned_at.replace("T", " ").slice(0, 19) + " UTC"
    : "Not scanned yet";

  return (
    <div className="main-pane main-pane-full">
      <section className="glass-card">
        <div className="ufw-status-row" style={{ marginBottom: "12px" }}>
          <div>
            <h2 style={{ margin: 0 }}>Listening</h2>
            <div style={{ fontSize: "0.82em", color: "var(--text-muted)", marginTop: "4px" }}>
              Last scanned: {scannedLabel}
              {portsData?.cached ? " (cached)" : ""}
            </div>
          </div>
          <div className="ufw-status-actions">
            <input
              className="toolbar-control"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
              placeholder="Filter ports, process, container..."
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
              onClick={handleRescan}
            >
              {refreshing ? "Scanning..." : "Rescan"}
            </button>
          </div>
        </div>

        {warnings.length > 0 && (
          <aside className="recovery-alert" role="note" style={{ marginBottom: "12px" }}>
            {warnings.join(" ")}
          </aside>
        )}

        <div className="table-container">
          <table className="log-table">
            <thead>
              <tr>
                {(
                  [
                    ["proto", "Proto"],
                    ["state", "State"],
                    ["local_address", "Local Address:Port"],
                    ["process", "Process"],
                    ["container", "Container"],
                    ["firewall", "Firewall"],
                  ] as [SortKey, string][]
                ).map(([key, label]) => {
                  const isActive = sortKey === key;
                  return (
                    <th
                      key={key}
                      aria-sort={
                        isActive ? (sortDir === "asc" ? "ascending" : "descending") : "none"
                      }
                    >
                      <button
                        type="button"
                        className="sortable-th-btn"
                        onClick={() => handleSort(key)}
                      >
                        <span>{label}</span>
                        {isActive && (
                          <span className="sort-indicator" aria-hidden="true">
                            {sortDir === "asc" ? "▲" : "▼"}
                          </span>
                        )}
                      </button>
                    </th>
                  );
                })}
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {sortedRows.map((row, idx) => {
                const isDockerProxy = /^docker-proxy\b/i.test(String(row.process || "").trim());
                const isLoopback = Boolean(row.is_loopback);
                const rowClass =
                  isDockerProxy || isLoopback
                    ? ""
                    : row.match_status === "allow"
                      ? "port-match-allow"
                      : row.match_status === "deny"
                        ? "port-match-deny"
                        : "";
                const matched = row.matched_rules || [];
                const defPolicy = defaults?.incoming?.trim().toLowerCase();

                return (
                  <tr key={`${row.proto}-${row.local_address}-${idx}`} className={rowClass || undefined}>
                    <td>
                      <b>{row.proto}</b>
                    </td>
                    <td>{row.state}</td>
                    <td style={{ fontFamily: "monospace" }}>
                      {row.local_address}
                      {row.is_loopback && (
                        <span
                          style={{
                            marginLeft: "6px",
                            fontSize: "0.78em",
                            color: "var(--text-muted)",
                          }}
                        >
                          (loopback)
                        </span>
                      )}
                    </td>
                    <td>{row.process}</td>
                    <td>{row.container}</td>
                    <td>
                      {isDockerProxy ? (
                        <span
                          className="badge"
                          title="Docker bridge-published ports are DNAT'd via Docker's PREROUTING / DOCKER chains and bypass ufw-user-input"
                        >
                          Bypasses UFW (Docker NAT)
                        </span>
                      ) : isLoopback ? (
                        <span
                          className="badge-allow"
                          title="Loopback sockets (127.0.0.1 / ::1) are not reachable externally and are unconditionally allowed on lo by /etc/ufw/before.rules"
                        >
                          Loopback (N/A)
                        </span>
                      ) : matched.length > 0 ? (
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
                      ) : defPolicy && ["allow", "deny", "reject"].includes(defPolicy) ? (
                        <span
                          className={defPolicy === "allow" ? "badge-allow" : "badge-deny"}
                          title="No explicit rule matched; governed by UFW default incoming policy"
                        >
                          Default: {defPolicy.toUpperCase()}
                        </span>
                      ) : (
                        <span style={{ color: "var(--text-muted)", fontSize: "0.85em" }}>
                          No matching rule
                        </span>
                      )}
                    </td>
                    <td>
                      {!isDockerProxy && !isLoopback && matched.length === 0 && row.port != null && (
                        <div className="rule-actions">
                          <button
                            type="button"
                            className="btn-mini-edit"
                            onClick={() => openAddModalForPort(row)}
                          >
                            Add Rule
                          </button>
                        </div>
                      )}
                    </td>
                  </tr>
                );
              })}
              {sortedRows.length === 0 && (
                <tr>
                  <td colSpan={7} className="empty">
                    {portsData ? "No listening ports found." : "Loading listening ports..."}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      <RuleModal
        isOpen={modalOpen}
        mode="add"
        initialData={modalInitialData}
        apps={apps}
        interfaces={interfaces}
        onClose={() => setModalOpen(false)}
        onSubmit={handleModalSubmit}
      />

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
    </div>
  );
}

export default PortsPanel;
