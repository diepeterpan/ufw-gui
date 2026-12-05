import { useMemo, useState } from "react";
import { formatDateTime } from "../utils/format";
import { useToast } from "./Toast";

interface NetworkPanelProps {
  networkData: any;
  onRefresh: () => Promise<void> | void;
}

export default function NetworkPanel({ networkData, onRefresh }: NetworkPanelProps) {
  const { showToast } = useToast();
  const [tab, setTab] = useState<"topology" | "interfaces" | "docker">("topology");
  const [refreshing, setRefreshing] = useState(false);
  const [ifaceFilter, setIfaceFilter] = useState("");
  const [dockerFilter, setDockerFilter] = useState("");

  const interfaces: any[] = networkData?.interfaces || [];
  const dockerNetworks: any[] = networkData?.docker_networks || [];
  const correlations: any[] = networkData?.correlations || [];
  const hints: string[] = networkData?.ufw_hints || [];
  const warnings: string[] = networkData?.warnings || [];
  const summary = networkData?.summary || {};
  const forwarding = networkData?.forwarding || {};

  const handleRefresh = async () => {
    setRefreshing(true);
    try {
      await onRefresh();
    } finally {
      setRefreshing(false);
    }
  };

  const copyText = async (val: string) => {
    try {
      await navigator.clipboard.writeText(val);
      showToast(`Copied '${val}'`, "success");
    } catch {
      showToast("Clipboard unavailable", "error");
    }
  };

  const ifaceNeedle = ifaceFilter.trim().toLowerCase();
  const filteredIfaces = useMemo(
    () =>
      ifaceNeedle
        ? interfaces.filter((i) =>
            [i.name, i.type, i.state, i.gateway, i.docker_network, ...(i.ipv4 || []), ...(i.ipv6 || [])]
              .filter(Boolean)
              .join(" ")
              .toLowerCase()
              .includes(ifaceNeedle)
          )
        : interfaces,
    [interfaces, ifaceNeedle]
  );

  const dockerNeedle = dockerFilter.trim().toLowerCase();
  const filteredDocker = useMemo(
    () =>
      dockerNeedle
        ? dockerNetworks.filter((dn) =>
            [
              dn.name,
              dn.driver,
              dn.bridge_iface,
              ...(dn.subnets || []),
              ...(dn.containers || []).flatMap((c: any) => [c.name, c.ipv4, ...(c.published_ports || [])]),
            ]
              .filter(Boolean)
              .join(" ")
              .toLowerCase()
              .includes(dockerNeedle)
          )
        : dockerNetworks,
    [dockerNetworks, dockerNeedle]
  );

  const internalZoneItems = dockerNetworks.filter((d) => d.internal || d.driver === "bridge");
  const hostZoneItems = interfaces.filter((i) => i.type === "VPN" || i.type === "Docker Bridge" || i.type === "Loopback");
  const externalZoneItems = interfaces.filter((i) => i.type === "WAN" || i.type === "LAN" || i.type === "WiFi");

  const typeBadgeClass = (type: string) => {
    if (type === "WAN") return "badge-danger";
    if (type === "LAN" || type === "WiFi") return "badge-ok";
    if (type === "VPN" || type === "Docker Bridge") return "badge-warn";
    return "badge-muted";
  };

  return (
    <div className="wide-pane">
      <div className="sub-nav">
        <button
          type="button"
          className={tab === "topology" ? "sub-nav-btn active" : "sub-nav-btn"}
          onClick={() => setTab("topology")}
        >
          Topology &amp; Flows
        </button>
        <button
          type="button"
          className={tab === "interfaces" ? "sub-nav-btn active" : "sub-nav-btn"}
          onClick={() => setTab("interfaces")}
        >
          Host Interfaces ({interfaces.length})
        </button>
        <button
          type="button"
          className={tab === "docker" ? "sub-nav-btn active" : "sub-nav-btn"}
          onClick={() => setTab("docker")}
        >
          Docker Networks ({dockerNetworks.length})
        </button>
      </div>

      <section className="glass-card" style={{ marginTop: 0 }}>
        <div className="ufw-status-row" style={{ marginBottom: "12px", gap: "12px", flexWrap: "wrap" }}>
          <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
            <h2 style={{ margin: 0 }}>Network Topology</h2>
            <span className="badge-muted">Read-only</span>
            {networkData?.collected_at && (
              <span style={{ fontSize: "0.82rem", color: "var(--text-muted)" }}>
                Updated: {formatDateTime(networkData.collected_at)}
              </span>
            )}
          </div>

          <div className="ufw-status-actions">
            <button type="button" className="btn-primary" onClick={handleRefresh} disabled={refreshing}>
              {refreshing ? "Refreshing..." : "Refresh"}
            </button>
          </div>
        </div>

        {warnings.length > 0 && (
          <div className="diagnostic-box" role="alert" style={{ marginBottom: "12px" }}>
            {warnings.map((w, idx) => (
              <div key={idx}>{w}</div>
            ))}
          </div>
        )}

        {!networkData ? (
          <p style={{ color: "var(--text-muted)" }}>Loading host &amp; container network topology...</p>
        ) : (
          <>
            {tab === "topology" && (
              <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
                <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(190px, 1fr))", gap: "10px" }}>
                  <div className="glass-card" style={{ margin: 0, padding: "12px" }}>
                    <div style={{ fontSize: "0.8rem", color: "var(--text-muted)" }}>Primary Uplink (WAN)</div>
                    <div style={{ fontWeight: 700, marginTop: "4px" }}>{summary.default_uplink || "None detected"}</div>
                  </div>
                  <div className="glass-card" style={{ margin: 0, padding: "12px" }}>
                    <div style={{ fontSize: "0.8rem", color: "var(--text-muted)" }}>Host Interfaces</div>
                    <div style={{ fontWeight: 700, marginTop: "4px" }}>
                      {summary.lan_count ?? 0} LAN/WiFi, {summary.vpn_count ?? 0} VPN, {summary.docker_bridge_count ?? 0} Bridges
                    </div>
                  </div>
                  <div className="glass-card" style={{ margin: 0, padding: "12px" }}>
                    <div style={{ fontSize: "0.8rem", color: "var(--text-muted)" }}>Docker Topology</div>
                    <div style={{ fontWeight: 700, marginTop: "4px" }}>
                      {summary.docker_network_count ?? 0} networks / {summary.docker_container_count ?? 0} containers
                    </div>
                  </div>
                  <div className="glass-card" style={{ margin: 0, padding: "12px" }}>
                    <div style={{ fontSize: "0.8rem", color: "var(--text-muted)" }}>Kernel IP Forwarding</div>
                    <div style={{ fontWeight: 700, marginTop: "4px" }}>
                      IPv4: {forwarding.ipv4 ? "On" : "Off"} / IPv6: {forwarding.ipv6 ? "On" : "Off"}
                    </div>
                  </div>
                </div>

                {/* Visual 3-Zone Correlation Diagram */}
                <div
                  style={{
                    display: "grid",
                    gridTemplateColumns: "repeat(auto-fit, minmax(240px, 1fr))",
                    gap: "12px",
                    alignItems: "stretch",
                  }}
                >
                  <div className="glass-card" style={{ margin: 0, padding: "12px", borderLeft: "4px solid var(--status-warn)" }}>
                    <h3 style={{ margin: "0 0 8px", fontSize: "0.95rem" }}>1. Internal &amp; Containers</h3>
                    <div style={{ display: "flex", flexDirection: "column", gap: "6px", fontSize: "0.84rem" }}>
                      {internalZoneItems.length === 0 && (
                        <span style={{ color: "var(--text-muted)" }}>No container bridge networks.</span>
                      )}
                      {internalZoneItems.map((dn) => (
                        <div key={dn.id} style={{ padding: "6px 8px", borderRadius: "6px", background: "var(--hover-overlay)" }}>
                          <strong>{dn.name}</strong>{" "}
                          <span className={dn.internal ? "badge-muted" : "badge-warn"}>
                            {dn.internal ? "Internal" : dn.bridge_iface || dn.driver}
                          </span>
                          <div style={{ fontSize: "0.78rem", color: "var(--text-muted)", marginTop: "2px" }}>
                            {(dn.subnets || []).join(", ") || "No subnet"} — {dn.container_count} container(s)
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>

                  <div className="glass-card" style={{ margin: 0, padding: "12px", borderLeft: "4px solid var(--accent-blue)" }}>
                    <h3 style={{ margin: "0 0 8px", fontSize: "0.95rem" }}>2. Host (UFW Enforcement)</h3>
                    <div style={{ display: "flex", flexDirection: "column", gap: "6px", fontSize: "0.84rem" }}>
                      {hostZoneItems.map((iface) => (
                        <div key={iface.name} style={{ padding: "6px 8px", borderRadius: "6px", background: "var(--hover-overlay)" }}>
                          <code>{iface.name}</code>{" "}
                          <span className={typeBadgeClass(iface.type)}>{iface.type}</span>
                          <div style={{ fontSize: "0.78rem", color: "var(--text-muted)", marginTop: "2px" }}>
                            {(iface.ipv4 || []).join(", ") || (iface.ipv6 || []).join(", ") || "No IP"}
                          </div>
                        </div>
                      ))}
                      {ufwHintsList(hints)}
                    </div>
                  </div>

                  <div className="glass-card" style={{ margin: 0, padding: "12px", borderLeft: "4px solid var(--status-ok)" }}>
                    <h3 style={{ margin: "0 0 8px", fontSize: "0.95rem" }}>3. LAN, WiFi &amp; WAN / Internet</h3>
                    <div style={{ display: "flex", flexDirection: "column", gap: "6px", fontSize: "0.84rem" }}>
                      {externalZoneItems.length === 0 && (
                        <span style={{ color: "var(--text-muted)" }}>No physical LAN/WAN interfaces detected.</span>
                      )}
                      {externalZoneItems.map((iface) => (
                        <div key={iface.name} style={{ padding: "6px 8px", borderRadius: "6px", background: "var(--hover-overlay)" }}>
                          <code>{iface.name}</code>{" "}
                          <span className={typeBadgeClass(iface.type)}>{iface.type}</span>{" "}
                          <span className={iface.state === "UP" ? "badge-ok" : "badge-muted"}>{iface.state}</span>
                          <div style={{ fontSize: "0.78rem", color: "var(--text-muted)", marginTop: "2px" }}>
                            {(iface.ipv4 || []).join(", ") || "No IPv4"}
                            {iface.gateway ? ` • GW ${iface.gateway}` : ""}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>

                <div className="table-container">
                  <table className="log-table">
                    <thead>
                      <tr>
                        <th>Traffic Path / Correlation</th>
                        <th>Scope</th>
                        <th>UFW Implications</th>
                      </tr>
                    </thead>
                    <tbody>
                      {correlations.map((c, idx) => (
                        <tr key={idx}>
                          <td className="mono">{c.path}</td>
                          <td>
                            <span className={c.scope.includes("NAT") ? "badge-warn" : c.scope.includes("Internal") ? "badge-muted" : "badge-ok"}>
                              {c.scope}
                            </span>
                          </td>
                          <td>{c.detail}</td>
                        </tr>
                      ))}
                      {correlations.length === 0 && (
                        <tr>
                          <td colSpan={3} className="empty">No inter-network correlations detected.</td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {tab === "interfaces" && (
              <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
                <div className="ufw-status-row" style={{ gap: "12px", flexWrap: "wrap" }}>
                  <span style={{ fontSize: "0.86rem", color: "var(--text-muted)" }}>
                    Click any interface name or IP/CIDR to copy it for UFW rule creation.
                  </span>
                  <div className="ufw-status-actions">
                    <input
                      className="toolbar-control"
                      value={ifaceFilter}
                      onChange={(e) => setIfaceFilter(e.target.value)}
                      placeholder="Filter interfaces..."
                    />
                    <button type="button" className="btn-slate" disabled={!ifaceNeedle} onClick={() => setIfaceFilter("")}>
                      Reset
                    </button>
                  </div>
                </div>

                <div className="table-container">
                  <table className="log-table">
                    <thead>
                      <tr>
                        <th>Interface</th>
                        <th>Type</th>
                        <th>State</th>
                        <th>IPv4</th>
                        <th>IPv6</th>
                        <th>Gateway</th>
                        <th>MTU</th>
                        <th>Docker Link</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredIfaces.map((iface) => (
                        <tr key={iface.name}>
                          <td>
                            <code style={{ cursor: "pointer" }} title="Click to copy interface" onClick={() => copyText(iface.name)}>
                              {iface.name}
                            </code>
                          </td>
                          <td>
                            <span className={typeBadgeClass(iface.type)}>{iface.type}</span>
                          </td>
                          <td>
                            <span className={iface.state === "UP" ? "badge-ok" : "badge-muted"}>{iface.state}</span>
                          </td>
                          <td className="mono">
                            {(iface.ipv4 || []).map((ip: string) => (
                              <div key={ip} style={{ cursor: "pointer" }} title="Click to copy CIDR" onClick={() => copyText(ip)}>
                                {ip}
                              </div>
                            ))}
                            {(!iface.ipv4 || iface.ipv4.length === 0) && "-"}
                          </td>
                          <td className="mono" style={{ fontSize: "0.8rem" }}>
                            {(iface.ipv6 || []).join(", ") || "-"}
                          </td>
                          <td className="mono">{iface.gateway || "-"}</td>
                          <td className="mono">{iface.mtu || "-"}</td>
                          <td>{iface.docker_network || "-"}</td>
                        </tr>
                      ))}
                      {filteredIfaces.length === 0 && (
                        <tr>
                          <td colSpan={8} className="empty">No matching interfaces.</td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {tab === "docker" && (
              <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
                <div className="ufw-status-row" style={{ gap: "12px", flexWrap: "wrap" }}>
                  <span style={{ fontSize: "0.86rem", color: "var(--text-muted)" }}>
                    Docker bridge networks and attached containers with published port NAT status.
                  </span>
                  <div className="ufw-status-actions">
                    <input
                      className="toolbar-control"
                      value={dockerFilter}
                      onChange={(e) => setDockerFilter(e.target.value)}
                      placeholder="Filter Docker networks or containers..."
                    />
                    <button type="button" className="btn-slate" disabled={!dockerNeedle} onClick={() => setDockerFilter("")}>
                      Reset
                    </button>
                  </div>
                </div>

                <div className="table-container">
                  <table className="log-table">
                    <thead>
                      <tr>
                        <th>Network</th>
                        <th>Driver / Bridge</th>
                        <th>Subnet(s)</th>
                        <th>Containers</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredDocker.map((dn) => (
                        <tr key={dn.id}>
                          <td>
                            <strong>{dn.name}</strong>{" "}
                            {dn.internal && <span className="badge-muted">Internal</span>}
                          </td>
                          <td className="mono">
                            {dn.driver}
                            {dn.bridge_iface ? ` (${dn.bridge_iface})` : ""}
                          </td>
                          <td className="mono">{(dn.subnets || []).join(", ") || "-"}</td>
                          <td>
                            {dn.containers && dn.containers.length > 0 ? (
                              <div style={{ display: "flex", flexDirection: "column", gap: "4px" }}>
                                {dn.containers.map((c: any) => (
                                  <div key={c.id} style={{ fontSize: "0.84rem" }}>
                                    <code>{c.name}</code>{" "}
                                    <span className="mono" style={{ color: "var(--text-muted)" }}>
                                      {c.ipv4 || c.ipv6 || "host"}
                                    </span>{" "}
                                    {c.published_ports && c.published_ports.length > 0 ? (
                                      <span className="badge-warn" title="Published via Docker NAT (bypasses ufw-user-input)">
                                        {c.published_ports.join(", ")}
                                      </span>
                                    ) : (
                                      <span className="badge-muted">Internal Only</span>
                                    )}
                                  </div>
                                ))}
                              </div>
                            ) : (
                              <span style={{ color: "var(--text-muted)" }}>No running containers</span>
                            )}
                          </td>
                        </tr>
                      ))}
                      {filteredDocker.length === 0 && (
                        <tr>
                          <td colSpan={4} className="empty">No matching Docker networks.</td>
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
    </div>
  );
}

function ufwHintsList(hints: string[]) {
  if (!hints.length) return null;
  return (
    <div style={{ marginTop: "6px", paddingTop: "6px", borderTop: "1px solid var(--card-border)", fontSize: "0.78rem", color: "var(--text-muted)" }}>
      {hints.map((h, i) => (
        <div key={i} style={{ marginTop: i > 0 ? "4px" : 0 }}>
          • {h}
        </div>
      ))}
    </div>
  );
}
