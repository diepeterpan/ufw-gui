import { en, useI18n, type MessageKey } from "../i18n";
import StatsChart from "./StatsChart";

interface OverviewDashboardProps {
  systemInfo: any;
  diagnostics: any;
  stats: any[];
  rulesCount: number;
  logSource: string;
}

function OverviewDashboard({
  systemInfo,
  diagnostics,
  stats,
  rulesCount,
  logSource,
}: OverviewDashboardProps) {
  const { t } = useI18n();
  const ufw = systemInfo?.ufw || {};
  const defaults = ufw.defaults || {};
  const hints: string[] = Array.isArray(diagnostics?.hint_codes) ? diagnostics.hint_codes : [];

  const hintText = (code: string) => {
    const key = `diag.${code}` as MessageKey;
    return key in en ? t(key) : t("diag.unknown");
  };

  return (
    <div className="wide-pane">
      <StatsChart data={stats} />
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(300px, 1fr))", gap: "14px" }}>
        <section className="glass-card">
          <h2 style={{ marginBottom: "10px" }}>Firewall</h2>
          <div className="add-form-col" style={{ gap: "6px", fontSize: "0.92em" }}>
            <div><strong>Status:</strong> {ufw.status || "unknown"}</div>
            <div><strong>Version:</strong> {ufw.version || "unknown"}</div>
            <div>
              <strong>Defaults:</strong>{" "}
              {defaults.incoming || "?"} (in) / {defaults.outgoing || "?"} (out) / {defaults.routed || "?"} (routed)
            </div>
            <div><strong>Logging:</strong> {ufw.logging || "off"}</div>
            <div><strong>Rules:</strong> {rulesCount}</div>
          </div>
        </section>

        <section className="glass-card">
          <h2 style={{ marginBottom: "10px" }}>System Diagnostics</h2>
          <div className="add-form-col" style={{ gap: "6px", fontSize: "0.92em" }}>
            <div><strong>UFW Binary:</strong> {diagnostics?.ufw?.binary_present ? "OK" : "Missing"}</div>
            <div><strong>/etc/ufw Config:</strong> {diagnostics?.ufw?.config_dir_present ? "OK" : "Unavailable"}</div>
            <div>
              <strong>IPv6:</strong>{" "}
              Config: {diagnostics?.ufw?.ipv6_config || "unknown"} / Kernel:{" "}
              {diagnostics?.ufw?.ipv6_kernel ? "Enabled" : "Disabled"}
            </div>
            <div><strong>Log Source:</strong> {logSource || "none"}</div>
          </div>
          {hints.length > 0 && (
            <div className="diagnostic-box" role="alert" style={{ marginTop: "12px" }}>
              <ul>
                {hints.map((code, index) => (
                  <li key={`${code}-${index}`}>{hintText(code)}</li>
                ))}
              </ul>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}

export default OverviewDashboard;
