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
          <div style={{ display: "grid", gridTemplateColumns: "max-content 1fr", columnGap: "14px", rowGap: "6px", fontSize: "0.92em", alignItems: "baseline" }}>
            <strong>Status:</strong><span>{ufw.status || "unknown"}</span>
            <strong>Version:</strong><span>{ufw.version || "unknown"}</span>
            <strong>Defaults:</strong><span>{defaults.incoming || "?"} (in) / {defaults.outgoing || "?"} (out) / {defaults.routed || "?"} (routed)</span>
            <strong>Logging:</strong><span>{ufw.logging || "off"}</span>
            <strong>Rules:</strong><span>{rulesCount}</span>
          </div>
        </section>

        <section className="glass-card">
          <h2 style={{ marginBottom: "10px" }}>System Diagnostics</h2>
          <div style={{ display: "grid", gridTemplateColumns: "max-content 1fr", columnGap: "14px", rowGap: "6px", fontSize: "0.92em", alignItems: "baseline" }}>
            <strong>UFW Binary:</strong><span>{diagnostics?.ufw?.binary_present ? "OK" : "Missing"}</span>
            <strong>/etc/ufw Config:</strong><span>{diagnostics?.ufw?.config_dir_present ? "OK" : "Unavailable"}</span>
            <strong>IPv6:</strong><span>Config: {diagnostics?.ufw?.ipv6_config || "unknown"} / Kernel: {diagnostics?.ufw?.ipv6_kernel ? "Enabled" : "Disabled"}</span>
            <strong>Log Source:</strong><span>{logSource || "none"}</span>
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
