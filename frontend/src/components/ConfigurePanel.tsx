import { useState } from "react";
import { en, useI18n, type MessageKey } from "../i18n";
import {
  getDefaultPolicyLockoutWarnings,
  getEnableLockoutWarnings,
} from "../utils/lockoutGuard";

interface ConfigurePanelProps {
  status: any;
  diagnostics: any;
  rules?: any[];
  rulesCount?: number;
  loggingLevel?: string;
  defaults?: {
    incoming?: string;
    outgoing?: string;
    routed?: string;
  };
  apiAction: (url: string, method: string, body?: any) => void;
}

type DefaultDirection = "incoming" | "outgoing" | "routed";

const DEFAULT_ROWS: Array<{
  direction: DefaultDirection;
  label: string;
  resetDefault: string;
}> = [
  { direction: "incoming", label: "Incoming", resetDefault: "deny" },
  { direction: "outgoing", label: "Outgoing", resetDefault: "allow" },
  { direction: "routed", label: "Routed", resetDefault: "deny" },
];

const VALID_POLICIES = new Set(["allow", "deny", "reject"]);

function ConfigurePanel({
  status,
  diagnostics,
  rules = [],
  rulesCount = 0,
  loggingLevel = "off",
  defaults,
  apiAction,
}: ConfigurePanelProps) {
  const { t } = useI18n();
  const [confirmDisableOpen, setConfirmDisableOpen] = useState(false);
  const [confirmEnableEmptyOpen, setConfirmEnableEmptyOpen] = useState(false);
  const [confirmResetOpen, setConfirmResetOpen] = useState(false);
  const [resetConfirmText, setResetConfirmText] = useState("");
  const [pendingLevel, setPendingLevel] = useState<string | null>(null);
  const [pendingDefault, setPendingDefault] = useState<{
    direction: DefaultDirection;
    label: string;
    policy: string;
  } | null>(null);

  const isRunning = status?.status === "running";
  const isInactive = status?.status === "inactive";
  const isUnavailable = Boolean(status) && !isRunning && !isInactive;
  const label = isRunning
    ? t("ufw.running")
    : isInactive
      ? t("ufw.inactive")
      : status
        ? t("ufw.unavailable")
        : t("ufw.loading");

  const hints: string[] = Array.isArray(diagnostics?.hint_codes)
    ? diagnostics.hint_codes
    : [];
  const hintText = (code: string) => {
    const key = `diag.${code}` as MessageKey;
    return key in en ? t(key) : t("diag.unknown");
  };
  const statusMessageKey = status?.error_code
    ? (`ufw.error_${status.error_code}` as MessageKey)
    : "ufw.unavailable_default";
  const statusMessage = statusMessageKey in en
    ? t(statusMessageKey)
    : t("ufw.unavailable_default");

  const enableLockoutWarnings = getEnableLockoutWarnings(rules, defaults);
  const defaultLockoutWarnings = pendingDefault
    ? getDefaultPolicyLockoutWarnings(pendingDefault.direction, pendingDefault.policy, rules)
    : [];

  return (
    <div className="wide-pane">
      <section className="glass-card">
        <h2 style={{ marginTop: 0, marginBottom: "14px" }}>Configure</h2>

        <div style={{ display: "flex", flexDirection: "column", gap: "14px" }}>
          <div className="ufw-status-row">
            <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
              <h3 style={{ margin: 0 }}>
                Status:{" "}
                <span className={isRunning ? "text-primary" : "text-warning"}>
                  {label}
                </span>
              </h3>

              <button
                className={isRunning ? "btn-warning" : "btn-primary"}
                disabled={!isRunning && !isInactive}
                title={!isRunning && !isInactive ? t("ufw.resolve_first") : undefined}
                onClick={() => {
                  if (isRunning) {
                    setConfirmDisableOpen(true);
                  } else if (rulesCount === 0 || enableLockoutWarnings.length > 0) {
                    setConfirmEnableEmptyOpen(true);
                  } else {
                    apiAction("/api/toggle", "POST", { action: "enable" });
                  }
                }}
              >
                {isRunning ? "Disable" : "Enable"}
              </button>

              <button
                type="button"
                className="btn-warning"
                onClick={() => {
                  setResetConfirmText("");
                  setConfirmResetOpen(true);
                }}
              >
                Reset
              </button>
            </div>
          </div>

          {isUnavailable && (
            <div className="diagnostic-box" role="alert">
              <p>{statusMessage}</p>
              {hints.length > 0 && (
                <ul>
                  {hints.map((code, index) => (
                    <li key={`${code}-${index}`}>{hintText(code)}</li>
                  ))}
                </ul>
              )}
            </div>
          )}

          <div
            style={{
              borderTop: "1px solid var(--card-border, rgba(255,255,255,0.08))",
              paddingTop: "11px",
              display: "flex",
              flexDirection: "column",
              gap: "8px",
            }}
          >
            <h3 style={{ margin: 0, fontSize: "1em" }}>Default Policies</h3>
            {DEFAULT_ROWS.map(({ direction, label: dirLabel, resetDefault }) => {
              const rawVal = String(defaults?.[direction] || "unknown").toLowerCase();
              const isKnownPolicy = VALID_POLICIES.has(rawVal);
              const selectId = `ufw-default-${direction}`;
              const enableLockoutWarnings = getEnableLockoutWarnings(rules, defaults);
  const defaultLockoutWarnings = pendingDefault
    ? getDefaultPolicyLockoutWarnings(pendingDefault.direction, pendingDefault.policy, rules)
    : [];

  return (
                <div
                  key={direction}
                  style={{ display: "flex", alignItems: "center", gap: "12px", flexWrap: "wrap" }}
                >
                  <label
                    htmlFor={selectId}
                    style={{ fontSize: "0.9em", color: "var(--text-muted)", minWidth: "120px" }}
                  >
                    {dirLabel}:
                  </label>
                  <select
                    id={selectId}
                    className="toolbar-control"
                    value={rawVal}
                    onChange={(e) => {
                      const nextPolicy = e.target.value;
                      if (!VALID_POLICIES.has(nextPolicy)) return;
                      setPendingDefault({ direction, label: dirLabel, policy: nextPolicy });
                    }}
                  >
                    {!isKnownPolicy && (
                      <option value={rawVal} disabled>
                        {rawVal === "disabled"
                          ? "Disabled (IP forwarding off)"
                          : "Unknown (UFW inactive)"}
                      </option>
                    )}
                    <option value="allow">Allow</option>
                    <option value="deny">Deny</option>
                    <option value="reject">Reject</option>
                  </select>
                  <span style={{ fontSize: "0.85em", color: "var(--text-muted)" }}>
                    (Reset: {resetDefault})
                  </span>
                </div>
              );
            })}
          </div>

          <div
            style={{
              borderTop: "1px solid var(--card-border, rgba(255,255,255,0.08))",
              paddingTop: "11px",
              display: "flex",
              alignItems: "center",
              gap: "10px",
              flexWrap: "wrap",
            }}
          >
            <label
              htmlFor="ufw-logging-level"
              style={{ fontSize: "0.95em", fontWeight: 600, minWidth: "120px" }}
            >
              Logging:
            </label>
            <select
              id="ufw-logging-level"
              className="toolbar-control"
              value={loggingLevel}
              onChange={(e) => setPendingLevel(e.target.value)}
            >
              <option value="off">Off (Disabled)</option>
              <option value="low">Low</option>
              <option value="medium">Medium</option>
              <option value="high">High</option>
              <option value="full">Full</option>
            </select>
            <span style={{ fontSize: "0.85em", color: "var(--text-muted)" }}>
              (Reset: low)
            </span>
          </div>
        </div>
      </section>

      {confirmDisableOpen && (
        <div className="modal-backdrop" onClick={() => setConfirmDisableOpen(false)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Confirm Disable Firewall</h3>
              <button
                type="button"
                className="modal-close"
                onClick={() => setConfirmDisableOpen(false)}
                aria-label="Close"
              >
                ×
              </button>
            </div>
            <p className="recovery-alert" role="alert" style={{ marginBottom: "12px" }}>
              Warning: Disabling UFW will stop all firewall protection until it is re-enabled.
            </p>
            <div className="modal-actions">
              <button
                type="button"
                className="btn-slate"
                onClick={() => setConfirmDisableOpen(false)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn-warning"
                onClick={() => {
                  apiAction("/api/toggle", "POST", { action: "disable" });
                  setConfirmDisableOpen(false);
                }}
              >
                Disable
              </button>
            </div>
          </div>
        </div>
      )}

      {confirmEnableEmptyOpen && (
        <div className="modal-backdrop" onClick={() => setConfirmEnableEmptyOpen(false)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Confirm Enable Firewall</h3>
              <button
                type="button"
                className="modal-close"
                onClick={() => setConfirmEnableEmptyOpen(false)}
                aria-label="Close"
              >
                ×
              </button>
            </div>
            <div className="recovery-alert" role="alert" style={{ marginBottom: "12px" }}>
              {rulesCount === 0 ? (
                <span>
                  Warning: There are currently <strong>no firewall rules</strong> configured. Enabling UFW with the default incoming deny policy may block SSH and access to this UI.
                </span>
              ) : (
                <div>
                  <strong>Lockout Warning:</strong> Enabling UFW may block remote management access:
                  <ul style={{ margin: "6px 0 0 18px", padding: 0 }}>
                    {enableLockoutWarnings.map((w, idx) => (
                      <li key={idx}>{w}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
            <div className="modal-actions">
              <button
                type="button"
                className="btn-slate"
                onClick={() => setConfirmEnableEmptyOpen(false)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn-primary"
                onClick={() => {
                  apiAction("/api/toggle", "POST", { action: "enable" });
                  setConfirmEnableEmptyOpen(false);
                }}
              >
                Enable
              </button>
            </div>
          </div>
        </div>
      )}

      {confirmResetOpen && (
        <div className="modal-backdrop" onClick={() => setConfirmResetOpen(false)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Confirm Reset Firewall</h3>
              <button
                type="button"
                className="modal-close"
                onClick={() => setConfirmResetOpen(false)}
                aria-label="Close"
              >
                ×
              </button>
            </div>
            <p className="recovery-alert" role="alert" style={{ marginBottom: "12px" }}>
              Warning: Resetting UFW will delete all firewall rules and disable the firewall.{" "}
              <strong>Access to this UI (and SSH) could be lost</strong> if you re-enable it without adding your access rules back.
            </p>
            <div className="add-form-col">
              <label>
                Type <strong>RESET</strong> to confirm
              </label>
              <input
                value={resetConfirmText}
                onChange={(e) => setResetConfirmText(e.target.value)}
                placeholder="RESET"
              />
            </div>
            <div className="modal-actions">
              <button
                type="button"
                className="btn-slate"
                onClick={() => setConfirmResetOpen(false)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn-warning"
                disabled={resetConfirmText !== "RESET"}
                onClick={() => {
                  apiAction("/api/reset", "POST");
                  setConfirmResetOpen(false);
                }}
              >
                Reset
              </button>
            </div>
          </div>
        </div>
      )}

      {pendingLevel && (
        <div className="modal-backdrop" onClick={() => setPendingLevel(null)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Confirm Logging Level Change</h3>
              <button
                type="button"
                className="modal-close"
                onClick={() => setPendingLevel(null)}
                aria-label="Close"
              >
                ×
              </button>
            </div>
            <p className="recovery-alert" role="alert" style={{ marginBottom: "12px" }}>
              {pendingLevel === "off"
                ? "Setting Logging to Off will stop recording blocked/rejected packets, so Recent Blocks and 24h Attack Statistics will no longer update."
                : `Changing Logging to "${pendingLevel}" alters how much firewall traffic is logged. High/Full levels can generate significant disk I/O and log volume on busy hosts.`}
            </p>
            <div className="modal-actions">
              <button
                type="button"
                className="btn-slate"
                onClick={() => setPendingLevel(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn-warning"
                onClick={() => {
                  apiAction("/api/logging", "POST", { level: pendingLevel });
                  setPendingLevel(null);
                }}
              >
                Apply
              </button>
            </div>
          </div>
        </div>
      )}

      {pendingDefault && (
        <div className="modal-backdrop" onClick={() => setPendingDefault(null)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Confirm Default Policy Change</h3>
              <button
                type="button"
                className="modal-close"
                onClick={() => setPendingDefault(null)}
                aria-label="Close"
              >
                ×
              </button>
            </div>
            <p className="recovery-alert" role="alert" style={{ marginBottom: "12px" }}>
              Change default <strong>{pendingDefault.label}</strong> policy to{" "}
              <strong>{pendingDefault.policy}</strong>?{" "}
              {pendingDefault.direction !== "routed" &&
                (pendingDefault.policy === "deny" || pendingDefault.policy === "reject") &&
                "Traffic not matched by an explicit allow rule will be blocked, which can interrupt SSH, DNS, or UI access if required rules are missing."}
              {pendingDefault.direction === "routed" &&
                "This updates the default forwarding policy (takes effect when IP forwarding is enabled on the host)."}
            </p>
            {defaultLockoutWarnings.length > 0 && (
              <div className="recovery-alert" role="alert" style={{ marginBottom: "12px" }}>
                <strong>Lockout Warning:</strong>
                <ul style={{ margin: "6px 0 0 18px", padding: 0 }}>
                  {defaultLockoutWarnings.map((w, idx) => (
                    <li key={idx}>{w}</li>
                  ))}
                </ul>
              </div>
            )}
            <div className="modal-actions">
              <button
                type="button"
                className="btn-slate"
                onClick={() => setPendingDefault(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn-warning"
                onClick={() => {
                  apiAction("/api/default", "POST", {
                    direction: pendingDefault.direction,
                    policy: pendingDefault.policy,
                  });
                  setPendingDefault(null);
                }}
              >
                Apply
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default ConfigurePanel;
