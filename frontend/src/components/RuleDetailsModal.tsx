export interface RuleScheduleInfo {
  id?: string;
  name?: string;
  enabled?: boolean;
  days?: number[];
  start_time?: string;
  end_time?: string;
  expires_at?: string;
  window_state?: string;
}

export interface RuleDetailsItem {
  id: string;
  action: string;
  to: string;
  from: string;
  interface?: string;
  in_interface?: string;
  out_interface?: string;
  log_mode?: string;
  comment?: string;
  schedule?: RuleScheduleInfo | null;
}

interface RuleDetailsModalProps {
  rule: RuleDetailsItem | null;
  onClose: () => void;
}

const DAY_NAMES = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

export function ScheduleClockIcon({ enabled }: { enabled: boolean }) {
  const color = enabled ? "#3b82f6" : "#d97706";
  return (
    <svg
      width="14"
      height="14"
      viewBox="0 0 24 24"
      fill="none"
      stroke={color}
      strokeWidth="2.2"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      style={{ flexShrink: 0 }}
    >
      <circle cx="12" cy="12" r="10" />
      <polyline points="12 6 12 12 16 14" />
    </svg>
  );
}

function RuleDetailsModal({ rule, onClose }: RuleDetailsModalProps) {
  if (!rule) return null;

  const isV6 =
    String(rule.to || "").includes("(v6)") || String(rule.from || "").includes("(v6)");
  const ifaceDisplay =
    rule.in_interface || rule.out_interface
      ? [
          rule.in_interface ? `in: ${rule.in_interface}` : "",
          rule.out_interface ? `out: ${rule.out_interface}` : "",
        ]
          .filter(Boolean)
          .join(" / ")
      : rule.interface || "Any";

  const commentText = String(rule.comment || "").trim();
  const aliasTags = commentText.match(/\[(?:(?:src|dst)-)?alias:[A-Za-z0-9_-]{1,32}\]/g);
  const commentRest = aliasTags
    ? commentText.replace(/\[(?:(?:src|dst)-)?alias:[A-Za-z0-9_-]{1,32}\]\s*/g, "").trim()
    : commentText;

  const sched = rule.schedule;
  const schedDays = Array.isArray(sched?.days)
    ? sched.days.map((d) => DAY_NAMES[d] ?? d).join(", ")
    : "-";
  const schedState = sched?.window_state || (sched?.enabled ? "active" : "paused");

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
            <h3>Rule Details [{rule.id}]</h3>
            {isV6 && <span className="badge">IPv6</span>}
          </div>
          <button type="button" className="modal-close" onClick={onClose} aria-label="Close">
            ×
          </button>
        </div>

        <div className="add-form-col" style={{ gap: "10px" }}>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "8px" }}>
            <div className="add-form-col">
              <label>ID</label>
              <input readOnly value={`[${rule.id}]`} />
            </div>
            <div className="add-form-col">
              <label>Action</label>
              <input readOnly value={rule.action || "-"} />
            </div>
          </div>
          <div className="add-form-col">
            <label>To</label>
            <input readOnly value={rule.to || "-"} />
          </div>
          <div className="add-form-col">
            <label>From</label>
            <input readOnly value={rule.from || "-"} />
          </div>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "8px" }}>
            <div className="add-form-col">
              <label>Interface</label>
              <input readOnly value={ifaceDisplay} />
            </div>
            <div className="add-form-col">
              <label>Log</label>
              <input readOnly value={rule.log_mode || "None"} />
            </div>
          </div>

          <div className="add-form-col">
            <label>Comment</label>
            {aliasTags && aliasTags.length > 0 ? (
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: "6px",
                  flexWrap: "wrap",
                  padding: "7px 10px",
                  borderRadius: "6px",
                  border: "1px solid var(--card-border)",
                  background: "var(--input-bg, rgba(15, 23, 42, 0.04))",
                }}
              >
                {aliasTags.map((tag, idx) => (
                  <span
                    key={`${tag}-${idx}`}
                    className="badge"
                    style={{ fontSize: "0.9em", padding: "2px 7px" }}
                  >
                    {tag}
                  </span>
                ))}
                {commentRest && <span>{commentRest}</span>}
              </div>
            ) : (
              <input readOnly value={commentText || "-"} />
            )}
          </div>

          {sched && (
            <div
              className="add-form-col"
              style={{
                gap: "6px",
                padding: "10px",
                borderRadius: "8px",
                border: "1px solid var(--border-subtle, rgba(148, 163, 184, 0.25))",
              }}
            >
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
                <span style={{ display: "inline-flex", alignItems: "center", gap: "6px" }}>
                  <ScheduleClockIcon enabled={Boolean(sched.enabled)} />
                  <strong>Schedule: {sched.name || "Scheduled"}</strong>
                </span>
                <span className={schedState === "active" ? "badge-allow" : "badge"}>
                  {!sched.enabled
                    ? schedState === "expired"
                      ? "Expired"
                      : "Paused"
                    : schedState === "active"
                      ? "In Window"
                      : "Outside Window"}
                </span>
              </div>
              <div style={{ fontSize: "0.88em", color: "var(--text-muted)" }}>
                {schedDays} ({sched.start_time}–{sched.end_time})
                {sched.expires_at ? ` · Expires: ${new Date(sched.expires_at).toLocaleString()}` : ""}
              </div>
            </div>
          )}

          <div className="modal-actions">
            <button type="button" className="btn-primary" onClick={onClose}>
              Close
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

export default RuleDetailsModal;
