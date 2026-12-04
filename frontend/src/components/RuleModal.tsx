import { useEffect, useState } from "react";
import { useI18n } from "../i18n";
import type { AliasItem } from "./AliasesPanel";

export interface RuleFormData {
  action: string;
  port: string;
  proto: string;
  ip: string;
  src_ip: string;
  src_port: string;
  dst_ip: string;
  src_alias?: string;
  dst_alias?: string;
  interface: string;
  in_interface: string;
  out_interface: string;
  comment: string;
  app: string;
  direction: string;
  log_mode: string;
}

export interface RuleScheduleDraft {
  enabled: boolean;
  scheduleId?: string;
  name: string;
  days: number[];
  start_time: string;
  end_time: string;
  expires_at: string;
}

interface RuleModalProps {
  isOpen: boolean;
  mode: "add" | "edit";
  initialData?: RuleFormData;
  initialSchedule?: RuleScheduleDraft;
  apps?: string[];
  interfaces?: string[];
  aliases?: AliasItem[];
  schedules?: any[];
  onClose: () => void;
  onSubmit: (data: RuleFormData, scheduleDraft?: RuleScheduleDraft) => void;
}

const DEFAULT_FORM: RuleFormData = {
  action: "allow",
  port: "",
  proto: "",
  ip: "",
  src_ip: "",
  src_port: "",
  dst_ip: "",
  src_alias: "",
  dst_alias: "",
  interface: "",
  in_interface: "",
  out_interface: "",
  comment: "",
  app: "",
  direction: "in",
  log_mode: "",
};

const ALIAS_TAG_RE = /\[(?:(?:src|dst)-)?alias:[A-Za-z0-9_-]{1,32}\]/;
const ALIAS_TAGS_GLOBAL_RE = /\[(?:(?:src|dst)-)?alias:[A-Za-z0-9_-]{1,32}\]\s*/g;

function formatCommentWithAliases(
  rawComment: string,
  srcAlias?: string,
  dstAlias?: string
): string {
  const base = String(rawComment || "").replace(ALIAS_TAGS_GLOBAL_RE, "").trim();
  const tags: string[] = [];
  if (srcAlias) tags.push(`[src-alias:${srcAlias}]`);
  if (dstAlias) tags.push(`[dst-alias:${dstAlias}]`);
  if (tags.length === 0) return base;
  return base ? `${tags.join(" ")} ${base}`.slice(0, 255) : tags.join(" ");
}

function isValidInterfaceClient(iface: string): boolean {
  if (!iface) return true;
  if (iface.toLowerCase() === "lo") return false;
  return /^[a-zA-Z0-9_.:-]{1,15}$/.test(iface);
}

function isValidIpOrCidrClient(ip: string): boolean {
  if (!ip) return true;
  if (/^(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?$/.test(ip)) {
    const [addr, mask] = ip.split("/");
    if (addr.split(".").some((oct) => Number(oct) > 255)) return false;
    if (mask !== undefined && (Number(mask) < 0 || Number(mask) > 32)) return false;
    return true;
  }
  if (ip.includes(":") && /^[0-9a-fA-F:]+(\/\d{1,3})?$/.test(ip)) {
    const [, mask] = ip.split("/");
    if (mask !== undefined && (Number(mask) < 0 || Number(mask) > 128)) return false;
    return true;
  }
  return false;
}

function validatePortField(port: string, label: string, proto: string): string | null {
  if (!port) return null;
  if (port.includes(",")) {
    const items = port.split(",").map((p) => p.trim());
    if (
      items.length === 0 ||
      items.length > 15 ||
      items.some((p) => !/^\d+$/.test(p) || Number(p) < 1 || Number(p) > 65535)
    ) {
      return `Invalid ${label} list (use comma-separated ports 1-65535, up to 15 ports, e.g. 80,443).`;
    }
    if (!proto) {
      return "A protocol (TCP or UDP) is required when specifying multiple ports.";
    }
  } else if (port.includes(":")) {
    const match = /^(\d+):(\d+)$/.exec(port);
    if (!match) {
      return `Invalid ${label} range (e.g. 8000:8010).`;
    }
    const start = Number(match[1]);
    const end = Number(match[2]);
    if (start < 1 || end > 65535 || start > end) {
      return `Invalid ${label} range (ports must be 1-65535 and start <= end).`;
    }
    if (!proto) {
      return "A protocol (TCP or UDP) is required when specifying a port range.";
    }
  } else if (!/^\d+$/.test(port) || Number(port) < 1 || Number(port) > 65535) {
    return `Invalid ${label} (use 1-65535, a range like 8000:8010, or comma-separated like 80,443).`;
  }
  return null;
}

function validateRuleForm(form: RuleFormData): string | null {
  const port = form.port.trim();
  const proto = form.proto.trim().toLowerCase();
  const srcIp = form.src_ip.trim();
  const srcPort = form.src_port.trim();
  const dstIp = form.dst_ip.trim();
  const srcAlias = (form.src_alias || "").trim();
  const dstAlias = (form.dst_alias || "").trim();
  const iface = form.interface.trim();
  const inIface = form.in_interface.trim();
  const outIface = form.out_interface.trim();
  const comment = form.comment.trim();
  const app = form.app.trim();
  const direction = form.direction.trim().toLowerCase();
  const logMode = form.log_mode.trim().toLowerCase();

  if (!["in", "out", "route"].includes(direction)) {
    return "Direction must be Incoming, Outgoing, or Routed.";
  }
  if (!["", "log", "log-all"].includes(logMode)) {
    return "Log mode must be None, Log, or Log All.";
  }
  const hasIface =
    direction === "route" ? Boolean(inIface || outIface) : Boolean(iface);
  if (
    (direction !== "route" && !isValidInterfaceClient(iface)) ||
    (direction === "route" &&
      (!isValidInterfaceClient(inIface) || !isValidInterfaceClient(outIface)))
  ) {
    return "Invalid Interface (use 1-15 letters, numbers, or _ . : -; 'lo' is not allowed).";
  }
  if (!app && !port && !srcPort && !srcIp && !dstIp && !srcAlias && !dstAlias && !hasIface) {
    return "Specify a Service, Source/Destination IP/Alias, Source/Destination Port, or Interface.";
  }
  if (!srcAlias && !isValidIpOrCidrClient(srcIp)) {
    return "Invalid Source IP/CIDR (e.g. 192.168.1.5 or 10.0.0.0/24).";
  }
  if (!dstAlias && !isValidIpOrCidrClient(dstIp)) {
    return "Invalid Destination IP/CIDR (e.g. 192.168.1.5 or 10.0.0.0/24).";
  }

  if (!app) {
    const dstPortErr = validatePortField(port, "Destination Port", proto);
    if (dstPortErr) return dstPortErr;
    const srcPortErr = validatePortField(srcPort, "Source Port", proto);
    if (srcPortErr) return srcPortErr;
  }

  if (comment.length > 255) {
    return "Comment must be 255 characters or fewer.";
  }

  return null;
}

function RuleModal({
  isOpen,
  mode,
  initialData,
  initialSchedule,
  apps = [],
  interfaces = [],
  aliases = [],
  schedules = [],
  onClose,
  onSubmit,
}: RuleModalProps) {
  const { t } = useI18n();
  const [form, setForm] = useState<RuleFormData>(DEFAULT_FORM);
  const [srcMode, setSrcMode] = useState<"ip" | "alias">("ip");
  const [dstMode, setDstMode] = useState<"ip" | "alias">("ip");
  const [customIfaces, setCustomIfaces] = useState<{
    interface: boolean;
    in_interface: boolean;
    out_interface: boolean;
  }>({ interface: false, in_interface: false, out_interface: false });
  const [error, setError] = useState<string | null>(null);
  const [scheduleDraft, setScheduleDraft] = useState<RuleScheduleDraft>({
    enabled: false,
    name: "",
    days: [0, 1, 2, 3, 4],
    start_time: "08:00",
    end_time: "18:00",
    expires_at: "",
  });

  useEffect(() => {
    if (isOpen) {
      const next = initialData ?? DEFAULT_FORM;
      setForm({ ...next, src_alias: next.src_alias || "", dst_alias: next.dst_alias || "" });
      setSrcMode(next.src_alias ? "alias" : "ip");
      setScheduleDraft(
        initialSchedule
          ? { ...initialSchedule }
          : {
              enabled: false,
              name: "",
              days: [0, 1, 2, 3, 4],
              start_time: "08:00",
              end_time: "18:00",
              expires_at: "",
            }
      );
      setDstMode(next.dst_alias ? "alias" : "ip");
      setCustomIfaces({
        interface: Boolean(next.interface && !interfaces.includes(next.interface)),
        in_interface: Boolean(next.in_interface && !interfaces.includes(next.in_interface)),
        out_interface: Boolean(next.out_interface && !interfaces.includes(next.out_interface)),
      });
      setError(null);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isOpen, initialData]);

  if (!isOpen) return null;

  const isCommentLocked =
    ALIAS_TAG_RE.test(form.comment || "") ||
    Boolean((form.src_alias || "").trim() || (form.dst_alias || "").trim());

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const validationError = validateRuleForm(form);
    if (validationError) {
      setError(validationError);
      return;
    }
    if (scheduleDraft.enabled && !scheduleDraft.scheduleId && scheduleDraft.days.length === 0) {
      setError("Select at least one day for the schedule window.");
      return;
    }
    setError(null);
    const isRoute = form.direction === "route";
    onSubmit(
      {
        ...form,
        ip: form.direction === "out" ? form.dst_ip : form.src_ip,
        in_interface:
          isRoute
            ? form.in_interface
            : form.direction === "in"
              ? form.interface
              : "",
        out_interface:
          isRoute
            ? form.out_interface
            : form.direction === "out"
              ? form.interface
              : "",
      },
      scheduleDraft.enabled ? scheduleDraft : undefined
    );
  };

  const renderInterfaceField = (
    field: "interface" | "in_interface" | "out_interface",
    label: string
  ) => {
    const isCustom = customIfaces[field];
    const value = form[field];
    return (
      <div className="add-form-col">
        <label>{label}</label>
        <select
          value={isCustom ? "__custom__" : value}
          onChange={(e) => {
            const val = e.target.value;
            if (val === "__custom__") {
              setCustomIfaces({ ...customIfaces, [field]: true });
              if (interfaces.includes(value)) {
                setForm({ ...form, [field]: "" });
              }
            } else {
              setCustomIfaces({ ...customIfaces, [field]: false });
              setForm({ ...form, [field]: val });
            }
          }}
        >
          <option value="">Any</option>
          {interfaces.map((iface) => (
            <option key={iface} value={iface}>
              {iface}
            </option>
          ))}
          <option value="__custom__">Custom...</option>
        </select>
        {isCustom && (
          <input
            value={value}
            onChange={(e) => setForm({ ...form, [field]: e.target.value })}
            placeholder="e.g. wg1 or eth0.10"
            maxLength={15}
            style={{ marginTop: "4px" }}
          />
        )}
      </div>
    );
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        className="modal-card"
        style={{
          maxWidth: scheduleDraft.enabled ? "880px" : "460px",
          padding: "14px",
          transition: "max-width 0.18s ease",
        }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal-header">
          <h3>{mode === "add" ? "Add Firewall Rule" : "Edit Firewall Rule"}</h3>
          <button type="button" className="modal-close" onClick={onClose} aria-label="Close">
            ×
          </button>
        </div>

        <form onSubmit={handleSubmit} className="add-form-col">
          {error && (
            <p className="auth-error" role="alert" style={{ textAlign: "left" }}>
              {error}
            </p>
          )}
          <div
            style={{
              display: "grid",
              gridTemplateColumns: scheduleDraft.enabled ? "1fr 1fr" : "1fr",
              gap: "16px",
              alignItems: "start",
            }}
          >
            <div className="add-form-col">
              <div style={{ display: "grid", gridTemplateColumns: "5fr 3fr", gap: "8px" }}>
                <div className="add-form-col">
                  <label>Action</label>
              <select
                value={form.action}
                onChange={(e) => setForm({ ...form, action: e.target.value })}
              >
                <option value="allow">{t("quick.allow")}</option>
                <option value="deny">{t("quick.deny")}</option>
                <option value="reject">Reject</option>
                <option value="limit">Limit</option>
              </select>
            </div>

            <div className="add-form-col">
              <label>Direction</label>
              <select
                value={form.direction}
                onChange={(e) => setForm({ ...form, direction: e.target.value })}
              >
                <option value="in">Incoming</option>
                <option value="out">Outgoing</option>
                <option value="route">Routed</option>
              </select>
            </div>
          </div>

          <div
            style={{
              display: "grid",
              gridTemplateColumns: form.app ? "1fr" : "5fr 3fr",
              gap: "8px",
              marginTop: "7px",
            }}
          >
            <div className="add-form-col">
              <label>Service</label>
              <select
                value={form.app}
                onChange={(e) =>
                  setForm({
                    ...form,
                    app: e.target.value,
                    ...(e.target.value ? { port: "", src_port: "", proto: "" } : {}),
                  })
                }
              >
                <option value="">Custom</option>
                {apps.map((a) => (
                  <option key={a} value={a}>
                    {a}
                  </option>
                ))}
              </select>
            </div>

            {!form.app && (
              <div className="add-form-col">
                <label>Protocol (optional)</label>
                <select
                  value={form.proto}
                  onChange={(e) => setForm({ ...form, proto: e.target.value })}
                >
                  <option value="">{t("quick.any")}</option>
                  <option value="tcp">TCP</option>
                  <option value="udp">UDP</option>
                </select>
              </div>
            )}
          </div>

          <div
            style={{
              display: "grid",
              gridTemplateColumns: form.app ? "1fr" : "5fr 3fr",
              gap: "8px",
              marginTop: "7px",
              alignItems: "end",
            }}
          >
            <div className="add-form-col">
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "6px" }}>
                <label>{srcMode === "alias" ? "Source Alias" : "Source IP (optional)"}</label>
                {aliases.length > 0 && (
                  <span style={{ display: "inline-flex", gap: "4px", fontSize: "0.75em" }}>
                    <button
                      type="button"
                      className={srcMode === "ip" ? "btn-primary" : "btn-slate"}
                      style={{ height: "18px", lineHeight: 1, padding: "0 6px", fontSize: "0.95em" }}
                      onClick={() => {
                        setSrcMode("ip");
                        setForm({
                          ...form,
                          src_alias: "",
                          comment: formatCommentWithAliases(form.comment, "", form.dst_alias),
                        });
                      }}
                    >
                      IP
                    </button>
                    <button
                      type="button"
                      className={srcMode === "alias" ? "btn-primary" : "btn-slate"}
                      style={{ height: "18px", lineHeight: 1, padding: "0 6px", fontSize: "0.95em" }}
                      onClick={() => {
                        setSrcMode("alias");
                        setForm({ ...form, src_ip: "" });
                      }}
                    >
                      Alias
                    </button>
                  </span>
                )}
              </div>
              {srcMode === "alias" ? (
                <select
                  value={form.src_alias || ""}
                  onChange={(e) => {
                    const nextAlias = e.target.value;
                    setForm({
                      ...form,
                      src_alias: nextAlias,
                      src_ip: "",
                      comment: formatCommentWithAliases(form.comment, nextAlias, form.dst_alias),
                    });
                  }}
                >
                  <option value="">-- Select Alias --</option>
                  {aliases.map((a) => (
                    <option key={a.name} value={a.name}>
                      {a.name} ({a.entries.length} {a.entries.length === 1 ? "entry" : "entries"})
                    </option>
                  ))}
                </select>
              ) : (
                <input
                  value={form.src_ip}
                  onChange={(e) => setForm({ ...form, src_ip: e.target.value })}
                  placeholder="Any (e.g. 192.168.1.0/24)"
                />
              )}
            </div>

            {!form.app && (
              <div className="add-form-col">
                <label>Port (optional)</label>
                <input
                  value={form.src_port}
                  onChange={(e) => setForm({ ...form, src_port: e.target.value })}
                  placeholder="Any (e.g. 123)"
                />
              </div>
            )}
          </div>

          <div
            style={{
              display: "grid",
              gridTemplateColumns: form.app ? "1fr" : "5fr 3fr",
              gap: "8px",
              marginTop: "7px",
              alignItems: "end",
            }}
          >
            <div className="add-form-col">
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "6px" }}>
                <label>{dstMode === "alias" ? "Destination Alias" : "Destination IP (optional)"}</label>
                {aliases.length > 0 && (
                  <span style={{ display: "inline-flex", gap: "4px", fontSize: "0.75em" }}>
                    <button
                      type="button"
                      className={dstMode === "ip" ? "btn-primary" : "btn-slate"}
                      style={{ height: "18px", lineHeight: 1, padding: "0 6px", fontSize: "0.95em" }}
                      onClick={() => {
                        setDstMode("ip");
                        setForm({
                          ...form,
                          dst_alias: "",
                          comment: formatCommentWithAliases(form.comment, form.src_alias, ""),
                        });
                      }}
                    >
                      IP
                    </button>
                    <button
                      type="button"
                      className={dstMode === "alias" ? "btn-primary" : "btn-slate"}
                      style={{ height: "18px", lineHeight: 1, padding: "0 6px", fontSize: "0.95em" }}
                      onClick={() => {
                        setDstMode("alias");
                        setForm({ ...form, dst_ip: "" });
                      }}
                    >
                      Alias
                    </button>
                  </span>
                )}
              </div>
              {dstMode === "alias" ? (
                <select
                  value={form.dst_alias || ""}
                  onChange={(e) => {
                    const nextAlias = e.target.value;
                    setForm({
                      ...form,
                      dst_alias: nextAlias,
                      dst_ip: "",
                      comment: formatCommentWithAliases(form.comment, form.src_alias, nextAlias),
                    });
                  }}
                >
                  <option value="">-- Select Alias --</option>
                  {aliases.map((a) => (
                    <option key={a.name} value={a.name}>
                      {a.name} ({a.entries.length} {a.entries.length === 1 ? "entry" : "entries"})
                    </option>
                  ))}
                </select>
              ) : (
                <input
                  value={form.dst_ip}
                  onChange={(e) => setForm({ ...form, dst_ip: e.target.value })}
                  placeholder="Any (e.g. 10.0.0.5)"
                />
              )}
            </div>

            {!form.app && (
              <div className="add-form-col">
                <label>Port (optional)</label>
                <input
                  value={form.port}
                  onChange={(e) => setForm({ ...form, port: e.target.value })}
                  placeholder="Any (e.g. 80)"
                />
              </div>
            )}
          </div>

          <div style={{ display: "grid", gridTemplateColumns: "5fr 3fr", gap: "8px", marginTop: "5px" }}>
            <div className="add-form-col">
              <label>Log (optional)</label>
              <select
                value={form.log_mode}
                onChange={(e) => setForm({ ...form, log_mode: e.target.value })}
              >
                <option value="">None</option>
                <option value="log">Log (New connections)</option>
                <option value="log-all">Log All (All packets)</option>
              </select>
            </div>

            {form.direction !== "route" &&
              renderInterfaceField("interface", "Interface (optional)")}
          </div>

          {form.direction === "route" && (
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "8px", marginTop: "5px" }}>
              {renderInterfaceField("in_interface", "In Interface (optional)")}
              {renderInterfaceField("out_interface", "Out Interface (optional)")}
            </div>
          )}

          <label style={{ marginTop: "5px" }}>Comment (optional)</label>
          <input
            value={form.comment}
            readOnly={isCommentLocked}
            onChange={(e) => {
              if (!isCommentLocked) setForm({ ...form, comment: e.target.value });
            }}
            placeholder="Optional description (e.g. SSH)"
            maxLength={255}
          />
          {isCommentLocked && (
            <span style={{ fontSize: "0.8em", color: "var(--text-muted)" }}>
              Managed by alias tag — comment is locked to preserve sync tracking.
            </span>
          )}

          <label style={{ display: "flex", alignItems: "center", gap: "8px", cursor: "pointer", marginTop: "6px" }}>
            <input
              type="checkbox"
              checked={scheduleDraft.enabled}
              onChange={(e) => setScheduleDraft({ ...scheduleDraft, enabled: e.target.checked })}
              style={{ width: "auto" }}
            />
            <span>Attach Schedule Window (optional)</span>
          </label>
            </div>

            {scheduleDraft.enabled && (
              <div
                className="add-form-col"
                style={{
                  gap: "10px",
                  padding: "12px",
                  borderRadius: "8px",
                  border: "1px solid var(--border-subtle, rgba(148, 163, 184, 0.25))",
                }}
              >
                <h4 style={{ margin: 0, fontSize: "0.95rem" }}>Schedule Window</h4>
                {schedules.length > 0 && (
                  <div className="add-form-col">
                    <label>Schedule</label>
                    <select
                      value={scheduleDraft.scheduleId || "__new__"}
                      onChange={(e) => {
                        const val = e.target.value;
                        if (val === "__new__") {
                          setScheduleDraft({
                            enabled: true,
                            scheduleId: undefined,
                            name: "",
                            days: [0, 1, 2, 3, 4],
                            start_time: "08:00",
                            end_time: "18:00",
                            expires_at: "",
                          });
                        } else {
                          const picked = schedules.find((s: any) => s.id === val);
                          setScheduleDraft({
                            enabled: true,
                            scheduleId: val,
                            name: picked?.name || "",
                            days: Array.isArray(picked?.days) ? picked.days : [0, 1, 2, 3, 4],
                            start_time: picked?.start_time || "08:00",
                            end_time: picked?.end_time || "18:00",
                            expires_at: picked?.expires_at ? String(picked.expires_at).slice(0, 16) : "",
                          });
                        }
                      }}
                    >
                      {schedules.map((s: any) => (
                        <option key={s.id} value={s.id}>
                          {s.name} ({s.start_time}–{s.end_time})
                        </option>
                      ))}
                      <option value="__new__">+ Create new schedule...</option>
                    </select>
                  </div>
                )}
                {scheduleDraft.scheduleId ? (
                  <p style={{ margin: 0, fontSize: "0.85em", color: "var(--text-muted)" }}>
                    Reusing schedule <strong>{scheduleDraft.name}</strong> ({scheduleDraft.start_time}–
                    {scheduleDraft.end_time}). Edit shared settings in the Rule Schedules table.
                  </p>
                ) : (
                  <>
                <div className="add-form-col">
                  <label>Schedule Name</label>
                  <input
                    value={scheduleDraft.name}
                    onChange={(e) => setScheduleDraft({ ...scheduleDraft, name: e.target.value })}
                    placeholder="e.g. Business Hours"
                    maxLength={80}
                  />
                </div>
                <div className="add-form-col">
                  <label>Days of Week</label>
                  <div style={{ display: "flex", gap: "4px", flexWrap: "wrap" }}>
                    {["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"].map((label, dayIdx) => {
                      const active = scheduleDraft.days.includes(dayIdx);
                      return (
                        <button
                          key={label}
                          type="button"
                          className={active ? "btn-primary" : "btn-slate"}
                          style={{ padding: "4px 9px", fontSize: "0.8rem" }}
                          onClick={() => {
                            const nextDays = active
                              ? scheduleDraft.days.filter((d) => d !== dayIdx)
                              : [...scheduleDraft.days, dayIdx].sort((a, b) => a - b);
                            setScheduleDraft({ ...scheduleDraft, days: nextDays });
                          }}
                        >
                          {label}
                        </button>
                      );
                    })}
                  </div>
                </div>
                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "8px" }}>
                  <div className="add-form-col">
                    <label>Start Time</label>
                    <input
                      type="time"
                      value={scheduleDraft.start_time}
                      onChange={(e) => setScheduleDraft({ ...scheduleDraft, start_time: e.target.value })}
                    />
                  </div>
                  <div className="add-form-col">
                    <label>End Time</label>
                    <input
                      type="time"
                      value={scheduleDraft.end_time}
                      onChange={(e) => setScheduleDraft({ ...scheduleDraft, end_time: e.target.value })}
                    />
                  </div>
                </div>
                <div className="add-form-col">
                  <label>Expires At (optional)</label>
                  <input
                    type="datetime-local"
                    value={scheduleDraft.expires_at}
                    onChange={(e) => setScheduleDraft({ ...scheduleDraft, expires_at: e.target.value })}
                  />
                </div>
                  </>
                )}
              </div>
            )}
          </div>

          <div className="modal-actions">
            <button type="button" className="btn-slate" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn-primary">
              {mode === "add" ? "Add" : "Save"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export default RuleModal;
