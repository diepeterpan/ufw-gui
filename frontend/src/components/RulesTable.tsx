import { useCallback, useEffect, useRef, useState } from "react";
import { en, useI18n, type MessageKey } from "../i18n";
import { getBulkRemoveLockoutWarnings, getDeleteRuleLockoutWarnings } from "../utils/lockoutGuard";
import { ScheduleClockIcon } from "./RuleDetailsModal";
import { useToast } from "./Toast";

interface RulesTableProps {
  rules: any[];
  disabledRules?: any[];
  inactiveRules?: any[];
  schedules?: any[];
  blocklistFeeds?: any[];
  blocklistRules?: any[];
  interfaces?: string[];
  getRuleSchedule?: (item: any, isDisabled?: boolean) => any;
  rulesHash?: string;
  authHeaders?: Record<string, string>;
  status?: any;
  defaults?: any;
  diagnostics?: any;
  isSuperadmin?: boolean;
  pollingPaused?: boolean;
  apiAction: (url: string, method: string, body?: any, extraHeaders?: Record<string, string>) => void;
  onRefresh?: () => void;
  onEdit: (rule: any) => void;
  onEditInactive?: (item: any) => void;
  onAddRule?: () => void;
  onDownloadRules?: (selectedOnlyRules?: any[]) => void;
}

function formatHitBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  let val = bytes;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val.toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`;
}

function RulesTable({
  rules,
  disabledRules = [],
  inactiveRules = [],
  schedules = [],
  blocklistFeeds = [],
  blocklistRules = [],
  interfaces = [],
  getRuleSchedule,
  rulesHash = "",
  authHeaders,
  status,
  defaults,
  diagnostics,
  isSuperadmin = false,
  pollingPaused = false,
  apiAction,
  onRefresh,
  onEdit,
  onEditInactive,
  onAddRule,
  onDownloadRules,
}: RulesTableProps) {
  const { t } = useI18n();
  const { showToast } = useToast();
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [pendingImport, setPendingImport] = useState<{
    name: string;
    rules: any[];
    disabledRules?: any[];
    inactiveRules?: any[];
    schedules?: any[];
    hash: string;
  } | null>(null);
  const [enableAfterImport, setEnableAfterImport] = useState(false);
  const [banIp, setBanIp] = useState("");
  const isRunning = status?.status === "running";
  const isInactive = status?.status === "inactive";
  const isUnavailable = Boolean(status) && !isRunning && !isInactive;
  const [confirmDeleteRule, setConfirmDeleteRule] = useState<any | null>(null);
  const [confirmDeleteInactive, setConfirmDeleteInactive] = useState<any | null>(null);
  const [confirmDeleteDisabled, setConfirmDeleteDisabled] = useState<any | null>(null);
  const [confirmDeleteSchedule, setConfirmDeleteSchedule] = useState<{
    schedule: any;
    ruleLabels: string[];
    hasInactive: boolean;
  } | null>(null);
  const [reactivateOnScheduleDelete, setReactivateOnScheduleDelete] = useState(false);
  const [deleteStartHash, setDeleteStartHash] = useState<string>("");
  const [confirmDisableRule, setConfirmDisableRule] = useState<any | null>(null);
  const [disableStartHash, setDisableStartHash] = useState<string>("");
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [confirmBulkAction, setConfirmBulkAction] = useState<{
    action: "delete" | "disable";
    ids: string[];
    hash: string;
  } | null>(null);
  const [pendingAppendEnable, setPendingAppendEnable] = useState<{
    disabledRule: any;
    detail: string;
  } | null>(null);
  const [editingSchedule, setEditingSchedule] = useState<{
    id: string;
    name: string;
    enabled: boolean;
    days: number[];
    start_time: string;
    end_time: string;
    expires_at: string;
  } | null>(null);

  useEffect(() => {
    const validIds = new Set(rules.map((r: any) => String(r.id)));
    setSelectedIds((prev) => {
      let changed = false;
      const next = new Set<string>();
      prev.forEach((id) => {
        if (validIds.has(id)) next.add(id);
        else changed = true;
      });
      return changed ? next : prev;
    });
  }, [rules]);
  const [activeTab, setActiveTab] = useState<"rules" | "inactive" | "disabled" | "schedules" | "blocklists">("rules");
  const [filter, setFilter] = useState("");
  const [inactiveFilter, setInactiveFilter] = useState("");
  const [disabledFilter, setDisabledFilter] = useState("");
  const [schedulesFilter, setSchedulesFilter] = useState("");
  const [blocklistRulesFilter, setBlocklistRulesFilter] = useState("");
  const [draggedId, setDraggedId] = useState<string | null>(null);
  const [dropTargetId, setDropTargetId] = useState<string | null>(null);
  const [dropPosition, setDropPosition] = useState<"above" | "below" | null>(null);
  const [showHits, setShowHits] = useState(false);
  const [hitsMap, setHitsMap] = useState<Record<string, { packets: number; bytes: number }>>({});
  const [blocklistHitsMap, setBlocklistHitsMap] = useState<Record<string, { packets: number; bytes: number }>>({});
  const [hitsLoading, setHitsLoading] = useState(false);
  const [blocklistModalOpen, setBlocklistModalOpen] = useState(false);
  const [editingBlocklistRule, setEditingBlocklistRule] = useState<any | null>(null);
  const [blForm, setBlForm] = useState({
    feed_id: "",
    direction: "in",
    action: "drop",
    interface: "",
    log_mode: "none",
    schedule_id: "",
    enabled: true,
    comment: "",
  });
  const [blScheduleDraft, setBlScheduleDraft] = useState<{
    enabled: boolean;
    scheduleId?: string;
    name: string;
    days: number[];
    start_time: string;
    end_time: string;
    expires_at: string;
  }>({
    enabled: false,
    scheduleId: undefined,
    name: "",
    days: [0, 1, 2, 3, 4],
    start_time: "08:00",
    end_time: "18:00",
    expires_at: "",
  });
  const [blSaving, setBlSaving] = useState(false);
  const [confirmDeleteBlocklistRule, setConfirmDeleteBlocklistRule] = useState<any | null>(null);

  const fetchHits = useCallback(async () => {
    if (!authHeaders) return;
    setHitsLoading(true);
    try {
      const [res, blRes] = await Promise.all([
        fetch("/api/rules/hits", { headers: authHeaders }),
        fetch("/api/blocklists/rules/hits", { headers: authHeaders }),
      ]);
      if (res.ok) {
        const data = await res.json();
        setHitsMap(data.hits || {});
      }
      if (blRes.ok) {
        const blData = await blRes.json();
        setBlocklistHitsMap(blData.hits || {});
      }
    } catch {
      // Non-fatal; keep previous hits
    } finally {
      setHitsLoading(false);
    }
  }, [authHeaders]);

  useEffect(() => {
    if (showHits) {
      fetchHits();
    }
  }, [showHits, rulesHash, fetchHits]);

  useEffect(() => {
    if (!showHits || pollingPaused) return;
    const interval = setInterval(() => {
      if (!document.hidden) {
        fetchHits();
      }
    }, 5000);
    const onVisibility = () => {
      if (!document.hidden) {
        fetchHits();
      }
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      clearInterval(interval);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [showHits, pollingPaused, fetchHits]);

  const clearDragState = () => {
    setDraggedId(null);
    setDropTargetId(null);
    setDropPosition(null);
  };
  const needle = filter.trim().toLowerCase();
  const isFiltered = Boolean(needle);
  const hasSelection = selectedIds.size > 0;

  useEffect(() => {
    if (hasSelection) {
      setShowHits(false);
    }
  }, [hasSelection]);
  const filteredRules = isFiltered
    ? rules.filter((r: any) =>
      [r.id, r.to, r.action, r.from, r.interface, r.in_interface, r.out_interface, r.log_mode, r.comment]
        .map((v) => String(v || "").toLowerCase())
        .some((v) => v.includes(needle))
    )
    : rules;

  const formatInterface = (r: any) => {
    if (String(r.action || "").toUpperCase().includes("FWD")) {
      if (r.in_interface && r.out_interface) return `${r.in_interface} → ${r.out_interface}`;
      if (r.in_interface) return `in: ${r.in_interface}`;
      if (r.out_interface) return `out: ${r.out_interface}`;
      return "-";
    }
    return r.interface || r.in_interface || r.out_interface || "-";
  };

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

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const parsed = JSON.parse(String(reader.result || "{}"));
        const rulesList = Array.isArray(parsed) ? parsed : parsed.rules;
        if (!Array.isArray(rulesList)) {
          showToast("Invalid rules file: expected a JSON array or { rules: [...] }.", "error");
          return;
        }
        const importedDisabled =
          !Array.isArray(parsed) && Array.isArray(parsed.disabled_rules)
            ? parsed.disabled_rules
            : undefined;
        const importedInactive =
          !Array.isArray(parsed) && Array.isArray(parsed.inactive_rules)
            ? parsed.inactive_rules
            : undefined;
        const importedSchedules =
          !Array.isArray(parsed) && Array.isArray(parsed.schedules)
            ? parsed.schedules
            : undefined;
        setEnableAfterImport(isRunning);
        setPendingImport({
          name: file.name,
          rules: rulesList,
          disabledRules: importedDisabled,
          inactiveRules: importedInactive,
          schedules: importedSchedules,
          hash: rulesHash,
        });
      } catch {
        showToast("Failed to parse JSON file.", "error");
      }
    };
    reader.readAsText(file);
  };

  return (
    <div className="wide-pane">
      <div className="sub-nav">
        <button
          type="button"
          className={activeTab === "rules" ? "sub-nav-btn active" : "sub-nav-btn"}
          onClick={() => setActiveTab("rules")}
        >
          Rules ({rules.length})
        </button>
        <button
          type="button"
          className={activeTab === "disabled" ? "sub-nav-btn active" : "sub-nav-btn"}
          onClick={() => setActiveTab("disabled")}
        >
          Disabled ({disabledRules.length})
        </button>
        <button
          type="button"
          className={activeTab === "inactive" ? "sub-nav-btn active" : "sub-nav-btn"}
          onClick={() => setActiveTab("inactive")}
        >
          Inactive ({inactiveRules.length})
        </button>
        <button
          type="button"
          className={activeTab === "blocklists" ? "sub-nav-btn active" : "sub-nav-btn"}
          onClick={() => setActiveTab("blocklists")}
        >
          Blocklist ({blocklistRules.length})
        </button>
        <button
          type="button"
          className={activeTab === "schedules" ? "sub-nav-btn active" : "sub-nav-btn"}
          onClick={() => setActiveTab("schedules")}
        >
          Schedules ({schedules.length})
        </button>
      </div>

      {activeTab === "rules" && (
      <section className="glass-card" style={{ marginTop: "0" }}>
      <div className="ufw-status-row" style={{ marginBottom: "12px", gap: "12px", flexWrap: "wrap" }}>
        <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
          <h2 style={{ margin: 0 }}>Rules</h2>
          {isSuperadmin && (
            <>
              <input
                ref={fileInputRef}
                type="file"
                accept=".json,application/json"
                style={{ display: "none" }}
                onChange={handleFileChange}
              />
              <button
                type="button"
                className="btn-slate"
                disabled={hasSelection}
                onClick={() => fileInputRef.current?.click()}
              >
                Import
              </button>
            </>
          )}
          {onDownloadRules && (
            <button
              type="button"
              className="btn-slate"
              disabled={hasSelection}
              onClick={() => onDownloadRules()}
            >
              Export
            </button>
          )}
          {authHeaders && (
            <button
              type="button"
              className={showHits ? "btn-primary" : "btn-slate"}
              disabled={hasSelection}
              onClick={() => setShowHits((prev) => !prev)}
              title="Toggle per-rule packet & byte hit counters"
            >
              {showHits
                ? hitsLoading && Object.keys(hitsMap).length === 0
                  ? "Hits..."
                  : "Hits: On"
                : "Hits: Off"}
            </button>
          )}
        </div>
        <div className="ufw-status-actions" style={{ flexWrap: "wrap" }}>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (!banIp.trim()) return;
              apiAction("/api/ban", "POST", { ip: banIp.trim() });
              setBanIp("");
            }}
            style={{ display: "flex", gap: "6px", alignItems: "center" }}
          >
            <input
              className="toolbar-control"
              value={banIp}
              disabled={hasSelection}
              onChange={(e) => setBanIp(e.target.value)}
              placeholder="Quick Ban IP (e.g. 1.2.3.4)"
              style={{ width: "180px" }}
            />
            <button type="submit" className="btn-warning" disabled={hasSelection}>
              Deny
            </button>
          </form>

          {onAddRule && (
            <button type="button" className="btn-primary" disabled={hasSelection} onClick={onAddRule}>
              Add
            </button>
          )}

          <input
            className="toolbar-control"
            value={filter}
            disabled={hasSelection}
            onChange={(e) => setFilter(e.target.value)}
            placeholder="Filter rules..."
          />
          <button
            type="button"
            className="btn-slate"
            disabled={!isFiltered || hasSelection}
            onClick={() => setFilter("")}
          >
            Reset
          </button>
        </div>
      </div>
      {isUnavailable && (
        <div className="diagnostic-box" role="alert" style={{ marginBottom: "12px" }}>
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
      {isInactive && (
        <p className="recovery-alert" role="note" style={{ marginBottom: "12px" }}>
          UFW is currently inactive — rules shown are staged and will take effect when UFW is enabled.
        </p>
      )}
      {selectedIds.size > 0 && (
        <div
          className="recovery-alert"
          role="region"
          aria-label="Bulk actions"
          style={{
            marginBottom: "12px",
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            flexWrap: "wrap",
            gap: "10px",
          }}
        >
          <strong>
            {selectedIds.size} rule{selectedIds.size === 1 ? "" : "s"} selected
          </strong>
          <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
            {onDownloadRules && (
              <button
                type="button"
                className="btn-slate"
                onClick={() =>
                  onDownloadRules(rules.filter((r: any) => selectedIds.has(String(r.id))))
                }
              >
                Export
              </button>
            )}
            <button
              type="button"
              className="btn-slate"
              onClick={() =>
                setConfirmBulkAction({
                  action: "disable",
                  ids: Array.from(selectedIds),
                  hash: rulesHash,
                })
              }
            >
              Disable
            </button>
            <button
              type="button"
              className="btn-warning"
              onClick={() =>
                setConfirmBulkAction({
                  action: "delete",
                  ids: Array.from(selectedIds),
                  hash: rulesHash,
                })
              }
            >
              Delete
            </button>
            <button
              type="button"
              className="btn-slate"
              onClick={() => setSelectedIds(new Set())}
            >
              Clear
            </button>
          </div>
        </div>
      )}
      <div className="table-container">
        <table className="log-table">
          <thead>
            <tr>
              {!isFiltered && (
                <th style={{ width: "36px", textAlign: "center" }}>
                  <input
                    type="checkbox"
                    aria-label="Select all visible rules"
                    checked={
                      filteredRules.length > 0 &&
                      filteredRules.every((r: any) => selectedIds.has(String(r.id)))
                    }
                    onChange={(e) => {
                      if (e.target.checked) {
                        setSelectedIds((prev) => {
                          const next = new Set(prev);
                          filteredRules.forEach((r: any) => next.add(String(r.id)));
                          return next;
                        });
                      } else {
                        setSelectedIds((prev) => {
                          const next = new Set(prev);
                          filteredRules.forEach((r: any) => next.delete(String(r.id)));
                          return next;
                        });
                      }
                    }}
                  />
                </th>
              )}
              <th>{t("rules.id")}</th>
              <th>{t("rules.to")}</th>
              <th>{t("rules.action")}</th>
              <th>{t("rules.from")}</th>
              <th>Interface</th>
              <th>Log</th>
              {showHits && <th>Hits</th>}
              <th>Comment</th>
              <th>{t("rules.manage")}</th>
            </tr>
          </thead>
          <tbody>
            {filteredRules.map((r: any, i: number) => {
              const idStr = String(r.id);
              const isDragging = draggedId === idStr;
              const isDropTarget = dropTargetId === idStr;
              const rowClass = [
                isDragging ? "rule-row-dragging" : "",
                isDropTarget && dropPosition === "above" ? "rule-drop-above" : "",
                isDropTarget && dropPosition === "below" ? "rule-drop-below" : "",
              ]
                .filter(Boolean)
                .join(" ");

              return (
                <tr
                  key={r.id ?? i}
                  className={rowClass || undefined}
                  onDragOver={(e) => {
                    if (isFiltered || hasSelection || !draggedId || draggedId === idStr) return;
                    e.preventDefault();
                    e.dataTransfer.dropEffect = "move";
                    const pos = Number(draggedId) > Number(r.id) ? "above" : "below";
                    if (dropTargetId !== idStr || dropPosition !== pos) {
                      setDropTargetId(idStr);
                      setDropPosition(pos);
                    }
                  }}
                  onDragLeave={(e) => {
                    if (dropTargetId === idStr && !e.currentTarget.contains(e.relatedTarget as Node)) {
                      setDropTargetId(null);
                      setDropPosition(null);
                    }
                  }}
                  onDrop={(e) => {
                    if (isFiltered || hasSelection || !draggedId || draggedId === idStr) {
                      clearDragState();
                      return;
                    }
                    e.preventDefault();
                    const sourceId = draggedId;
                    clearDragState();
                    apiAction(
                      `/api/rule/${sourceId}/move`,
                      "POST",
                      { target_id: Number(r.id) },
                      rulesHash ? { "If-Match": rulesHash } : undefined
                    );
                  }}
                >
                  {!isFiltered && (
                    <td style={{ textAlign: "center" }}>
                      <input
                        type="checkbox"
                        aria-label={`Select rule ${r.id}`}
                        checked={selectedIds.has(idStr)}
                        onChange={(e) => {
                          setSelectedIds((prev) => {
                            const next = new Set(prev);
                            if (e.target.checked) next.add(idStr);
                            else next.delete(idStr);
                            return next;
                          });
                        }}
                      />
                    </td>
                  )}
                  <td>
                    <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
                      <span
                        className={`drag-handle${isFiltered || hasSelection ? " disabled" : ""}`}
                        draggable={!isFiltered && !hasSelection}
                        role="button"
                        tabIndex={isFiltered || hasSelection ? -1 : 0}
                        aria-label={
                          isFiltered
                            ? "Clear filter to reorder rules"
                            : hasSelection
                              ? "Clear selection to reorder rules"
                              : `Reorder rule ${r.id}`
                        }
                        title={
                          isFiltered
                            ? "Clear filter to reorder rules"
                            : hasSelection
                              ? "Clear selection to reorder rules"
                              : "Drag to reorder"
                        }
                        onDragStart={(e) => {
                          if (isFiltered || hasSelection) {
                            e.preventDefault();
                            return;
                          }
                          setDraggedId(idStr);
                          e.dataTransfer.effectAllowed = "move";
                          e.dataTransfer.setData("text/plain", idStr);
                          const row = e.currentTarget.closest("tr");
                          if (row && e.dataTransfer.setDragImage) {
                            e.dataTransfer.setDragImage(row, 20, 16);
                          }
                        }}
                        onDragEnd={clearDragState}
                      >
                        <svg width="10" height="14" viewBox="0 0 10 14" fill="currentColor" aria-hidden="true">
                          <circle cx="2.5" cy="2.5" r="1.2" />
                          <circle cx="7.5" cy="2.5" r="1.2" />
                          <circle cx="2.5" cy="7" r="1.2" />
                          <circle cx="7.5" cy="7" r="1.2" />
                          <circle cx="2.5" cy="11.5" r="1.2" />
                          <circle cx="7.5" cy="11.5" r="1.2" />
                        </svg>
                      </span>
                      <span>[{r.id}]</span>
                      {(() => {
                        const sched = getRuleSchedule?.(r, false);
                        if (!sched) return null;
                        return (
                          <button
                            type="button"
                            onClick={() => apiAction(`/api/schedules/${sched.id}/toggle`, "POST")}
                            title={`Schedule "${sched.name}" (${sched.start_time}–${sched.end_time}) — ${sched.enabled ? "Enabled (click to pause)" : "Paused (click to resume)"
                              }`}
                            aria-label={`Toggle schedule ${sched.name}`}
                            style={{
                              background: "none",
                              border: "none",
                              padding: "2px",
                              cursor: "pointer",
                              display: "inline-flex",
                              alignItems: "center",
                            }}
                          >
                            <ScheduleClockIcon enabled={Boolean(sched.enabled)} />
                          </button>
                        );
                      })()}
                    </div>
                  </td>
                  <td className="rule-target">{r.to}</td>
                  <td>
                    <span
                      className={
                        r.action.includes("ALLOW") ? "badge-allow" : "badge-deny"
                      }
                    >
                      {r.action}
                    </span>
                  </td>
                  <td>{r.from}</td>
                  <td>{formatInterface(r)}</td>
                  <td>{r.log_mode || "-"}</td>
                  {showHits && (
                    <td>
                      {hitsMap[idStr]
                        ? `${hitsMap[idStr].packets} (${formatHitBytes(hitsMap[idStr].bytes)})`
                        : "0 (0 B)"}
                    </td>
                  )}
                  <td className="rule-comment">
                    {(() => {
                      const comment = String(r.comment || "").trim();
                      if (!comment) return "-";
                      const tags = comment.match(/\[(?:(?:src|dst)-)?alias:[A-Za-z0-9_-]{1,32}\]/g);
                      if (!tags || tags.length === 0) return comment;
                      const rest = comment
                        .replace(/\[(?:(?:src|dst)-)?alias:[A-Za-z0-9_-]{1,32}\]\s*/g, "")
                        .trim();
                      return (
                        <span style={{ display: "inline-flex", alignItems: "center", gap: "6px", flexWrap: "wrap" }}>
                          {tags.map((tag, idx) => (
                            <span
                              key={`${tag}-${idx}`}
                              className="badge"
                              style={{ fontSize: "0.95em", padding: "2px 7px" }}
                            >
                              {tag}
                            </span>
                          ))}
                          {rest && <span>{rest}</span>}
                        </span>
                      );
                    })()}
                  </td>
                  <td className="rule-actions">
                    <button
                      className="btn-mini-slate"
                      disabled={hasSelection}
                      onClick={() => {
                        setDisableStartHash(rulesHash);
                        setConfirmDisableRule(r);
                      }}
                    >
                      Disable
                    </button>
                    <button
                      className="btn-mini-edit"
                      disabled={hasSelection}
                      onClick={() => onEdit(r)}
                    >
                      Edit
                    </button>
                    <button
                      className="btn-mini-ban"
                      disabled={hasSelection}
                      onClick={() => {
                        setDeleteStartHash(rulesHash);
                        setConfirmDeleteRule(r);
                      }}
                    >
                      {t("rules.delete")}
                    </button>
                  </td>
                </tr>
              );
            })}
            {filteredRules.length === 0 && (
              <tr>
                <td colSpan={(showHits ? 9 : 8) + (!isFiltered ? 1 : 0)} className="empty">
                  {t("rules.empty")}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      </section>
      )}

      {activeTab === "inactive" && (
      <section className="glass-card" style={{ marginTop: "0" }}>
        {(() => {
          const inactiveNeedle = inactiveFilter.trim().toLowerCase();
          const filteredInactiveRules = inactiveNeedle
            ? inactiveRules.filter((ir: any) => {
                const sched = getRuleSchedule?.(ir, true);
                return [
                  ir.original_position,
                  ir.to,
                  ir.action,
                  ir.from,
                  ir.interface,
                  ir.in_interface,
                  ir.out_interface,
                  ir.comment,
                  ir.rule?.app,
                  ir.rule?.port,
                  ir.rule?.proto,
                  ir.rule?.action,
                  ir.rule?.src_ip,
                  ir.rule?.ip,
                  ir.rule?.interface,
                  ir.rule?.in_interface,
                  ir.rule?.out_interface,
                  ir.rule?.comment,
                  sched?.name,
                ]
                  .filter(Boolean)
                  .join(" ")
                  .toLowerCase()
                  .includes(inactiveNeedle);
              })
            : inactiveRules;
          return (
            <>
              <div className="ufw-status-row" style={{ marginBottom: "10px", gap: "12px", flexWrap: "wrap" }}>
                <h2 style={{ margin: 0 }}>Inactive</h2>
                <div className="ufw-status-actions">
                  <input
                    className="toolbar-control"
                    value={inactiveFilter}
                    onChange={(e) => setInactiveFilter(e.target.value)}
                    placeholder="Filter inactive rules..."
                  />
                  <button
                    type="button"
                    className="btn-slate"
                    disabled={!inactiveNeedle}
                    onClick={() => setInactiveFilter("")}
                  >
                    Reset
                  </button>
                </div>
              </div>
              <div className="table-container">
                <table className="log-table">
                  <thead>
                    <tr>
                      <th>Orig #</th>
                      <th>{t("rules.to")}</th>
                      <th>{t("rules.action")}</th>
                      <th>{t("rules.from")}</th>
                      <th>Interface</th>
                      <th>Comment</th>
                      <th>Deactivated At</th>
                      <th>{t("rules.manage")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredInactiveRules.map((ir: any) => (
                <tr key={ir.id}>
                  <td>
                    <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
                      <span>{ir.original_position || "-"}</span>
                      {(() => {
                        const sched = getRuleSchedule?.(ir, true);
                        if (!sched) return null;
                        return (
                          <button
                            type="button"
                            onClick={() => apiAction(`/api/schedules/${sched.id}/toggle`, "POST")}
                            title={`Schedule "${sched.name}" (${sched.start_time}–${sched.end_time}) — ${sched.enabled ? "Enabled (click to pause)" : "Paused (click to resume)"
                              }`}
                            aria-label={`Toggle schedule ${sched.name}`}
                            style={{
                              background: "none",
                              border: "none",
                              padding: "2px",
                              cursor: "pointer",
                              display: "inline-flex",
                              alignItems: "center",
                            }}
                          >
                            <ScheduleClockIcon enabled={Boolean(sched.enabled)} />
                          </button>
                        );
                      })()}
                    </div>
                  </td>
                  <td>
                    {ir.to ||
                      ir.rule?.app ||
                      (ir.rule?.port
                        ? `${ir.rule.port}${ir.rule.proto ? `/${ir.rule.proto}` : ""}`
                        : "-")}
                  </td>
                  <td>{ir.action || ir.rule?.action || "-"}</td>
                  <td>{ir.from || ir.rule?.src_ip || ir.rule?.ip || "Anywhere"}</td>
                  <td>
                    {ir.interface ||
                      ir.in_interface ||
                      ir.out_interface ||
                      ir.rule?.interface ||
                      ir.rule?.in_interface ||
                      ir.rule?.out_interface ||
                      "-"}
                  </td>
                  <td>{ir.comment || ir.rule?.comment || "-"}</td>
                  <td style={{ fontSize: "0.85em", opacity: 0.85 }}>
                    {ir.inactivated_at ? new Date(ir.inactivated_at).toLocaleString() : "-"}
                  </td>
                  <td className="rule-actions">
                    {onEditInactive && (
                      <button
                        type="button"
                        className="btn-mini-edit"
                        onClick={() => onEditInactive(ir)}
                      >
                        Edit
                      </button>
                    )}
                    <button
                      type="button"
                      className="btn-mini-ban"
                      onClick={() => setConfirmDeleteInactive(ir)}
                    >
                      {t("rules.delete")}
                    </button>
                  </td>
                </tr>
                    ))}
                    {filteredInactiveRules.length === 0 && (
                      <tr>
                        <td colSpan={8} className="empty">
                          {inactiveNeedle ? "No matching inactive rules." : "No schedule-inactive rules."}
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </>
          );
        })()}
      </section>
      )}

      {activeTab === "disabled" && (
      <section className="glass-card" style={{ marginTop: "0" }}>
        {(() => {
          const disabledNeedle = disabledFilter.trim().toLowerCase();
          const filteredDisabledRules = disabledNeedle
            ? disabledRules.filter((dr: any) => {
                const sched = getRuleSchedule?.(dr, true);
                return [
                  dr.original_position,
                  dr.to,
                  dr.action,
                  dr.from,
                  dr.interface,
                  dr.in_interface,
                  dr.out_interface,
                  dr.comment,
                  dr.rule?.app,
                  dr.rule?.port,
                  dr.rule?.proto,
                  dr.rule?.action,
                  dr.rule?.src_ip,
                  dr.rule?.ip,
                  dr.rule?.interface,
                  dr.rule?.in_interface,
                  dr.rule?.out_interface,
                  dr.rule?.comment,
                  sched?.name,
                ]
                  .filter(Boolean)
                  .join(" ")
                  .toLowerCase()
                  .includes(disabledNeedle);
              })
            : disabledRules;
          return (
            <>
              <div className="ufw-status-row" style={{ marginBottom: "10px", gap: "12px", flexWrap: "wrap" }}>
                <h2 style={{ margin: 0 }}>Disabled</h2>
                <div className="ufw-status-actions">
                  <input
                    className="toolbar-control"
                    value={disabledFilter}
                    onChange={(e) => setDisabledFilter(e.target.value)}
                    placeholder="Filter disabled rules..."
                  />
                  <button
                    type="button"
                    className="btn-slate"
                    disabled={!disabledNeedle}
                    onClick={() => setDisabledFilter("")}
                  >
                    Reset
                  </button>
                </div>
              </div>
              <div className="table-container">
                <table className="log-table">
                  <thead>
                    <tr>
                      <th>Orig #</th>
                      <th>{t("rules.to")}</th>
                      <th>{t("rules.action")}</th>
                      <th>{t("rules.from")}</th>
                      <th>Interface</th>
                      <th>Comment</th>
                      <th>Disabled At</th>
                      <th>{t("rules.manage")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredDisabledRules.map((dr: any) => (
                <tr key={dr.id}>
                  <td>
                    <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
                      <span>{dr.original_position || "-"}</span>
                      {(() => {
                        const sched = getRuleSchedule?.(dr, true);
                        if (!sched) return null;
                        return (
                          <button
                            type="button"
                            onClick={() => apiAction(`/api/schedules/${sched.id}/toggle`, "POST")}
                            title={`Schedule "${sched.name}" (${sched.start_time}–${sched.end_time}) — ${sched.enabled ? "Enabled (click to pause)" : "Paused (click to resume)"
                              }`}
                            aria-label={`Toggle schedule ${sched.name}`}
                            style={{
                              background: "none",
                              border: "none",
                              padding: "2px",
                              cursor: "pointer",
                              display: "inline-flex",
                              alignItems: "center",
                            }}
                          >
                            <ScheduleClockIcon enabled={Boolean(sched.enabled)} />
                          </button>
                        );
                      })()}
                    </div>
                  </td>
                  <td>
                    {dr.to ||
                      dr.rule?.app ||
                      (dr.rule?.port
                        ? `${dr.rule.port}${dr.rule.proto ? `/${dr.rule.proto}` : ""}`
                        : "-")}
                  </td>
                  <td>{dr.action || dr.rule?.action || "-"}</td>
                  <td>{dr.from || dr.rule?.src_ip || dr.rule?.ip || "Anywhere"}</td>
                  <td>
                    {dr.interface ||
                      dr.in_interface ||
                      dr.out_interface ||
                      dr.rule?.interface ||
                      dr.rule?.in_interface ||
                      dr.rule?.out_interface ||
                      "-"}
                  </td>
                  <td>{dr.comment || dr.rule?.comment || "-"}</td>
                  <td style={{ fontSize: "0.85em", opacity: 0.85 }}>
                    {dr.disabled_at ? new Date(dr.disabled_at).toLocaleString() : "-"}
                  </td>
                  <td className="rule-actions">
                    <button
                      type="button"
                      className="btn-mini-edit"
                      onClick={async () => {
                        try {
                          const res = await fetch(`/api/rules/disabled/${dr.id}/enable`, {
                            method: "POST",
                            headers: authHeaders || { "Content-Type": "application/json" },
                            body: JSON.stringify({ confirm_append: false }),
                          });
                          const data = await res.json().catch(() => ({}));
                          if (res.status === 409) {
                            const detail = String(data?.detail || "");
                            if (detail.includes("position_changed")) {
                              setPendingAppendEnable({ disabledRule: dr, detail });
                              return;
                            }
                            showToast(detail || "Rules changed. Refreshing...", "warning");
                            onRefresh?.();
                            return;
                          }
                          if (!res.ok) {
                            showToast(String(data?.detail || `Failed (HTTP ${res.status})`), "error");
                            return;
                          }
                          showToast("Rule re-enabled.", "success");
                          onRefresh?.();
                        } catch {
                          showToast("Backend unreachable.", "error");
                        }
                      }}
                    >
                      Enable
                    </button>
                    <button
                      type="button"
                      className="btn-mini-ban"
                      onClick={() => setConfirmDeleteDisabled(dr)}
                    >
                      {t("rules.delete")}
                    </button>
                  </td>
                </tr>
              ))}
                    {filteredDisabledRules.length === 0 && (
                      <tr>
                        <td colSpan={8} className="empty">
                          {disabledNeedle ? "No matching disabled rules." : "No disabled rules."}
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </>
          );
        })()}
      </section>
      )}

      {activeTab === "schedules" && (
      <section className="glass-card" style={{ marginTop: "0" }}>
        {(() => {
          const schedNeedle = schedulesFilter.trim().toLowerCase();
          const dayNames = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
          const formatDirection = (dir: string) => {
            const d = String(dir || "in").toLowerCase();
            if (d === "out") return "OUT";
            if (d === "route") return "FWD";
            return "IN";
          };
          const enrichedSchedules = schedules.map((s: any) => {
            const daysLabel = Array.isArray(s.days)
              ? s.days.map((d: number) => dayNames[d] ?? d).join(", ")
              : "-";
            const bindings = Array.isArray(s.rules) ? s.rules : s.rule ? [{ rule: s.rule }] : [];
            const ufwRuleLabels = bindings.map((b: any) => {
              const br = b?.rule || {};
              const actionDir = `${String(br.action || "ALLOW").toUpperCase()} ${formatDirection(br.direction)}`;
              const target =
                br.app || (br.port ? `${br.port}${br.proto ? `/${br.proto}` : ""}` : "Any");
              if (b?.inactive_rule_id) {
                const inact = inactiveRules.find((ir: any) => ir.id === b.inactive_rule_id);
                const orig = inact?.original_position ?? "?";
                return `Inactive (Orig #${orig}) — ${actionDir} ${target}`;
              }
              const active = rules.find(
                (ar: any) =>
                  String(ar.action || "").toUpperCase() === actionDir &&
                  String(ar.to || "").includes(target === "Any" ? "" : target)
              );
              return active
                ? `[#${active.id}] ${active.action} ${active.to}`
                : `${actionDir} ${target}`;
            });
            const blLabels = blocklistRules
              .filter((br: any) => br.schedule_id === s.id)
              .map((br: any) => {
                const dir = formatDirection(br.direction);
                const act = String(br.action || "drop").toUpperCase();
                const iface = br.interface ? ` on ${br.interface}` : "";
                return `[blocklist:${br.feed_name}] ${act} ${dir}${iface}`;
              });
            const ruleLabels = [...ufwRuleLabels, ...blLabels];
            const st = s.window_state || (s.enabled ? "inactive" : "paused");
            const statusText = !s.enabled
              ? st === "expired"
                ? "Expired"
                : "Paused"
              : st === "active"
                ? "In Window"
                : "Outside Window";
            return { s, daysLabel, bindings, ruleLabels, st, statusText };
          });
          const filteredSchedules = schedNeedle
            ? enrichedSchedules.filter(({ s, daysLabel, ruleLabels, statusText }) =>
                [s.name, daysLabel, s.start_time, s.end_time, statusText, ...ruleLabels]
                  .filter(Boolean)
                  .join(" ")
                  .toLowerCase()
                  .includes(schedNeedle)
              )
            : enrichedSchedules;
          return (
            <>
              <div className="ufw-status-row" style={{ marginBottom: "10px", gap: "12px", flexWrap: "wrap" }}>
                <h2 style={{ margin: 0 }}>Schedules</h2>
                <div className="ufw-status-actions">
                  <input
                    className="toolbar-control"
                    value={schedulesFilter}
                    onChange={(e) => setSchedulesFilter(e.target.value)}
                    placeholder="Filter schedules..."
                  />
                  <button
                    type="button"
                    className="btn-slate"
                    disabled={!schedNeedle}
                    onClick={() => setSchedulesFilter("")}
                  >
                    Reset
                  </button>
                </div>
              </div>
              <div className="table-container">
                <table className="log-table">
                  <thead>
                    <tr>
                      <th>Name</th>
                      <th>Rules</th>
                      <th>Days &amp; Window</th>
                      <th>Expires</th>
                      <th>Status</th>
                      <th>{t("rules.manage")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredSchedules.map(({ s, daysLabel, bindings, ruleLabels, st, statusText }) => (
                      <tr key={s.id}>
                        <td>{s.name}</td>
                        <td>
                          {ruleLabels.length > 0 ? (
                            <div style={{ display: "flex", flexDirection: "column", gap: "2px" }}>
                              {ruleLabels.map((lbl: string, idx: number) => (
                                <span key={idx}>{lbl}</span>
                              ))}
                            </div>
                          ) : (
                            "-"
                          )}
                        </td>
                        <td>
                          {daysLabel} ({s.start_time}–{s.end_time})
                        </td>
                        <td style={{ fontSize: "0.85em", opacity: 0.85 }}>
                          {s.expires_at ? new Date(s.expires_at).toLocaleString() : "Never"}
                        </td>
                        <td>
                          <span className={st === "active" ? "badge-allow" : "badge"}>
                            {statusText}
                          </span>
                        </td>
                        <td>
                          <div className="rule-actions">
                            <button
                              type="button"
                              className="btn-mini-slate"
                              onClick={() => apiAction(`/api/schedules/${s.id}/toggle`, "POST")}
                            >
                              {s.enabled ? "Pause" : "Resume"}
                            </button>
                            <button
                              type="button"
                              className="btn-mini-edit"
                              onClick={() =>
                                setEditingSchedule({
                                  id: s.id,
                                  name: s.name || "",
                                  enabled: Boolean(s.enabled),
                                  days: Array.isArray(s.days) ? s.days : [0, 1, 2, 3, 4],
                                  start_time: s.start_time || "08:00",
                                  end_time: s.end_time || "18:00",
                                  expires_at: s.expires_at ? String(s.expires_at).slice(0, 16) : "",
                                })
                              }
                            >
                              Edit
                            </button>
                            <button
                              type="button"
                              className="btn-mini-ban"
                              onClick={() => {
                                const hasInact = bindings.some((b: any) => Boolean(b?.inactive_rule_id));
                                setReactivateOnScheduleDelete(false);
                                setConfirmDeleteSchedule({
                                  schedule: s,
                                  ruleLabels,
                                  hasInactive: hasInact,
                                });
                              }}
                            >
                              {t("rules.delete")}
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                    {filteredSchedules.length === 0 && (
                      <tr>
                        <td colSpan={6} className="empty">
                          {schedNeedle
                            ? "No matching rule schedules."
                            : "No rule schedules configured. Attach a schedule when adding or editing a rule."}
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </>
          );
        })()}
      </section>
      )}

      {activeTab === "blocklists" && (
      <section className="glass-card" style={{ marginTop: "0" }}>
        {(() => {
          const blNeedle = blocklistRulesFilter.trim().toLowerCase();
          const filteredBlocklistRules = blNeedle
            ? blocklistRules.filter((br: any) => {
                const statusText = !br.enabled
                  ? "Disabled"
                  : br.effective_active
                    ? "Active"
                    : "Outside Schedule";
                return [
                  br.feed_name,
                  br.direction,
                  br.action,
                  br.interface || "Any",
                  br.log_mode,
                  br.schedule_name,
                  br.comment,
                  statusText,
                ]
                  .filter(Boolean)
                  .join(" ")
                  .toLowerCase()
                  .includes(blNeedle);
              })
            : blocklistRules;
          return (
            <>
              <div className="ufw-status-row" style={{ marginBottom: "10px", gap: "12px", flexWrap: "wrap" }}>
                <h2 style={{ margin: 0 }}>Blocklist</h2>
                <div className="ufw-status-actions" style={{ flexWrap: "wrap" }}>
                  {authHeaders && (
                    <button
                      type="button"
                      className={showHits ? "btn-primary" : "btn-slate"}
                      onClick={() => setShowHits((prev) => !prev)}
                      title="Toggle per-rule packet & byte hit counters"
                    >
                      {showHits
                        ? hitsLoading && Object.keys(blocklistHitsMap).length === 0
                          ? "Hits..."
                          : "Hits: On"
                        : "Hits: Off"}
                    </button>
                  )}
                  {isSuperadmin && (
                    <button
                      type="button"
                      className="btn-primary"
                      disabled={blocklistFeeds.length === 0}
                      title={blocklistFeeds.length === 0 ? "Add a feed in the Blocklists view first" : "Add a blocklist rule"}
                      onClick={() => {
                        setEditingBlocklistRule(null);
                        setBlForm({
                          feed_id: blocklistFeeds[0]?.id || "",
                          direction: "in",
                          action: "drop",
                          interface: "",
                          log_mode: "none",
                          schedule_id: "",
                          enabled: true,
                          comment: "",
                        });
                        setBlScheduleDraft({
                          enabled: false,
                          scheduleId: schedules.length > 0 ? schedules[0].id : undefined,
                          name: schedules.length > 0 ? schedules[0].name || "" : "",
                          days: schedules.length > 0 && Array.isArray(schedules[0].days) ? schedules[0].days : [0, 1, 2, 3, 4],
                          start_time: schedules.length > 0 ? schedules[0].start_time || "08:00" : "08:00",
                          end_time: schedules.length > 0 ? schedules[0].end_time || "18:00" : "18:00",
                          expires_at: schedules.length > 0 && schedules[0].expires_at ? String(schedules[0].expires_at).slice(0, 16) : "",
                        });
                        setBlocklistModalOpen(true);
                      }}
                    >
                      Add
                    </button>
                  )}
                  <input
                    className="toolbar-control"
                    value={blocklistRulesFilter}
                    onChange={(e) => setBlocklistRulesFilter(e.target.value)}
                    placeholder="Filter blocklist rules..."
                  />
                  <button
                    type="button"
                    className="btn-slate"
                    disabled={!blNeedle}
                    onClick={() => setBlocklistRulesFilter("")}
                  >
                    Reset
                  </button>
                </div>
              </div>
              <div className="table-container">
                <table className="log-table">
                  <thead>
                    <tr>
                      <th>Feed</th>
                      <th>Direction</th>
                      <th>Action</th>
                      <th>Interface</th>
                      <th>Log</th>
                      <th>Schedule</th>
                      {showHits && <th>Hits</th>}
                      <th>Status</th>
                      <th>{t("rules.manage")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredBlocklistRules.map((br: any) => {
                const hit = blocklistHitsMap[br.id];
                const schedObj = br.schedule_id ? schedules.find((s: any) => s.id === br.schedule_id) : null;
                return (
                  <tr key={br.id}>
                    <td>
                      <span className="badge" style={{ background: "rgba(59,130,246,0.16)", color: "#60a5fa", marginRight: "6px" }}>
                        [blocklist:{br.feed_name}]
                      </span>
                      <span style={{ fontSize: "0.78rem", color: "var(--text-muted)" }}>
                        ({Number(br.entry_count || 0).toLocaleString()} entries)
                      </span>
                      {br.comment && (
                        <div style={{ fontSize: "0.75rem", color: "var(--text-muted)", marginTop: "2px" }}>
                          {br.comment}
                        </div>
                      )}
                    </td>
                    <td style={{ textTransform: "uppercase" }}>{br.direction}</td>
                    <td style={{ textTransform: "uppercase", fontWeight: 600 }}>{br.action}</td>
                    <td>{br.interface || "Any"}</td>
                    <td>{br.log_mode || "none"}</td>
                    <td>
                      {br.schedule_id ? (
                        <span
                          style={{ display: "inline-flex", alignItems: "center", gap: "4px" }}
                          title={br.schedule_name || schedObj?.name || "Scheduled"}
                        >
                          <ScheduleClockIcon enabled={Boolean(br.schedule_enabled)} />
                          <span>{br.schedule_name || schedObj?.name || "Scheduled"}</span>
                        </span>
                      ) : (
                        "-"
                      )}
                    </td>
                    {showHits && (
                      <td className="mono" style={{ fontSize: "0.8rem" }}>
                        {hit ? `${hit.packets.toLocaleString()} pkts (${formatHitBytes(hit.bytes)})` : "0 pkts"}
                      </td>
                    )}
                    <td>
                      {!br.enabled ? (
                        <span className="badge" style={{ background: "rgba(148,163,184,0.2)", color: "#94a3b8" }}>
                          Disabled
                        </span>
                      ) : br.effective_active ? (
                        <span className="badge" style={{ background: "rgba(16,185,129,0.2)", color: "#34d399" }}>
                          Active
                        </span>
                      ) : (
                        <span className="badge" style={{ background: "rgba(245,158,11,0.2)", color: "#fbbf24" }}>
                          Outside Schedule
                        </span>
                      )}
                    </td>
                    <td>
                      {isSuperadmin ? (
                        <div style={{ display: "flex", gap: "6px" }}>
                          <button
                            type="button"
                            className="btn-mini-edit"
                            onClick={async () => {
                              try {
                                const res = await fetch(`/api/blocklists/rules/${encodeURIComponent(br.id)}/toggle`, {
                                  method: "POST",
                                  headers: authHeaders || { "Content-Type": "application/json" },
                                });
                                if (!res.ok) throw new Error(`HTTP ${res.status}`);
                                onRefresh?.();
                              } catch {
                                showToast("Failed to toggle blocklist rule", "error");
                              }
                            }}
                          >
                            {br.enabled ? "Disable" : "Enable"}
                          </button>
                          <button
                            type="button"
                            className="btn-mini-edit"
                            onClick={() => {
                              setEditingBlocklistRule(br);
                              setBlForm({
                                feed_id: br.feed_id,
                                direction: br.direction || "in",
                                action: br.action || "drop",
                                interface: br.interface || "",
                                log_mode: br.log_mode || "none",
                                schedule_id: br.schedule_id || "",
                                enabled: Boolean(br.enabled),
                                comment: br.comment || "",
                              });
                              const matchedSched = br.schedule_id
                                ? schedules.find((s: any) => s.id === br.schedule_id)
                                : null;
                              setBlScheduleDraft({
                                enabled: Boolean(br.schedule_id),
                                scheduleId: matchedSched ? matchedSched.id : undefined,
                                name: matchedSched?.name || "",
                                days: Array.isArray(matchedSched?.days) ? matchedSched.days : [0, 1, 2, 3, 4],
                                start_time: matchedSched?.start_time || "08:00",
                                end_time: matchedSched?.end_time || "18:00",
                                expires_at: matchedSched?.expires_at ? String(matchedSched.expires_at).slice(0, 16) : "",
                              });
                              setBlocklistModalOpen(true);
                            }}
                          >
                            Edit
                          </button>
                          <button
                            type="button"
                            className="btn-mini-ban"
                            onClick={() => setConfirmDeleteBlocklistRule(br)}
                          >
                            {t("rules.delete")}
                          </button>
                        </div>
                      ) : (
                        <span style={{ color: "var(--text-muted)", fontSize: "0.8rem" }}>Read-only</span>
                      )}
                    </td>
                  </tr>
                );
              })}
                    {filteredBlocklistRules.length === 0 && (
                      <tr>
                        <td colSpan={showHits ? 9 : 8} className="empty">
                          {blNeedle
                            ? "No matching blocklist rules."
                            : "No blocklist rules configured. Add a feed in Blocklists and attach a rule here."}
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </>
          );
        })()}
      </section>
      )}

      {editingSchedule && (
        <div className="modal-backdrop" onClick={() => setEditingSchedule(null)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Edit Schedule</h3>
              <button
                type="button"
                className="modal-close"
                onClick={() => setEditingSchedule(null)}
                aria-label="Close"
              >
                ×
              </button>
            </div>
            <form
              className="add-form-col"
              style={{ gap: "10px" }}
              onSubmit={(e) => {
                e.preventDefault();
                if (!editingSchedule.name.trim() || editingSchedule.days.length === 0) return;
                apiAction(`/api/schedules/${editingSchedule.id}`, "PUT", {
                  name: editingSchedule.name.trim(),
                  enabled: editingSchedule.enabled,
                  days: editingSchedule.days,
                  start_time: editingSchedule.start_time,
                  end_time: editingSchedule.end_time,
                  expires_at: editingSchedule.expires_at
                    ? new Date(editingSchedule.expires_at).toISOString()
                    : null,
                });
                setEditingSchedule(null);
              }}
            >
              <label>Schedule Name</label>
              <input
                value={editingSchedule.name}
                onChange={(e) => setEditingSchedule({ ...editingSchedule, name: e.target.value })}
                maxLength={80}
              />
              <label>Days of Week</label>
              <div style={{ display: "flex", gap: "4px", flexWrap: "wrap" }}>
                {["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"].map((label, dayIdx) => {
                  const active = editingSchedule.days.includes(dayIdx);
                  return (
                    <button
                      key={label}
                      type="button"
                      className={active ? "btn-primary" : "btn-slate"}
                      style={{ padding: "4px 9px", fontSize: "0.8rem" }}
                      onClick={() => {
                        const nextDays = active
                          ? editingSchedule.days.filter((d) => d !== dayIdx)
                          : [...editingSchedule.days, dayIdx].sort((a, b) => a - b);
                        setEditingSchedule({ ...editingSchedule, days: nextDays });
                      }}
                    >
                      {label}
                    </button>
                  );
                })}
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "8px" }}>
                <div className="add-form-col">
                  <label>Start Time</label>
                  <input
                    type="time"
                    value={editingSchedule.start_time}
                    onChange={(e) =>
                      setEditingSchedule({ ...editingSchedule, start_time: e.target.value })
                    }
                  />
                </div>
                <div className="add-form-col">
                  <label>End Time</label>
                  <input
                    type="time"
                    value={editingSchedule.end_time}
                    onChange={(e) =>
                      setEditingSchedule({ ...editingSchedule, end_time: e.target.value })
                    }
                  />
                </div>
              </div>
              <label>Expires At (optional)</label>
              <input
                type="datetime-local"
                value={editingSchedule.expires_at}
                onChange={(e) =>
                  setEditingSchedule({ ...editingSchedule, expires_at: e.target.value })
                }
              />
              <div className="modal-actions">
                <button
                  type="button"
                  className="btn-slate"
                  onClick={() => setEditingSchedule(null)}
                >
                  Cancel
                </button>
                <button type="submit" className="btn-primary">
                  Save
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {confirmDeleteInactive && (
        <div className="modal-backdrop" onClick={() => setConfirmDeleteInactive(null)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Confirm Delete Inactive Rule</h3>
              <button
                type="button"
                className="modal-close"
                onClick={() => setConfirmDeleteInactive(null)}
                aria-label="Close"
              >
                ×
              </button>
            </div>
            <p style={{ margin: "0 0 12px", color: "var(--text-main)" }}>
              Permanently delete inactive rule{" "}
              <strong>
                {confirmDeleteInactive.action || confirmDeleteInactive.rule?.action || ""}
              </strong>{" "}
              {confirmDeleteInactive.to || confirmDeleteInactive.rule?.port || ""} (Orig #
              {confirmDeleteInactive.original_position || "?"})? It will also be detached from its
              schedule.
            </p>
            <div className="modal-actions">
              <button
                type="button"
                className="btn-slate"
                onClick={() => setConfirmDeleteInactive(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn-warning"
                onClick={() => {
                  apiAction(`/api/rules/inactive/${confirmDeleteInactive.id}`, "DELETE");
                  setConfirmDeleteInactive(null);
                }}
              >
                {t("rules.delete")}
              </button>
            </div>
          </div>
        </div>
      )}

      {confirmDeleteDisabled && (
        <div className="modal-backdrop" onClick={() => setConfirmDeleteDisabled(null)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Confirm Delete Disabled Rule</h3>
              <button
                type="button"
                className="modal-close"
                onClick={() => setConfirmDeleteDisabled(null)}
                aria-label="Close"
              >
                ×
              </button>
            </div>
            <p style={{ margin: "0 0 12px", color: "var(--text-main)" }}>
              Permanently delete disabled rule{" "}
              <strong>
                {confirmDeleteDisabled.action || confirmDeleteDisabled.rule?.action || ""}
              </strong>{" "}
              {confirmDeleteDisabled.to || confirmDeleteDisabled.rule?.port || ""} (Orig #
              {confirmDeleteDisabled.original_position || "?"})?
            </p>
            <div className="modal-actions">
              <button
                type="button"
                className="btn-slate"
                onClick={() => setConfirmDeleteDisabled(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn-warning"
                onClick={() => {
                  apiAction(`/api/rules/disabled/${confirmDeleteDisabled.id}`, "DELETE");
                  setConfirmDeleteDisabled(null);
                }}
              >
                {t("rules.delete")}
              </button>
            </div>
          </div>
        </div>
      )}

      {confirmDeleteSchedule && (
        <div className="modal-backdrop" onClick={() => setConfirmDeleteSchedule(null)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Confirm Delete Schedule</h3>
              <button
                type="button"
                className="modal-close"
                onClick={() => setConfirmDeleteSchedule(null)}
                aria-label="Close"
              >
                ×
              </button>
            </div>
            <p style={{ margin: "0 0 10px", color: "var(--text-main)" }}>
              Are you sure you want to delete schedule{" "}
              <strong>{confirmDeleteSchedule.schedule.name}</strong>?
            </p>
            {confirmDeleteSchedule.ruleLabels.length > 0 && (
              <div className="recovery-alert" role="note" style={{ marginBottom: "12px" }}>
                <strong>Impacted Rule(s):</strong>
                <ul style={{ margin: "6px 0 0 18px", padding: 0 }}>
                  {confirmDeleteSchedule.ruleLabels.map((lbl, idx) => (
                    <li key={idx}>{lbl}</li>
                  ))}
                </ul>
              </div>
            )}
            {confirmDeleteSchedule.hasInactive && (
              <label
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: "8px",
                  cursor: "pointer",
                  marginBottom: "12px",
                }}
              >
                <input
                  type="checkbox"
                  checked={reactivateOnScheduleDelete}
                  onChange={(e) => setReactivateOnScheduleDelete(e.target.checked)}
                  style={{ width: "auto" }}
                />
                <span>Re-activate currently inactive rules in UFW now</span>
              </label>
            )}
            <div className="modal-actions">
              <button
                type="button"
                className="btn-slate"
                onClick={() => setConfirmDeleteSchedule(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn-warning"
                onClick={() => {
                  apiAction(
                    `/api/schedules/${confirmDeleteSchedule.schedule.id}?reactivate_inactive=${reactivateOnScheduleDelete}`,
                    "DELETE"
                  );
                  setConfirmDeleteSchedule(null);
                }}
              >
                {t("rules.delete")}
              </button>
            </div>
          </div>
        </div>
      )}

      {confirmDeleteRule && (
        <div className="modal-backdrop" onClick={() => setConfirmDeleteRule(null)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Confirm Delete Rule</h3>
              <button
                type="button"
                className="modal-close"
                onClick={() => setConfirmDeleteRule(null)}
                aria-label="Close"
              >
                ×
              </button>
            </div>
            <p style={{ margin: "0 0 12px", color: "var(--text-main)" }}>
              Are you sure you want to delete rule <strong>[{confirmDeleteRule.id}]</strong> (
              <strong>{confirmDeleteRule.action}</strong> {confirmDeleteRule.to} from{" "}
              {confirmDeleteRule.from})?
            </p>
            {(() => {
              const deleteWarnings = getDeleteRuleLockoutWarnings(
                confirmDeleteRule,
                rules,
                isRunning,
                defaults
              );
              if (deleteWarnings.length === 0) return null;
              return (
                <div className="recovery-alert" role="alert" style={{ marginBottom: "12px" }}>
                  <strong>Lockout Warning:</strong>
                  <ul style={{ margin: "6px 0 0 18px", padding: 0 }}>
                    {deleteWarnings.map((w, idx) => (
                      <li key={idx}>{w}</li>
                    ))}
                  </ul>
                </div>
              );
            })()}
            <div className="modal-actions">
              <button
                type="button"
                className="btn-slate"
                onClick={() => setConfirmDeleteRule(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn-warning"
                onClick={() => {
                  apiAction(
                    "/api/rule/" + confirmDeleteRule.id,
                    "DELETE",
                    undefined,
                    deleteStartHash ? { "If-Match": deleteStartHash } : undefined
                  );
                  setConfirmDeleteRule(null);
                }}
              >
                {t("rules.delete")}
              </button>
            </div>
          </div>
        </div>
      )}

      {pendingImport && (
        <div className="modal-backdrop" onClick={() => setPendingImport(null)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Confirm Replace Firewall Rules</h3>
              <button
                type="button"
                className="modal-close"
                onClick={() => setPendingImport(null)}
                aria-label="Close"
              >
                ×
              </button>
            </div>
            <p className="recovery-alert" role="alert" style={{ marginBottom: "12px" }}>
              Warning: Uploading <strong>{pendingImport.name}</strong> ({pendingImport.rules.length}{" "}
              rules) will <strong>replace all existing firewall rules</strong>.
            </p>
            <label style={{ display: "flex", alignItems: "center", gap: "8px", cursor: "pointer" }}>
              <input
                type="checkbox"
                checked={enableAfterImport}
                onChange={(e) => setEnableAfterImport(e.target.checked)}
              />
              <span>Enable UFW after importing rules</span>
            </label>
            <div className="modal-actions">
              <button
                type="button"
                className="btn-slate"
                onClick={() => setPendingImport(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn-warning"
                onClick={() => {
                  apiAction(
                    "/api/rules/import",
                    "POST",
                    {
                      rules: pendingImport.rules,
                      disabled_rules: pendingImport.disabledRules ?? [],
                      inactive_rules: pendingImport.inactiveRules ?? [],
                      schedules: pendingImport.schedules ?? [],
                      enable_after: enableAfterImport,
                    },
                    pendingImport.hash ? { "If-Match": pendingImport.hash } : undefined
                  );
                  setPendingImport(null);
                }}
              >
                Replace &amp; Import
              </button>
            </div>
          </div>
        </div>
      )}

      {confirmDisableRule && (
        <div className="modal-backdrop" onClick={() => setConfirmDisableRule(null)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Confirm Disable Rule</h3>
              <button
                type="button"
                className="modal-close"
                onClick={() => setConfirmDisableRule(null)}
                aria-label="Close"
              >
                ×
              </button>
            </div>
            <p style={{ margin: "0 0 12px", color: "var(--text-main)" }}>
              Disable rule <strong>[{confirmDisableRule.id}]</strong> (
              <strong>{confirmDisableRule.action}</strong> {confirmDisableRule.to} from{" "}
              {confirmDisableRule.from})? It will be removed from UFW and saved in Disabled Rules.
            </p>
            {(() => {
              const warnings = getDeleteRuleLockoutWarnings(
                confirmDisableRule,
                rules,
                isRunning,
                defaults
              );
              if (warnings.length === 0) return null;
              return (
                <div className="recovery-alert" role="alert" style={{ marginBottom: "12px" }}>
                  <strong>Lockout Warning:</strong>
                  <ul style={{ margin: "6px 0 0 18px", padding: 0 }}>
                    {warnings.map((w, idx) => (
                      <li key={idx}>{w}</li>
                    ))}
                  </ul>
                </div>
              );
            })()}
            <div className="modal-actions">
              <button
                type="button"
                className="btn-slate"
                onClick={() => setConfirmDisableRule(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn-warning"
                onClick={() => {
                  apiAction(
                    `/api/rule/${confirmDisableRule.id}/disable`,
                    "POST",
                    undefined,
                    disableStartHash ? { "If-Match": disableStartHash } : undefined
                  );
                  setConfirmDisableRule(null);
                }}
              >
                Disable Rule
              </button>
            </div>
          </div>
        </div>
      )}

      {confirmBulkAction && (
        <div className="modal-backdrop" onClick={() => setConfirmBulkAction(null)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>
                {confirmBulkAction.action === "delete"
                  ? "Confirm Bulk Delete"
                  : "Confirm Bulk Disable"}
              </h3>
              <button
                type="button"
                className="modal-close"
                onClick={() => setConfirmBulkAction(null)}
                aria-label="Close"
              >
                ×
              </button>
            </div>
            <p style={{ margin: "0 0 12px", color: "var(--text-main)" }}>
              {confirmBulkAction.action === "delete"
                ? `Permanently delete ${confirmBulkAction.ids.length} selected rule(s)?`
                : `Disable ${confirmBulkAction.ids.length} selected rule(s) and move them to Disabled Rules?`}
            </p>
            {(() => {
              const warnings = getBulkRemoveLockoutWarnings(
                new Set(confirmBulkAction.ids),
                rules,
                isRunning,
                defaults
              );
              if (warnings.length === 0) return null;
              return (
                <div className="recovery-alert" role="alert" style={{ marginBottom: "12px" }}>
                  <strong>Lockout Warning:</strong>
                  <ul style={{ margin: "6px 0 0 18px", padding: 0 }}>
                    {warnings.map((w, idx) => (
                      <li key={idx}>{w}</li>
                    ))}
                  </ul>
                </div>
              );
            })()}
            <div className="modal-actions">
              <button
                type="button"
                className="btn-slate"
                onClick={() => setConfirmBulkAction(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn-warning"
                onClick={() => {
                  const endpoint =
                    confirmBulkAction.action === "delete"
                      ? "/api/rules/bulk-delete"
                      : "/api/rules/bulk-disable";
                  apiAction(
                    endpoint,
                    "POST",
                    { rule_ids: confirmBulkAction.ids.map((id) => Number(id)) },
                    confirmBulkAction.hash ? { "If-Match": confirmBulkAction.hash } : undefined
                  );
                  setSelectedIds(new Set());
                  setConfirmBulkAction(null);
                }}
              >
                {confirmBulkAction.action === "delete" ? "Delete" : "Disable"}
              </button>
            </div>
          </div>
        </div>
      )}

      {pendingAppendEnable && (
        <div className="modal-backdrop" onClick={() => setPendingAppendEnable(null)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Rules Changed — Append to Bottom?</h3>
              <button
                type="button"
                className="modal-close"
                onClick={() => setPendingAppendEnable(null)}
                aria-label="Close"
              >
                ×
              </button>
            </div>
            <p className="recovery-alert" role="alert" style={{ marginBottom: "12px" }}>
              The active firewall rules changed since this rule was disabled, so it cannot be
              restored to its exact original position (#
              {pendingAppendEnable.disabledRule.original_position || "?"}).
            </p>
            <p style={{ margin: "0 0 12px", color: "var(--text-main)" }}>
              Do you want to append it to the bottom of the active rules instead?
            </p>
            <div className="modal-actions">
              <button
                type="button"
                className="btn-slate"
                onClick={() => setPendingAppendEnable(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn-primary"
                onClick={async () => {
                  const target = pendingAppendEnable.disabledRule;
                  setPendingAppendEnable(null);
                  try {
                    const res = await fetch(`/api/rules/disabled/${target.id}/enable`, {
                      method: "POST",
                      headers: authHeaders || { "Content-Type": "application/json" },
                      body: JSON.stringify({ confirm_append: true }),
                    });
                    const data = await res.json().catch(() => ({}));
                    if (!res.ok) {
                      showToast(String(data?.detail || `Failed (HTTP ${res.status})`), "error");
                      return;
                    }
                    showToast("Rule appended and re-enabled.", "success");
                    onRefresh?.();
                  } catch {
                    showToast("Backend unreachable.", "error");
                  }
                }}
              >
                Append to Bottom
              </button>
            </div>
          </div>
        </div>
      )}

      {blocklistModalOpen && (
        <div className="modal-backdrop" onClick={() => setBlocklistModalOpen(false)}>
          <div
            className="modal-card"
            style={{
              maxWidth: blScheduleDraft.enabled ? "880px" : "460px",
              padding: "14px",
              transition: "max-width 0.18s ease",
            }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-header">
              <h3>{editingBlocklistRule ? "Edit Blocklist Rule" : "Add Blocklist Rule"}</h3>
              <button type="button" className="modal-close" onClick={() => setBlocklistModalOpen(false)} aria-label="Close">
                ×
              </button>
            </div>
            <form
              className="add-form-col"
              style={{ gap: "10px" }}
              onSubmit={async (e) => {
                e.preventDefault();
                if (blScheduleDraft.enabled && !blScheduleDraft.scheduleId) {
                  if (!blScheduleDraft.name.trim()) {
                    showToast("Schedule name is required", "error");
                    return;
                  }
                  if (blScheduleDraft.days.length === 0) {
                    showToast("Select at least one day of the week for the schedule", "error");
                    return;
                  }
                }
                setBlSaving(true);
                try {
                  let resolvedScheduleId: string | null = null;
                  if (blScheduleDraft.enabled) {
                    if (blScheduleDraft.scheduleId) {
                      resolvedScheduleId = blScheduleDraft.scheduleId;
                    } else {
                      const schedRes = await fetch("/api/schedules", {
                        method: "POST",
                        headers: authHeaders || { "Content-Type": "application/json" },
                        body: JSON.stringify({
                          name: blScheduleDraft.name.trim(),
                          enabled: true,
                          days: blScheduleDraft.days,
                          start_time: blScheduleDraft.start_time,
                          end_time: blScheduleDraft.end_time,
                          expires_at: blScheduleDraft.expires_at
                            ? new Date(blScheduleDraft.expires_at).toISOString()
                            : null,
                        }),
                      });
                      const schedData = await schedRes.json().catch(() => ({}));
                      if (!schedRes.ok) throw new Error(schedData?.detail || `Schedule error (HTTP ${schedRes.status})`);
                      resolvedScheduleId = schedData?.schedule?.id || null;
                    }
                  }

                  const endpoint = editingBlocklistRule
                    ? `/api/blocklists/rules/${encodeURIComponent(editingBlocklistRule.id)}`
                    : "/api/blocklists/rules";
                  const method = editingBlocklistRule ? "PUT" : "POST";
                  const res = await fetch(endpoint, {
                    method,
                    headers: authHeaders || { "Content-Type": "application/json" },
                    body: JSON.stringify({
                      ...blForm,
                      schedule_id: resolvedScheduleId,
                    }),
                  });
                  const data = await res.json().catch(() => ({}));
                  if (!res.ok) throw new Error(data?.detail || `HTTP ${res.status}`);
                  showToast(editingBlocklistRule ? "Blocklist rule updated" : "Blocklist rule created", "success");
                  setBlocklistModalOpen(false);
                  onRefresh?.();
                } catch (err: any) {
                  showToast(err?.message || "Failed to save blocklist rule", "error");
                } finally {
                  setBlSaving(false);
                }
              }}
            >
              <div
                style={{
                  display: "grid",
                  gridTemplateColumns: blScheduleDraft.enabled ? "1fr 1fr" : "1fr",
                  gap: "16px",
                  alignItems: "start",
                }}
              >
                <div className="add-form-col" style={{ gap: "10px" }}>
                  <div className="add-form-col">
                    <label>Blocklist Feed</label>
                    <select
                      value={blForm.feed_id}
                      onChange={(e) => setBlForm({ ...blForm, feed_id: e.target.value })}
                      required
                    >
                      {blocklistFeeds.map((f: any) => (
                        <option key={f.id} value={f.id}>
                          {f.name} ({Number(f.entry_count || 0).toLocaleString()} entries)
                        </option>
                      ))}
                    </select>
                  </div>
                  <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "10px" }}>
                    <div className="add-form-col">
                      <label>Direction</label>
                      <select
                        value={blForm.direction}
                        onChange={(e) => setBlForm({ ...blForm, direction: e.target.value })}
                      >
                        <option value="in">IN (Ingress)</option>
                        <option value="out">OUT (Egress)</option>
                        <option value="route">ROUTE (Forward)</option>
                      </select>
                    </div>
                    <div className="add-form-col">
                      <label>Action</label>
                      <select
                        value={blForm.action}
                        onChange={(e) => setBlForm({ ...blForm, action: e.target.value })}
                      >
                        <option value="drop">DROP</option>
                        <option value="reject">REJECT</option>
                      </select>
                    </div>
                  </div>
                  <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "10px" }}>
                    <div className="add-form-col">
                      <label>Interface</label>
                      <select
                        value={blForm.interface}
                        onChange={(e) => setBlForm({ ...blForm, interface: e.target.value })}
                      >
                        <option value="">Any</option>
                        {interfaces.map((iface: string) => (
                          <option key={iface} value={iface}>
                            {iface}
                          </option>
                        ))}
                      </select>
                    </div>
                    <div className="add-form-col">
                      <label>Logging</label>
                      <select
                        value={blForm.log_mode}
                        onChange={(e) => setBlForm({ ...blForm, log_mode: e.target.value })}
                      >
                        <option value="none">None</option>
                        <option value="log">Log (New)</option>
                        <option value="log-all">Log All</option>
                      </select>
                    </div>
                  </div>
                  <div className="add-form-col">
                    <label>Comment</label>
                    <input
                      type="text"
                      value={blForm.comment}
                      onChange={(e) => setBlForm({ ...blForm, comment: e.target.value })}
                      placeholder="Optional description"
                    />
                  </div>
                  <label style={{ display: "flex", alignItems: "center", gap: "8px", cursor: "pointer", marginTop: "4px" }}>
                    <input
                      type="checkbox"
                      checked={blForm.enabled}
                      onChange={(e) => setBlForm({ ...blForm, enabled: e.target.checked })}
                      style={{ width: "auto" }}
                    />
                    <span>Rule Enabled</span>
                  </label>
                  <label style={{ display: "flex", alignItems: "center", gap: "8px", cursor: "pointer", marginTop: "2px" }}>
                    <input
                      type="checkbox"
                      checked={blScheduleDraft.enabled}
                      onChange={(e) => setBlScheduleDraft({ ...blScheduleDraft, enabled: e.target.checked })}
                      style={{ width: "auto" }}
                    />
                    <span>Attach Schedule Window (optional)</span>
                  </label>
                </div>

                {blScheduleDraft.enabled && (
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
                          value={blScheduleDraft.scheduleId || "__new__"}
                          onChange={(e) => {
                            const val = e.target.value;
                            if (val === "__new__") {
                              setBlScheduleDraft({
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
                              setBlScheduleDraft({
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
                    {blScheduleDraft.scheduleId ? (
                      <p style={{ margin: 0, fontSize: "0.85em", color: "var(--text-muted)" }}>
                        Reusing schedule <strong>{blScheduleDraft.name}</strong> ({blScheduleDraft.start_time}–
                        {blScheduleDraft.end_time}). Edit shared settings in the Rule Schedules table.
                      </p>
                    ) : (
                      <>
                        <div className="add-form-col">
                          <label>Schedule Name</label>
                          <input
                            value={blScheduleDraft.name}
                            onChange={(e) => setBlScheduleDraft({ ...blScheduleDraft, name: e.target.value })}
                            placeholder="e.g. Business Hours"
                            maxLength={80}
                          />
                        </div>
                        <div className="add-form-col">
                          <label>Days of Week</label>
                          <div style={{ display: "flex", gap: "4px", flexWrap: "wrap" }}>
                            {["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"].map((label, dayIdx) => {
                              const active = blScheduleDraft.days.includes(dayIdx);
                              return (
                                <button
                                  key={label}
                                  type="button"
                                  className={active ? "btn-primary" : "btn-slate"}
                                  style={{ padding: "4px 9px", fontSize: "0.8rem" }}
                                  onClick={() => {
                                    const nextDays = active
                                      ? blScheduleDraft.days.filter((d) => d !== dayIdx)
                                      : [...blScheduleDraft.days, dayIdx].sort((a, b) => a - b);
                                    setBlScheduleDraft({ ...blScheduleDraft, days: nextDays });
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
                              value={blScheduleDraft.start_time}
                              onChange={(e) => setBlScheduleDraft({ ...blScheduleDraft, start_time: e.target.value })}
                            />
                          </div>
                          <div className="add-form-col">
                            <label>End Time</label>
                            <input
                              type="time"
                              value={blScheduleDraft.end_time}
                              onChange={(e) => setBlScheduleDraft({ ...blScheduleDraft, end_time: e.target.value })}
                            />
                          </div>
                        </div>
                        <div className="add-form-col">
                          <label>Expires At (optional)</label>
                          <input
                            type="datetime-local"
                            value={blScheduleDraft.expires_at}
                            onChange={(e) => setBlScheduleDraft({ ...blScheduleDraft, expires_at: e.target.value })}
                          />
                        </div>
                      </>
                    )}
                  </div>
                )}
              </div>
              <div className="modal-actions">
                <button type="button" className="btn-slate" onClick={() => setBlocklistModalOpen(false)}>
                  Cancel
                </button>
                <button type="submit" className="btn-primary" disabled={blSaving}>
                  {blSaving ? "Saving..." : editingBlocklistRule ? "Save" : "Add"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {confirmDeleteBlocklistRule && (
        <div className="modal-backdrop" onClick={() => setConfirmDeleteBlocklistRule(null)}>
          <div className="modal-card" style={{ maxWidth: "420px" }} onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Delete Blocklist Rule?</h3>
              <button type="button" className="modal-close" onClick={() => setConfirmDeleteBlocklistRule(null)} aria-label="Close">
                ×
              </button>
            </div>
            <p style={{ fontSize: "0.9rem", color: "var(--text-muted)" }}>
              Remove blocklist rule for <strong>[blocklist:{confirmDeleteBlocklistRule.feed_name}]</strong> ({confirmDeleteBlocklistRule.direction?.toUpperCase()} {confirmDeleteBlocklistRule.action?.toUpperCase()})?
            </p>
            <div style={{ display: "flex", justifyContent: "flex-end", gap: "8px", marginTop: "14px" }}>
              <button type="button" className="btn-slate" onClick={() => setConfirmDeleteBlocklistRule(null)}>
                Cancel
              </button>
              <button
                type="button"
                className="btn-mini-ban"
                onClick={async () => {
                  const target = confirmDeleteBlocklistRule;
                  setConfirmDeleteBlocklistRule(null);
                  try {
                    const res = await fetch(`/api/blocklists/rules/${encodeURIComponent(target.id)}`, {
                      method: "DELETE",
                      headers: authHeaders || { "Content-Type": "application/json" },
                    });
                    if (!res.ok) throw new Error(`HTTP ${res.status}`);
                    showToast("Blocklist rule deleted", "success");
                    onRefresh?.();
                  } catch {
                    showToast("Failed to delete blocklist rule", "error");
                  }
                }}
              >
                Delete
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default RulesTable;
