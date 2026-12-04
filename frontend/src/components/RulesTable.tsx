import { useCallback, useEffect, useRef, useState } from "react";
import { en, useI18n, type MessageKey } from "../i18n";
import { getBulkRemoveLockoutWarnings, getDeleteRuleLockoutWarnings } from "../utils/lockoutGuard";
import { useToast } from "./Toast";

interface RulesTableProps {
  rules: any[];
  disabledRules?: any[];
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
    hash: string;
  } | null>(null);
  const [enableAfterImport, setEnableAfterImport] = useState(false);
  const [banIp, setBanIp] = useState("");
  const isRunning = status?.status === "running";
  const isInactive = status?.status === "inactive";
  const isUnavailable = Boolean(status) && !isRunning && !isInactive;
  const [confirmDeleteRule, setConfirmDeleteRule] = useState<any | null>(null);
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
  const [filter, setFilter] = useState("");
  const [draggedId, setDraggedId] = useState<string | null>(null);
  const [dropTargetId, setDropTargetId] = useState<string | null>(null);
  const [dropPosition, setDropPosition] = useState<"above" | "below" | null>(null);
  const [showHits, setShowHits] = useState(false);
  const [hitsMap, setHitsMap] = useState<Record<string, { packets: number; bytes: number }>>({});
  const [hitsLoading, setHitsLoading] = useState(false);

  const fetchHits = useCallback(async () => {
    if (!authHeaders) return;
    setHitsLoading(true);
    try {
      const res = await fetch("/api/rules/hits", { headers: authHeaders });
      if (res.ok) {
        const data = await res.json();
        setHitsMap(data.hits || {});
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
        setEnableAfterImport(isRunning);
        setPendingImport({
          name: file.name,
          rules: rulesList,
          disabledRules: importedDisabled,
          hash: rulesHash,
        });
      } catch {
        showToast("Failed to parse JSON file.", "error");
      }
    };
    reader.readAsText(file);
  };

  return (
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

      <div style={{ marginTop: "24px" }}>
        <h3 style={{ margin: "0 0 10px", fontSize: "1rem", color: "var(--text-main)" }}>
          Disabled Rules ({disabledRules.length})
        </h3>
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
              {disabledRules.map((dr: any) => (
                <tr key={dr.id}>
                  <td>{dr.original_position || "-"}</td>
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
                      onClick={() => apiAction(`/api/rules/disabled/${dr.id}`, "DELETE")}
                    >
                      {t("rules.delete")}
                    </button>
                  </td>
                </tr>
              ))}
              {disabledRules.length === 0 && (
                <tr>
                  <td colSpan={8} className="empty">
                    No disabled rules.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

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
    </section>
  );
}

export default RulesTable;
