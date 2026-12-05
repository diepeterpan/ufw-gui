import { useMemo, useState } from "react";
import { useToast } from "./Toast";

export interface AliasItem {
  name: string;
  description?: string;
  entries: string[];
  updated_at?: string;
  rule_count?: number;
}

interface AliasesPanelProps {
  aliases: AliasItem[];
  rules?: any[];
  rulesHash?: string;
  readOnly?: boolean;
  apiJson: (url: string, method: string, body?: any) => Promise<{ ok: boolean; error?: string }>;
  apiAction: (
    url: string,
    method: string,
    body?: any,
    extraHeaders?: Record<string, string>
  ) => void;
}

function getRulesForAlias(rules: any[], aliasName: string): any[] {
  const escaped = aliasName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const tagRe = new RegExp(`\\[(?:(?:src|dst)-)?alias:${escaped}\\]`);
  return rules.filter((r) => tagRe.test(String(r.comment || "")));
}

function AliasesPanel({ aliases, rules = [], rulesHash = "", readOnly = false, apiJson, apiAction }: AliasesPanelProps) {
  const { showToast } = useToast();
  const [filter, setFilter] = useState("");
  const [modalOpen, setModalOpen] = useState(false);
  const [editingName, setEditingName] = useState<string | null>(null);
  const [nameInput, setNameInput] = useState("");
  const [descInput, setDescInput] = useState("");
  const [entriesInput, setEntriesInput] = useState("");
  const [formError, setFormError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState<AliasItem | null>(null);
  const [pendingSaveSync, setPendingSaveSync] = useState<{
    name: string;
    description: string;
    entries: string[];
    affectedRules: any[];
  } | null>(null);

  const needle = filter.trim().toLowerCase();
  const filtered = useMemo(() => {
    if (!needle) return aliases;
    return aliases.filter((a) =>
      [a.name, a.description || "", ...(a.entries || [])]
        .join(" ")
        .toLowerCase()
        .includes(needle)
    );
  }, [aliases, needle]);

  const openAdd = () => {
    setEditingName(null);
    setNameInput("");
    setDescInput("");
    setEntriesInput("");
    setFormError(null);
    setModalOpen(true);
  };

  const openEdit = (alias: AliasItem) => {
    setEditingName(alias.name);
    setNameInput(alias.name);
    setDescInput(alias.description || "");
    setEntriesInput((alias.entries || []).join("\n"));
    setFormError(null);
    setModalOpen(true);
  };

  const executeSave = async (
    targetName: string | null,
    nameVal: string,
    description: string,
    entries: string[],
    syncAfter: boolean
  ) => {
    setSubmitting(true);
    setFormError(null);
    try {
      const res = targetName
        ? await apiJson(`/api/aliases/${encodeURIComponent(targetName)}`, "PUT", {
            description,
            entries,
          })
        : await apiJson("/api/aliases", "POST", {
            name: nameVal,
            description,
            entries,
          });
      if (!res.ok) {
        setFormError(res.error || "Failed to save alias.");
        return;
      }
      if (targetName && syncAfter) {
        apiAction(
          `/api/aliases/${encodeURIComponent(targetName)}/sync`,
          "POST",
          undefined,
          rulesHash ? { "If-Match": rulesHash } : undefined
        );
      } else {
        showToast(targetName ? `Alias '${targetName}' updated.` : "Alias created.", "success");
      }
      setModalOpen(false);
      setPendingSaveSync(null);
    } finally {
      setSubmitting(false);
    }
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    const entries = entriesInput
      .split(/[\n,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (!editingName && !/^[A-Za-z0-9_-]{1,32}$/.test(nameInput.trim())) {
      setFormError("Name must be 1-32 characters (letters, numbers, '-' or '_').");
      return;
    }
    if (entries.length === 0) {
      setFormError("Enter at least one IP address or CIDR.");
      return;
    }

    if (editingName) {
      const affected = getRulesForAlias(rules, editingName);
      if (affected.length > 0) {
        setPendingSaveSync({
          name: editingName,
          description: descInput.trim(),
          entries,
          affectedRules: affected,
        });
        return;
      }
    }

    await executeSave(editingName, nameInput.trim(), descInput.trim(), entries, false);
  };

  return (
    <section className="glass-card wide-pane" style={{ marginTop: 0 }}>
      <div className="ufw-status-row" style={{ marginBottom: "12px", gap: "12px", flexWrap: "wrap" }}>
        <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
          <h2 style={{ margin: 0 }}>Aliases</h2>
          {readOnly && <span className="badge-muted">Read-only</span>}
        </div>

        <div className="ufw-status-actions" style={{ flexWrap: "wrap" }}>
          {!readOnly && (
            <button type="button" className="btn-primary" onClick={openAdd}>
              Add
            </button>
          )}
          <input
            className="toolbar-control"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder="Filter aliases..."
          />
          <button
            type="button"
            className="btn-slate"
            disabled={!needle}
            onClick={() => setFilter("")}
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
              <th>Entries</th>
              <th>Description</th>
              <th>UFW Rules</th>
              {!readOnly && <th>Manage</th>}
            </tr>
          </thead>
          <tbody>
            {filtered.map((alias) => {
              const preview = (alias.entries || []).slice(0, 3).join(", ");
              const extra = (alias.entries || []).length > 3 ? ` (+${alias.entries.length - 3} more)` : "";
              const ruleCount = alias.rule_count || 0;
              return (
                <tr key={alias.name}>
                  <td>
                    <code>{alias.name}</code>
                  </td>
                  <td>
                    <strong>{alias.entries.length}</strong>{" "}
                    <span style={{ color: "var(--text-muted)", fontSize: "0.9em" }}>
                      ({preview}
                      {extra})
                    </span>
                  </td>
                  <td>{alias.description || "-"}</td>
                  <td>{ruleCount}</td>
                  {!readOnly && (
                  <td className="rule-actions">
                    <button
                      type="button"
                      className="btn-mini-primary"
                      disabled={ruleCount === 0}
                      title={
                        ruleCount === 0
                          ? "No UFW rules currently tagged with this alias"
                          : "Re-sync all UFW rules tagged with [alias:" + alias.name + "]"
                      }
                      onClick={() =>
                        apiAction(
                          `/api/aliases/${encodeURIComponent(alias.name)}/sync`,
                          "POST",
                          undefined,
                          rulesHash ? { "If-Match": rulesHash } : undefined
                        )
                      }
                    >
                      Sync Rules
                    </button>
                    <button
                      type="button"
                      className="btn-mini-edit"
                      onClick={() => openEdit(alias)}
                    >
                      Edit
                    </button>
                    <button
                      type="button"
                      className="btn-mini-ban"
                      onClick={() => setConfirmDelete(alias)}
                    >
                      Delete
                    </button>
                  </td>
                  )}
                </tr>
              );
            })}
            {filtered.length === 0 && (
              <tr>
                <td colSpan={readOnly ? 4 : 5} className="empty">
                  No IP/CIDR aliases configured yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {modalOpen && (
        <div className="modal-backdrop" onClick={() => setModalOpen(false)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>{editingName ? `Edit Alias: ${editingName}` : "Add Alias"}</h3>
              <button
                type="button"
                className="modal-close"
                onClick={() => setModalOpen(false)}
                aria-label="Close"
              >
                ×
              </button>
            </div>
            <form className="add-form-col" style={{ gap: "10px" }} onSubmit={handleSave}>
              <div className="add-form-col">
                <label>Alias Name</label>
                <input
                  value={nameInput}
                  readOnly={Boolean(editingName)}
                  onChange={(e) => setNameInput(e.target.value)}
                  placeholder="e.g. office-ips"
                />
              </div>
              <div className="add-form-col">
                <label>Description (optional)</label>
                <input
                  value={descInput}
                  onChange={(e) => setDescInput(e.target.value)}
                  placeholder="e.g. Trusted office & VPN subnets"
                />
              </div>
              <div className="add-form-col">
                <label>IP Addresses / CIDRs (one per line or comma-separated)</label>
                <textarea
                  rows={5}
                  value={entriesInput}
                  onChange={(e) => setEntriesInput(e.target.value)}
                  placeholder={"192.168.1.10\n10.0.0.0/24\nfd00::/64"}
                  style={{
                    background: "var(--input-bg)",
                    color: "var(--text-main)",
                    border: "1px solid var(--input-border)",
                    borderRadius: "var(--control-radius)",
                    padding: "8px 10px",
                    fontFamily: "monospace",
                    fontSize: "0.9em",
                  }}
                />
              </div>
              {formError && (
                <p className="auth-error" role="alert">
                  {formError}
                </p>
              )}
              <div className="modal-actions">
                <button type="button" className="btn-slate" onClick={() => setModalOpen(false)}>
                  Cancel
                </button>
                <button type="submit" className="btn-primary" disabled={submitting}>
                  {submitting ? "Saving..." : editingName ? "Save" : "Add"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {pendingSaveSync && (
        <div className="modal-backdrop" onClick={() => setPendingSaveSync(null)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Sync Affected UFW Rules?</h3>
              <button
                type="button"
                className="modal-close"
                onClick={() => setPendingSaveSync(null)}
                aria-label="Close"
              >
                ×
              </button>
            </div>
            <p style={{ margin: "0 0 8px", color: "var(--text-main)" }}>
              Alias <strong>{pendingSaveSync.name}</strong> is referenced by{" "}
              <strong>{pendingSaveSync.affectedRules.length}</strong> UFW rule(s):
            </p>
            <ul
              style={{
                margin: "0 0 12px 18px",
                padding: 0,
                maxHeight: "160px",
                overflowY: "auto",
                fontSize: "0.88em",
              }}
            >
              {pendingSaveSync.affectedRules.map((r: any) => (
                <li key={r.id}>
                  <code>
                    [{r.id}] {r.action} {r.to} ← {r.from}
                  </code>
                </li>
              ))}
            </ul>
            <div className="modal-actions">
              <button
                type="button"
                className="btn-slate"
                disabled={submitting}
                onClick={() => setPendingSaveSync(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="btn-slate"
                disabled={submitting}
                onClick={() =>
                  executeSave(
                    pendingSaveSync.name,
                    pendingSaveSync.name,
                    pendingSaveSync.description,
                    pendingSaveSync.entries,
                    false
                  )
                }
              >
                Save Only
              </button>
              <button
                type="button"
                className="btn-primary"
                disabled={submitting}
                onClick={() =>
                  executeSave(
                    pendingSaveSync.name,
                    pendingSaveSync.name,
                    pendingSaveSync.description,
                    pendingSaveSync.entries,
                    true
                  )
                }
              >
                Save &amp; Sync Rules
              </button>
            </div>
          </div>
        </div>
      )}

      {confirmDelete && (
        <div className="modal-backdrop" onClick={() => setConfirmDelete(null)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Confirm Delete Alias</h3>
              <button
                type="button"
                className="modal-close"
                onClick={() => setConfirmDelete(null)}
                aria-label="Close"
              >
                ×
              </button>
            </div>
            <p style={{ margin: "0 0 12px", color: "var(--text-main)" }}>
              Delete alias <strong>{confirmDelete.name}</strong>? Existing UFW rules will remain in
              place, and their alias tag will be converted to plain text (
              <code>{confirmDelete.name}</code>) in the comment.
            </p>
            <div className="modal-actions">
              <button type="button" className="btn-slate" onClick={() => setConfirmDelete(null)}>
                Cancel
              </button>
              <button
                type="button"
                className="btn-warning"
                onClick={() => {
                  apiAction(
                    `/api/aliases/${encodeURIComponent(confirmDelete.name)}`,
                    "DELETE",
                    undefined,
                    rulesHash ? { "If-Match": rulesHash } : undefined
                  );
                  setConfirmDelete(null);
                }}
              >
                Delete
              </button>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}

export default AliasesPanel;
