import { useMemo, useState } from "react"

export interface BlocklistPreset {
    id: string
    label: string
    url: string
    description: string
}

export interface BlocklistFeed {
    id: string
    name: string
    preset: string
    url: string
    country_code?: string
    refresh_hours: number
    protect_lan: boolean
    enabled: boolean
    last_synced?: string | null
    last_synced_at?: string | null
    entry_count: number
    v4_count?: number
    v6_count?: number
    last_error?: string | null
}

export interface BlocklistRule {
    id: string
    feed_id: string
    feed_name: string
    entry_count: number
    direction: "in" | "out" | "route"
    action: "drop" | "reject"
    interface?: string
    log_mode?: string
    schedule_id?: string | null
    schedule_name?: string | null
    schedule_enabled?: boolean
    in_window?: boolean
    effective_active?: boolean
    enabled: boolean
    comment?: string
}

interface BlocklistsPanelProps {
    feeds: BlocklistFeed[]
    rules: BlocklistRule[]
    presets: BlocklistPreset[]
    token: string
    onRefresh: () => void
    onNotify: (msg: string, type?: "success" | "error") => void
    readOnly?: boolean
}

const REFRESH_OPTIONS = [
    { value: 0, label: "Manual only" },
    { value: 6, label: "Every 6 hours" },
    { value: 24, label: "Every 24 hours" },
]

export default function BlocklistsPanel({
    feeds,
    rules,
    presets,
    token,
    onRefresh,
    onNotify,
    readOnly = false,
}: BlocklistsPanelProps) {
    const [filter, setFilter] = useState("")
    const [showModal, setShowModal] = useState(false)
    const [editingFeed, setEditingFeed] = useState<BlocklistFeed | null>(null)
    const [name, setName] = useState("")
    const [preset, setPreset] = useState("spamhaus_drop")
    const [url, setUrl] = useState("")
    const [countryCode, setCountryCode] = useState("cn")
    const [refreshHours, setRefreshHours] = useState(24)
    const [protectLan, setProtectLan] = useState(true)
    const [enabled, setEnabled] = useState(true)
    const [syncNow, setSyncNow] = useState(true)
    const [formError, setFormError] = useState<string | null>(null)
    const [saving, setSaving] = useState(false)
    const [syncingId, setSyncingId] = useState<string | null>(null)
    const [confirmDelete, setConfirmDelete] = useState<BlocklistFeed | null>(null)
    const [deleting, setDeleting] = useState(false)

    const authHeaders: Record<string, string> = {
        "Content-Type": "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
    }

    const needle = filter.trim().toLowerCase()
    const filteredFeeds = useMemo(() => {
        if (!needle) return feeds
        return feeds.filter((f) =>
            [f.name, f.preset, f.url, f.country_code || ""]
                .join(" ")
                .toLowerCase()
                .includes(needle)
        )
    }, [feeds, needle])

    const openAdd = () => {
        setEditingFeed(null)
        setName("")
        setPreset(presets[0]?.id || "spamhaus_drop")
        setUrl("")
        setCountryCode("cn")
        setRefreshHours(24)
        setProtectLan(true)
        setEnabled(true)
        setSyncNow(true)
        setFormError(null)
        setShowModal(true)
    }

    const openEdit = (feed: BlocklistFeed) => {
        setEditingFeed(feed)
        setName(feed.name)
        setPreset(feed.preset || "custom")
        setUrl(feed.url || "")
        setCountryCode(feed.country_code || "cn")
        setRefreshHours(feed.refresh_hours ?? 24)
        setProtectLan(feed.protect_lan !== false)
        setEnabled(feed.enabled !== false)
        setSyncNow(false)
        setFormError(null)
        setShowModal(true)
    }

    const handleSave = async (e: React.FormEvent) => {
        e.preventDefault()
        if (!name.trim()) {
            setFormError("Feed name is required.")
            return
        }
        setSaving(true)
        setFormError(null)
        try {
            const endpoint = editingFeed
                ? `/api/blocklists/feeds/${encodeURIComponent(editingFeed.id)}`
                : "/api/blocklists/feeds"
            const method = editingFeed ? "PUT" : "POST"
            const res = await fetch(endpoint, {
                method,
                headers: authHeaders,
                body: JSON.stringify({
                    name: name.trim(),
                    preset,
                    url: preset === "custom" ? url.trim() : "",
                    country_code: preset === "geoip_country" ? countryCode.trim().toLowerCase() : "",
                    refresh_hours: refreshHours,
                    protect_lan: protectLan,
                    enabled,
                    sync_now: syncNow,
                }),
            })
            const data = await res.json().catch(() => ({}))
            if (!res.ok) throw new Error(data.detail || "Failed to save blocklist feed")
            onNotify(editingFeed ? "Blocklist feed updated" : "Blocklist feed created", "success")
            setShowModal(false)
            onRefresh()
        } catch (err: any) {
            setFormError(err.message || "Error saving blocklist feed")
        } finally {
            setSaving(false)
        }
    }

    const handleSync = async (feed: BlocklistFeed) => {
        setSyncingId(feed.id)
        try {
            const res = await fetch(`/api/blocklists/feeds/${encodeURIComponent(feed.id)}/sync`, {
                method: "POST",
                headers: authHeaders,
            })
            const data = await res.json().catch(() => ({}))
            if (!res.ok) throw new Error(data.detail || "Sync failed")
            onNotify(`Synced ${feed.name}: ${data.feed?.entry_count ?? data.entry_count ?? 0} entries`, "success")
            onRefresh()
        } catch (err: any) {
            onNotify(err.message || "Failed to sync feed", "error")
        } finally {
            setSyncingId(null)
        }
    }

    const handleDelete = async () => {
        if (!confirmDelete) return
        setDeleting(true)
        try {
            const res = await fetch(`/api/blocklists/feeds/${encodeURIComponent(confirmDelete.id)}`, {
                method: "DELETE",
                headers: authHeaders,
            })
            const data = await res.json().catch(() => ({}))
            if (!res.ok) throw new Error(data.detail || "Failed to delete feed")
            onNotify(`Deleted blocklist feed ${confirmDelete.name}`, "success")
            setConfirmDelete(null)
            onRefresh()
        } catch (err: any) {
            onNotify(err.message || "Failed to delete feed", "error")
        } finally {
            setDeleting(false)
        }
    }

    const selectedPresetObj = presets.find((p) => p.id === preset)
    const rulesForFeed = (feedId: string) => rules.filter((r) => r.feed_id === feedId)

    return (
        <section className="glass-card wide-pane" style={{ marginTop: 0 }}>
            <div className="ufw-status-row" style={{ marginBottom: "12px", gap: "12px", flexWrap: "wrap" }}>
                <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
                    <h2 style={{ margin: 0 }}>Curated Blocklists</h2>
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
                        placeholder="Filter feeds..."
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

            <p style={{ margin: "0 0 14px", fontSize: "0.9rem", color: "var(--text-muted)" }}>
                Manage IP/CIDR threat intelligence feeds backed by kernel <code>ipset</code> tables. Attach feeds to Blocklist Rules on the <strong>Rules</strong> view.
            </p>

            <div className="table-container">
                <table className="log-table">
                    <thead>
                        <tr>
                            <th>Feed</th>
                            <th>Source / Preset</th>
                            <th>Entries</th>
                            <th>Refresh</th>
                            <th>Last Synced</th>
                            <th>Protection</th>
                            <th>Rules</th>
                            <th>Manage</th>
                        </tr>
                    </thead>
                    <tbody>
                        {filteredFeeds.map((feed) => {
                            const attachedCount = rulesForFeed(feed.id).length
                            const presetMeta = presets.find((p) => p.id === feed.preset)
                            const syncedAt = feed.last_synced_at || feed.last_synced
                            return (
                                <tr key={feed.id}>
                                    <td>
                                        <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                                            <code>{feed.name}</code>
                                            {!feed.enabled && (
                                                <span className="badge" style={{ background: "rgba(148,163,184,0.2)", color: "var(--text-muted)" }}>
                                                    Paused
                                                </span>
                                            )}
                                        </div>
                                        {feed.last_error && (
                                            <div style={{ color: "#f87171", fontSize: "0.78rem", marginTop: "4px" }} title={feed.last_error}>
                                                ⚠ {feed.last_error}
                                            </div>
                                        )}
                                    </td>
                                    <td>
                                        <div>
                                            <strong>
                                                {presetMeta ? presetMeta.label : feed.preset === "custom" ? "Custom URL" : feed.preset}
                                                {feed.preset === "geoip_country" && feed.country_code ? ` (${feed.country_code.toUpperCase()})` : ""}
                                            </strong>
                                        </div>
                                        <div style={{ fontSize: "0.78rem", color: "var(--text-muted)", maxWidth: "260px", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={feed.url}>
                                            {feed.url}
                                        </div>
                                    </td>
                                    <td className="mono">{(feed.entry_count ?? 0).toLocaleString()}</td>
                                    <td>{feed.refresh_hours === 0 ? "Manual" : `Every ${feed.refresh_hours}h`}</td>
                                    <td style={{ fontSize: "0.82rem", color: "var(--text-muted)" }}>
                                        {syncedAt ? new Date(syncedAt).toLocaleString() : "Never"}
                                    </td>
                                    <td>
                                        {feed.protect_lan !== false ? (
                                            <span className="badge" style={{ background: "rgba(16,185,129,0.18)", color: "#34d399" }}>
                                                LAN Safe
                                            </span>
                                        ) : (
                                            <span className="badge" style={{ background: "rgba(245,158,11,0.18)", color: "#fbbf24" }}>
                                                Raw List
                                            </span>
                                        )}
                                    </td>
                                    <td className="mono">{attachedCount}</td>
                                    <td className="rule-actions">
                                        {!readOnly ? (
                                            <>
                                                <button
                                                    type="button"
                                                    className="btn-primary"
                                                    style={{ height: "auto", padding: "5px 12px", fontSize: "0.8em", borderRadius: "5px", border: "1px solid transparent" }}
                                                    disabled={syncingId === feed.id}
                                                    onClick={() => handleSync(feed)}
                                                >
                                                    {syncingId === feed.id ? "Syncing..." : "Sync"}
                                                </button>
                                                <button
                                                    type="button"
                                                    className="btn-mini-edit"
                                                    onClick={() => openEdit(feed)}
                                                >
                                                    Edit
                                                </button>
                                                <button
                                                    type="button"
                                                    className="btn-mini-ban"
                                                    onClick={() => setConfirmDelete(feed)}
                                                >
                                                    Delete
                                                </button>
                                            </>
                                        ) : (
                                            <span style={{ color: "var(--text-muted)", fontSize: "0.8rem" }}>Read-only</span>
                                        )}
                                    </td>
                                </tr>
                            )
                        })}
                        {filteredFeeds.length === 0 && (
                            <tr>
                                <td colSpan={8} className="empty">
                                    No blocklist feeds configured yet. Add a curated threat feed or custom IP/CIDR URL.
                                </td>
                            </tr>
                        )}
                    </tbody>
                </table>
            </div>

            {showModal && (
                <div className="modal-backdrop" onClick={() => setShowModal(false)}>
                    <div className="modal-card" onClick={(e) => e.stopPropagation()}>
                        <div className="modal-header">
                            <h3>{editingFeed ? `Edit Feed: ${editingFeed.name}` : "Add Blocklist Feed"}</h3>
                            <button
                                type="button"
                                className="modal-close"
                                onClick={() => setShowModal(false)}
                                aria-label="Close"
                            >
                                ×
                            </button>
                        </div>
                        <form className="add-form-col" style={{ gap: "10px" }} onSubmit={handleSave}>
                            <div className="add-form-col">
                                <label>Feed Name</label>
                                <input
                                    type="text"
                                    value={name}
                                    onChange={(e) => setName(e.target.value)}
                                    placeholder="e.g. spamhaus-drop"
                                    required
                                />
                            </div>
                            <div className="add-form-col">
                                <label>Source / Preset</label>
                                <select value={preset} onChange={(e) => setPreset(e.target.value)}>
                                    {presets.map((p) => (
                                        <option key={p.id} value={p.id}>
                                            {p.label}
                                        </option>
                                    ))}
                                    <option value="custom">Custom IP/CIDR URL</option>
                                </select>
                                {selectedPresetObj?.description && (
                                    <span style={{ fontSize: "0.8rem", color: "var(--text-muted)", marginTop: "4px" }}>
                                        {selectedPresetObj.description}
                                    </span>
                                )}
                            </div>
                            {preset === "geoip_country" && (
                                <div className="add-form-col">
                                    <label>2-Letter Country Code (ISO 3166-1)</label>
                                    <input
                                        type="text"
                                        maxLength={2}
                                        value={countryCode}
                                        onChange={(e) => setCountryCode(e.target.value)}
                                        placeholder="cn"
                                    />
                                </div>
                            )}
                            {preset === "custom" && (
                                <div className="add-form-col">
                                    <label>Feed URL (HTTP/HTTPS)</label>
                                    <input
                                        type="url"
                                        value={url}
                                        onChange={(e) => setUrl(e.target.value)}
                                        placeholder="https://example.com/blocklist.txt"
                                        required
                                    />
                                </div>
                            )}
                            <div className="add-form-col">
                                <label>Auto-Refresh</label>
                                <select
                                    value={refreshHours}
                                    onChange={(e) => setRefreshHours(Number(e.target.value))}
                                >
                                    {REFRESH_OPTIONS.map((opt) => (
                                        <option key={opt.value} value={opt.value}>
                                            {opt.label}
                                        </option>
                                    ))}
                                </select>
                            </div>
                            <div style={{ display: "flex", flexDirection: "column", gap: "8px", marginTop: "6px" }}>
                                <label style={{ display: "flex", alignItems: "center", gap: "8px", cursor: "pointer" }}>
                                    <input
                                        type="checkbox"
                                        checked={protectLan}
                                        onChange={(e) => setProtectLan(e.target.checked)}
                                        style={{ width: "auto" }}
                                    />
                                    <span>Protect LAN / Loopback (strip RFC1918 &amp; loopback ranges)</span>
                                </label>
                                <label style={{ display: "flex", alignItems: "center", gap: "8px", cursor: "pointer" }}>
                                    <input
                                        type="checkbox"
                                        checked={enabled}
                                        onChange={(e) => setEnabled(e.target.checked)}
                                        style={{ width: "auto" }}
                                    />
                                    <span>Feed Enabled</span>
                                </label>
                                <label style={{ display: "flex", alignItems: "center", gap: "8px", cursor: "pointer" }}>
                                    <input
                                        type="checkbox"
                                        checked={syncNow}
                                        onChange={(e) => setSyncNow(e.target.checked)}
                                        style={{ width: "auto" }}
                                    />
                                    <span>Sync immediately after saving</span>
                                </label>
                            </div>
                            {formError && (
                                <p className="auth-error" role="alert">
                                    {formError}
                                </p>
                            )}
                            <div className="modal-actions">
                                <button type="button" className="btn-slate" onClick={() => setShowModal(false)}>
                                    Cancel
                                </button>
                                <button type="submit" className="btn-primary" disabled={saving}>
                                    {saving ? "Saving..." : editingFeed ? "Save" : "Add"}
                                </button>
                            </div>
                        </form>
                    </div>
                </div>
            )}

            {confirmDelete && (
                <div className="modal-backdrop" onClick={() => setConfirmDelete(null)}>
                    <div className="modal-card" style={{ maxWidth: "440px" }} onClick={(e) => e.stopPropagation()}>
                        <div className="modal-header">
                            <h3>Delete Blocklist Feed?</h3>
                            <button
                                type="button"
                                className="modal-close"
                                onClick={() => setConfirmDelete(null)}
                                aria-label="Close"
                            >
                                ×
                            </button>
                        </div>
                        <p style={{ fontSize: "0.9rem", color: "var(--text-muted)" }}>
                            Are you sure you want to delete feed <strong>{confirmDelete.name}</strong>?
                            {rulesForFeed(confirmDelete.id).length > 0 && (
                                <span style={{ display: "block", marginTop: "8px", color: "#fbbf24" }}>
                                    This will also remove {rulesForFeed(confirmDelete.id).length} attached blocklist rule(s) and tear down their ipset tables.
                                </span>
                            )}
                        </p>
                        <div className="modal-actions">
                            <button type="button" className="btn-slate" onClick={() => setConfirmDelete(null)}>
                                Cancel
                            </button>
                            <button
                                type="button"
                                className="btn-mini-ban"
                                onClick={handleDelete}
                                disabled={deleting}
                            >
                                {deleting ? "Deleting..." : "Delete Feed"}
                            </button>
                        </div>
                    </div>
                </div>
            )}
        </section>
    )
}
