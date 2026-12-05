import { useCallback, useEffect, useState } from "react";
import { formatDateTime } from "../utils/format";
import { useToast } from "./Toast";

interface RawPreset {
  id: string;
  label: string;
  command: string;
}

interface RawUfwPanelProps {
  token: string;
  apiJson: (url: string, method: string, body?: any) => Promise<{ ok: boolean; error?: string; data?: any }>;
}

const DEFAULT_PRESETS: RawPreset[] = [
  { id: "status_verbose", label: "status verbose", command: "ufw status verbose" },
  { id: "status_numbered", label: "status numbered", command: "ufw status numbered" },
  { id: "show_raw", label: "show raw", command: "ufw show raw" },
  { id: "show_added", label: "show added", command: "ufw show added" },
  { id: "show_listening", label: "show listening", command: "ufw show listening" },
  { id: "show_builtins", label: "show builtins", command: "ufw show builtins" },
  { id: "show_before_rules", label: "show before-rules", command: "ufw show before-rules" },
  { id: "show_user_rules", label: "show user-rules", command: "ufw show user-rules" },
  { id: "show_after_rules", label: "show after-rules", command: "ufw show after-rules" },
  { id: "show_logging_rules", label: "show logging-rules", command: "ufw show logging-rules" },
  { id: "app_list", label: "app list", command: "ufw app list" },
  { id: "version", label: "--version", command: "ufw --version" },
];

export default function RawUfwPanel({ token, apiJson }: RawUfwPanelProps) {
  const { showToast } = useToast();
  const [presets, setPresets] = useState<RawPreset[]>(DEFAULT_PRESETS);
  const [selectedPreset, setSelectedPreset] = useState<string>("status_verbose");
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<{
    command: string;
    output: string;
    executed_at: string;
    duration_ms: number;
  } | null>(null);

  const runPreset = useCallback(
    async (presetId: string) => {
      setSelectedPreset(presetId);
      setRunning(true);
      try {
        const res = await apiJson("/api/ufw/raw", "POST", { preset: presetId });
        if (!res.ok) {
          showToast(res.error || "Failed to execute raw UFW command", "error");
          return;
        }
        if (res.data) {
          setResult({
            command: res.data.command || `ufw ${presetId}`,
            output: res.data.output || "(no output)",
            executed_at: res.data.executed_at || "",
            duration_ms: Number(res.data.duration_ms || 0),
          });
        }
      } finally {
        setRunning(false);
      }
    },
    [apiJson, showToast]
  );

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const res = await fetch("/api/ufw/raw-presets", {
          headers: token ? { Authorization: `Bearer ${token}` } : {},
        });
        if (res.ok && active) {
          const data = await res.json();
          if (Array.isArray(data?.presets) && data.presets.length > 0) {
            setPresets(data.presets);
          }
        }
      } catch {
        // Fallback to DEFAULT_PRESETS
      }
    })();
    runPreset("status_verbose");
    return () => {
      active = false;
    };
  }, [token]);

  const handleCopy = async () => {
    if (!result?.output) return;
    try {
      await navigator.clipboard.writeText(`$ ${result.command}\n${result.output}`);
      showToast("Output copied to clipboard", "success");
    } catch {
      showToast("Could not copy to clipboard", "error");
    }
  };

  return (
    <section className="glass-card wide-pane" style={{ marginTop: 0 }}>
      <div className="ufw-status-row" style={{ marginBottom: "12px", gap: "12px", flexWrap: "wrap" }}>
        <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
          <h2 style={{ margin: 0 }}>Raw UFW</h2>
          <span className="badge-muted">Read-only</span>
        </div>

        <div className="ufw-status-actions" style={{ flexWrap: "wrap" }}>
          <button
            type="button"
            className="btn-primary"
            disabled={running}
            onClick={() => runPreset(selectedPreset)}
          >
            {running ? "Running..." : "Run"}
          </button>
          <button
            type="button"
            className="btn-slate"
            disabled={!result?.output}
            onClick={handleCopy}
          >
            Copy
          </button>
          <button
            type="button"
            className="btn-slate"
            disabled={!result}
            onClick={() => setResult(null)}
          >
            Clear
          </button>
        </div>
      </div>

      <div style={{ display: "flex", flexWrap: "wrap", gap: "6px" }}>
        {presets.map((p) => (
          <button
            key={p.id}
            type="button"
            className={selectedPreset === p.id ? "btn-mini-primary" : "btn-mini-slate"}
            disabled={running}
            onClick={() => runPreset(p.id)}
            title={p.command}
          >
            {p.label}
          </button>
        ))}
      </div>

      <div className="raw-terminal" role="region" aria-label="Raw UFW terminal output">
        {result ? (
          <>
            <div className="raw-terminal-prompt">$ {result.command}</div>
            <div className="raw-terminal-meta">
              Executed: {formatDateTime(result.executed_at)} ({result.duration_ms} ms) — exit 0
            </div>
            <pre className="raw-terminal-pre">{result.output}</pre>
          </>
        ) : (
          <div className="raw-terminal-meta" style={{ marginBottom: 0 }}>
            {running ? "Running command..." : "Select a read-only UFW command above to inspect output."}
          </div>
        )}
      </div>
    </section>
  );
}
