import { useState } from "react";
import RulesTable from "./RulesTable";
import RuleModal, { type RuleFormData } from "./RuleModal";
import type { AliasItem } from "./AliasesPanel";

interface DashboardProps {
  status: any;
  diagnostics: any;
  rules: any[];
  disabledRules?: any[];
  rulesHash?: string;
  authHeaders?: Record<string, string>;
  defaults?: any;
  apps?: string[];
  interfaces?: string[];
  aliases?: AliasItem[];
  isSuperadmin?: boolean;
  pollingPaused?: boolean;
  apiAction: (url: string, method: string, body?: any, extraHeaders?: Record<string, string>) => void;
  onRefresh?: () => void;
}

function looksLikeIpOrCidr(token: string): boolean {
  // IPv4 / IPv4 CIDR or IPv6 / IPv6 CIDR (contains colon + hex/cidr, not pure digits:digits port range)
  if (/^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(token)) return true;
  if (token.includes(":") && !/^\d+:\d+$/.test(token) && /^[0-9a-fA-F:]+(\/\d{1,3})?$/.test(token)) {
    return true;
  }
  return false;
}

function parseEndpoint(
  raw: string,
  allowApp: boolean
): { ip: string; port: string; proto: string; app: string } {
  const cleaned = String(raw || "")
    .replace(/\s*\(v6\)\s*$/i, "")
    .replace(/\s*\(out\)\s*$/i, "")
    .trim();
  if (!cleaned || cleaned.toLowerCase() === "anywhere") {
    return { ip: "", port: "", proto: "", app: "" };
  }

  let ip = "";
  let rest = cleaned;
  const firstTok = cleaned.split(/\s+/, 1)[0];
  if (firstTok && looksLikeIpOrCidr(firstTok)) {
    ip = firstTok;
    rest = cleaned.slice(firstTok.length).trim();
  }

  let port = "";
  let proto = "";
  let app = "";
  if (rest && rest.toLowerCase() !== "anywhere") {
    if (/^[0-9,:]+(\/(tcp|udp))?$/i.test(rest)) {
      if (rest.includes("/")) {
        const [p, pr] = rest.split("/", 2);
        port = p.trim();
        proto = pr.trim().toLowerCase();
      } else {
        port = rest;
      }
    } else if (allowApp) {
      app = rest;
    }
  }
  return { ip, port, proto, app };
}

function parseRuleToForm(rule: any): RuleFormData {
  const actionUpper = String(rule.action || "").toUpperCase();
  let action = "allow";
  if (actionUpper.includes("DENY")) action = "deny";
  else if (actionUpper.includes("REJECT")) action = "reject";
  else if (actionUpper.includes("LIMIT")) action = "limit";
  let direction = "in";
  if (actionUpper.includes("FWD")) direction = "route";
  else if (actionUpper.includes("OUT")) direction = "out";

  const fromParsed = parseEndpoint(rule.from, false);
  const toParsed = parseEndpoint(rule.to, true);
  const proto = toParsed.proto || fromParsed.proto;
  const commentText = String(rule.comment || "");
  const srcTagMatch = /\[src-alias:([A-Za-z0-9_-]{1,32})\]/.exec(commentText);
  const dstTagMatch = /\[dst-alias:([A-Za-z0-9_-]{1,32})\]/.exec(commentText);
  const legacyTagMatch = /\[alias:([A-Za-z0-9_-]{1,32})\]/.exec(commentText);

  let srcAlias = srcTagMatch ? srcTagMatch[1] : "";
  let dstAlias = dstTagMatch ? dstTagMatch[1] : "";
  if (!srcAlias && !dstAlias && legacyTagMatch) {
    if (direction === "out" && !fromParsed.ip && toParsed.ip) {
      dstAlias = legacyTagMatch[1];
    } else {
      srcAlias = legacyTagMatch[1];
    }
  }

  return {
    action,
    port: toParsed.port,
    proto,
    ip: direction === "out" ? toParsed.ip : fromParsed.ip,
    src_ip: srcAlias ? "" : fromParsed.ip,
    src_port: fromParsed.port,
    dst_ip: dstAlias ? "" : toParsed.ip,
    src_alias: srcAlias,
    dst_alias: dstAlias,
    interface: rule.interface || "",
    in_interface:
      rule.in_interface || (direction === "in" ? rule.interface || "" : ""),
    out_interface:
      rule.out_interface || (direction === "out" ? rule.interface || "" : ""),
    comment: rule.comment || "",
    app: toParsed.app,
    direction,
    log_mode: rule.log_mode || "",
  };
}

function Dashboard({
  status,
  diagnostics,
  rules,
  disabledRules = [],
  rulesHash = "",
  authHeaders,
  defaults,
  apps = [],
  interfaces = [],
  aliases = [],
  isSuperadmin = false,
  pollingPaused = false,
  apiAction,
  onRefresh,
}: DashboardProps) {
  const [modalOpen, setModalOpen] = useState(false);
  const [modalMode, setModalMode] = useState<"add" | "edit">("add");
  const [editingRuleId, setEditingRuleId] = useState<string | null>(null);
  const [editStartHash, setEditStartHash] = useState<string>("");
  const [modalInitialData, setModalInitialData] = useState<RuleFormData | undefined>(undefined);

  const openAddModal = () => {
    setModalMode("add");
    setEditingRuleId(null);
    setEditStartHash("");
    setModalInitialData(undefined);
    setModalOpen(true);
  };

  const openEditModal = (rule: any) => {
    setModalMode("edit");
    setEditingRuleId(String(rule.id));
    setEditStartHash(rulesHash);
    setModalInitialData(parseRuleToForm(rule));
    setModalOpen(true);
  };

  const handleModalSubmit = (data: RuleFormData) => {
    if (modalMode === "add") {
      apiAction("/api/rule", "POST", data);
    } else if (editingRuleId) {
      apiAction(
        `/api/rule/${editingRuleId}`,
        "PUT",
        data,
        editStartHash ? { "If-Match": editStartHash } : undefined
      );
    }
    setModalOpen(false);
  };

  const handleDownloadRules = (selectedOnlyRules?: any[]) => {
    const source = Array.isArray(selectedOnlyRules) ? selectedOnlyRules : rules;
    const exported = source.map((r: any) => parseRuleToForm(r));
    const payload = Array.isArray(selectedOnlyRules)
      ? { rules: exported }
      : { rules: exported, disabled_rules: disabledRules };
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = Array.isArray(selectedOnlyRules) ? "ufw-rules-selected.json" : "ufw-rules.json";
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="main-pane main-pane-full">
      <RulesTable
        rules={rules}
        disabledRules={disabledRules}
        rulesHash={rulesHash}
        authHeaders={authHeaders}
        status={status}
        defaults={defaults}
        diagnostics={diagnostics}
        isSuperadmin={isSuperadmin}
        pollingPaused={pollingPaused}
        apiAction={apiAction}
        onRefresh={onRefresh}
        onEdit={openEditModal}
        onAddRule={openAddModal}
        onDownloadRules={handleDownloadRules}
      />

      <RuleModal
        isOpen={modalOpen}
        mode={modalMode}
        initialData={modalInitialData}
        apps={apps}
        interfaces={interfaces}
        aliases={aliases}
        onClose={() => setModalOpen(false)}
        onSubmit={handleModalSubmit}
      />
    </div>
  );
}

export default Dashboard;
