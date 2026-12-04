export interface LockoutRuleLike {
  id?: string | number;
  to?: string;
  action?: string;
  from?: string;
}

export interface LockoutDefaultsLike {
  incoming?: string;
  outgoing?: string;
  routed?: string;
}

export function getCurrentUiPort(): number | null {
  if (typeof window === "undefined") return null;
  const rawPort = window.location?.port;
  if (rawPort) {
    const parsed = Number(rawPort);
    return Number.isInteger(parsed) && parsed > 0 && parsed <= 65535 ? parsed : null;
  }
  if (window.location?.protocol === "https:") return 443;
  if (window.location?.protocol === "http:") return 80;
  return null;
}

function isIncomingAllowRule(rule: LockoutRuleLike): boolean {
  const action = String(rule.action || "").trim().toUpperCase();
  if (!action) return false;
  if (action.includes("OUT") || action.includes("FWD")) return false;
  return action.startsWith("ALLOW") || action.startsWith("LIMIT");
}

function toTargetCoversPort(toValue: string, targetPort: number, appAliases: string[] = []): boolean {
  const cleaned = String(toValue || "").trim();
  if (!cleaned) return false;

  const lower = cleaned.toLowerCase();
  if (lower === "anywhere" || lower === "any") return true;

  for (const alias of appAliases) {
    if (lower === alias.toLowerCase() || lower.startsWith(`${alias.toLowerCase()} `)) {
      return true;
    }
  }

  // Strip trailing protocol like "/tcp", "/udp", or "(v6)"
  const withoutV6 = cleaned.replace(/\s*\(v6\)\s*$/i, "").trim();
  const portPart = withoutV6.split("/")[0].trim();

  // If `to` starts with an IP/CIDR + space + port, inspect the last token
  const tokens = portPart.split(/\s+/);
  const candidate = tokens[tokens.length - 1];

  for (const segment of candidate.split(",")) {
    const part = segment.trim();
    if (!part) continue;
    if (/^\d+$/.test(part) && Number(part) === targetPort) {
      return true;
    }
    const rangeMatch = /^(\d+):(\d+)$/.exec(part);
    if (rangeMatch) {
      const start = Number(rangeMatch[1]);
      const end = Number(rangeMatch[2]);
      if (targetPort >= start && targetPort <= end) {
        return true;
      }
    }
  }

  return false;
}

export function hasAllowRuleForPort(
  rules: LockoutRuleLike[],
  targetPort: number,
  appAliases: string[] = []
): boolean {
  return rules.some(
    (rule) => isIncomingAllowRule(rule) && toTargetCoversPort(rule.to || "", targetPort, appAliases)
  );
}

function isRestrictiveIncomingDefault(defaults?: LockoutDefaultsLike): boolean {
  const incoming = String(defaults?.incoming || "deny").trim().toLowerCase();
  return incoming === "deny" || incoming === "reject" || incoming === "unknown" || incoming === "";
}

export function getMissingAccessWarnings(
  rules: LockoutRuleLike[],
  uiPort: number | null
): string[] {
  const warnings: string[] = [];
  if (!hasAllowRuleForPort(rules, 22, ["OpenSSH", "SSH"])) {
    warnings.push("No incoming ALLOW rule matches SSH (port 22 / OpenSSH).");
  }
  if (uiPort && uiPort !== 22 && !hasAllowRuleForPort(rules, uiPort)) {
    warnings.push(`No incoming ALLOW rule matches the current Web UI port (${uiPort}).`);
  }
  return warnings;
}

export function getEnableLockoutWarnings(
  rules: LockoutRuleLike[],
  defaults?: LockoutDefaultsLike,
  uiPort: number | null = getCurrentUiPort()
): string[] {
  if (!isRestrictiveIncomingDefault(defaults)) return [];
  return getMissingAccessWarnings(rules, uiPort);
}

export function getDefaultPolicyLockoutWarnings(
  direction: string,
  policy: string,
  rules: LockoutRuleLike[],
  uiPort: number | null = getCurrentUiPort()
): string[] {
  const dir = direction.trim().toLowerCase();
  const pol = policy.trim().toLowerCase();
  if (dir !== "incoming" || (pol !== "deny" && pol !== "reject")) return [];
  return getMissingAccessWarnings(rules, uiPort);
}

export function getDeleteRuleLockoutWarnings(
  targetRule: LockoutRuleLike,
  allRules: LockoutRuleLike[],
  isRunning: boolean,
  defaults?: LockoutDefaultsLike,
  uiPort: number | null = getCurrentUiPort()
): string[] {
  if (!isRunning || !isRestrictiveIncomingDefault(defaults)) return [];
  if (!isIncomingAllowRule(targetRule)) return [];

  const remaining = allRules.filter((r) => String(r.id) !== String(targetRule.id));
  const warnings: string[] = [];

  if (
    toTargetCoversPort(targetRule.to || "", 22, ["OpenSSH", "SSH"]) &&
    !hasAllowRuleForPort(remaining, 22, ["OpenSSH", "SSH"])
  ) {
    warnings.push("Deleting this rule removes the last incoming ALLOW rule for SSH (port 22).");
  }
  if (
    uiPort &&
    uiPort !== 22 &&
    toTargetCoversPort(targetRule.to || "", uiPort) &&
    !hasAllowRuleForPort(remaining, uiPort)
  ) {
    warnings.push(
      `Deleting this rule removes the last incoming ALLOW rule for the current Web UI port (${uiPort}).`
    );
  }
  return warnings;
}

export function getBulkRemoveLockoutWarnings(
  targetIds: Set<string>,
  allRules: LockoutRuleLike[],
  isRunning: boolean,
  defaults?: LockoutDefaultsLike,
  uiPort: number | null = getCurrentUiPort()
): string[] {
  if (!isRunning || !isRestrictiveIncomingDefault(defaults) || targetIds.size === 0) return [];

  const removedIncomingAllows = allRules.filter(
    (r) => targetIds.has(String(r.id)) && isIncomingAllowRule(r)
  );
  if (removedIncomingAllows.length === 0) return [];

  const remaining = allRules.filter((r) => !targetIds.has(String(r.id)));
  const warnings: string[] = [];

  if (
    removedIncomingAllows.some((r) => toTargetCoversPort(r.to || "", 22, ["OpenSSH", "SSH"])) &&
    !hasAllowRuleForPort(remaining, 22, ["OpenSSH", "SSH"])
  ) {
    warnings.push("This action removes the last incoming ALLOW rule for SSH (port 22).");
  }
  if (
    uiPort &&
    uiPort !== 22 &&
    removedIncomingAllows.some((r) => toTargetCoversPort(r.to || "", uiPort)) &&
    !hasAllowRuleForPort(remaining, uiPort)
  ) {
    warnings.push(
      `This action removes the last incoming ALLOW rule for the current Web UI port (${uiPort}).`
    );
  }
  return warnings;
}
