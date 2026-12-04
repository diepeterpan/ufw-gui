import { describe, expect, it } from "vitest";
import {
  getBulkRemoveLockoutWarnings,
  getDefaultPolicyLockoutWarnings,
  getDeleteRuleLockoutWarnings,
  getEnableLockoutWarnings,
  hasAllowRuleForPort,
} from "./lockoutGuard";

describe("lockoutGuard", () => {
  it("recognizes port, range, comma-separated, and OpenSSH app rules", () => {
    expect(hasAllowRuleForPort([{ action: "ALLOW IN", to: "22/tcp" }], 22, ["OpenSSH"])).toBe(true);
    expect(hasAllowRuleForPort([{ action: "ALLOW IN", to: "OpenSSH" }], 22, ["OpenSSH"])).toBe(true);
    expect(hasAllowRuleForPort([{ action: "ALLOW IN", to: "80,443/tcp" }], 443)).toBe(true);
    expect(hasAllowRuleForPort([{ action: "ALLOW IN", to: "8000:8090/tcp" }], 8080)).toBe(true);
    expect(hasAllowRuleForPort([{ action: "ALLOW OUT", to: "22/tcp" }], 22)).toBe(false);
    expect(hasAllowRuleForPort([{ action: "DENY IN", to: "22/tcp" }], 22)).toBe(false);
  });

  it("warns when enabling UFW with restrictive default and missing SSH/UI rules", () => {
    const warnings = getEnableLockoutWarnings(
      [{ id: "1", action: "ALLOW IN", to: "80/tcp" }],
      { incoming: "deny" },
      8443
    );
    expect(warnings).toHaveLength(2);
    expect(warnings[0]).toContain("SSH");
    expect(warnings[1]).toContain("8443");
  });

  it("does not warn when enabling UFW if default incoming is allow", () => {
    expect(getEnableLockoutWarnings([], { incoming: "allow" }, 8443)).toEqual([]);
  });

  it("warns when changing incoming default to deny without SSH/UI rules", () => {
    const warnings = getDefaultPolicyLockoutWarnings(
      "incoming",
      "deny",
      [{ id: "1", action: "ALLOW IN", to: "OpenSSH" }],
      8443
    );
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain("8443");
  });

  it("warns when deleting the last ALLOW rule for SSH or UI port while running", () => {
    const rules = [
      { id: "1", action: "ALLOW IN", to: "22/tcp" },
      { id: "2", action: "ALLOW IN", to: "443/tcp" },
    ];
    const warnings = getDeleteRuleLockoutWarnings(rules[0], rules, true, { incoming: "deny" }, 443);
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain("SSH");

    const noWarnWhenInactive = getDeleteRuleLockoutWarnings(
      rules[0],
      rules,
      false,
      { incoming: "deny" },
      443
    );
    expect(noWarnWhenInactive).toEqual([]);
  });

  it("warns when bulk removing the last ALLOW rules for SSH or UI port while running", () => {
    const rules = [
      { id: "1", action: "ALLOW IN", to: "22/tcp" },
      { id: "2", action: "ALLOW IN", to: "443/tcp" },
      { id: "3", action: "ALLOW IN", to: "80/tcp" },
    ];
    const warnings = getBulkRemoveLockoutWarnings(
      new Set(["1", "2"]),
      rules,
      true,
      { incoming: "deny" },
      443
    );
    expect(warnings).toHaveLength(2);
    expect(warnings[0]).toContain("SSH");
    expect(warnings[1]).toContain("443");

    expect(
      getBulkRemoveLockoutWarnings(new Set(["3"]), rules, true, { incoming: "deny" }, 443)
    ).toEqual([]);
  });
});
