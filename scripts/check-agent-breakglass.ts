/** Run: npx tsx scripts/check-agent-breakglass.ts */

import assert from "node:assert/strict";
import { checkPolicyExclusions } from "../src/data/known-exclusions";
import { analyzeAllPolicies } from "../src/lib/analyzer";
import type {
  ConditionalAccessPolicy,
  TenantContext,
} from "../src/lib/graph-client";

function policy(
  id: string,
  conditions: Partial<ConditionalAccessPolicy["conditions"]> = {}
): ConditionalAccessPolicy {
  return {
    id,
    displayName: `Policy ${id}`,
    state: "enabled",
    createdDateTime: "",
    modifiedDateTime: "",
    conditions: {
      users: {
        includeUsers: ["All"],
        excludeUsers: [],
        includeGroups: [],
        excludeGroups: [],
        includeRoles: [],
        excludeRoles: [],
      },
      applications: {
        includeApplications: ["All"],
        excludeApplications: [],
        includeUserActions: [],
        includeAuthenticationContextClassReferences: [],
      },
      clientAppTypes: ["all"],
      userRiskLevels: [],
      signInRiskLevels: [],
      ...conditions,
    },
    grantControls: {
      operator: "OR",
      builtInControls: ["mfa"],
      customAuthenticationFactors: [],
      termsOfUse: [],
    },
  };
}

function context(policies: ConditionalAccessPolicy[]): TenantContext {
  return {
    tenantDisplayName: "Contoso",
    tenantId: "tenant-1",
    policies,
    namedLocations: [],
    servicePrincipals: new Map(),
    directoryObjects: new Map([
      [
        "break-glass-group",
        {
          id: "break-glass-group",
          displayName: "Emergency Access",
          "@odata.type": "#microsoft.graph.group",
        },
      ],
    ]),
    licenses: {
      hasEntraIdP1: true,
      hasEntraIdP2: true,
      hasIntunePlan1: false,
      hasWorkloadIdPremium: false,
    },
    authStrengthPolicies: new Map(),
  };
}

const agentPolicy = policy("agent", {
  clientApplications: {
    includeServicePrincipals: [],
    excludeServicePrincipals: [],
    includeAgentIdServicePrincipals: ["agent-principal"],
    excludeAgentIdServicePrincipals: [],
  },
});

const userPolicy = policy("users", {
  users: {
    includeUsers: ["All"],
    excludeUsers: [],
    includeGroups: [],
    excludeGroups: ["break-glass-group"],
    includeRoles: [],
    excludeRoles: [],
  },
});

const checks: Array<[string, () => void]> = [
  [
    "agent policies do not receive per-policy break-glass findings",
    () => {
      const result = analyzeAllPolicies(context([userPolicy, agentPolicy]));
      assert.equal(
        result.findings.some(
          (finding) =>
            finding.policyId === agentPolicy.id &&
            finding.category === "Break-Glass"
        ),
        false
      );
    },
  ],
  [
    "agent policies are excluded from tenant-wide break-glass coverage",
    () => {
      const result = analyzeAllPolicies(context([userPolicy, agentPolicy]));
      const coverage = result.findings.find(
        (finding) =>
          finding.policyId === "tenant-wide" &&
          finding.category === "Break-Glass"
      );
      assert.match(
        coverage?.title ?? "",
        /all 1 user-targeting policies ✓ \(2 total in tenant\)/
      );
    },
  ],
  [
    "agent-only tenants do not receive a missing break-glass finding",
    () => {
      const result = analyzeAllPolicies(context([agentPolicy]));
      assert.equal(
        result.findings.some((finding) => finding.category === "Break-Glass"),
        false
      );
    },
  ],
  [
    "agent-only exclusions do not identify a break-glass account",
    () => {
      const agentWithIrrelevantGroupExclusion = policy("agent-with-exclusion", {
        clientApplications: {
          includeServicePrincipals: [],
          excludeServicePrincipals: [],
          includeAgentIdServicePrincipals: ["agent-principal"],
          excludeAgentIdServicePrincipals: [],
        },
        users: {
          includeUsers: ["All"],
          excludeUsers: [],
          includeGroups: [],
          excludeGroups: ["break-glass-group"],
          includeRoles: [],
          excludeRoles: [],
        },
      });
      const result = analyzeAllPolicies(context([agentWithIrrelevantGroupExclusion]));
      assert.equal(
        result.findings.some((finding) => finding.category === "Break-Glass"),
        false
      );
    },
  ],
  [
    "documented missing-break-glass check skips agent policies",
    () => {
      const findings = checkPolicyExclusions(agentPolicy);
      assert.equal(
        findings.some(
          (finding) => finding.exclusion.id === "break-glass-missing"
        ),
        false
      );
    },
  ],
  [
    "human all-user policies still receive missing-break-glass checks",
    () => {
      const findings = checkPolicyExclusions(policy("human"));
      assert.equal(
        findings.some(
          (finding) => finding.exclusion.id === "break-glass-missing"
        ),
        true
      );
    },
  ],
];

let failed = 0;
for (const [name, run] of checks) {
  try {
    run();
    console.log(`  ok   ${name}`);
  } catch (error) {
    failed += 1;
    console.error(`  FAIL ${name}`);
    console.error(`       ${error instanceof Error ? error.message : String(error)}`);
  }
}

console.log(`\n${checks.length - failed}/${checks.length} checks passed`);
if (failed > 0) process.exit(1);
