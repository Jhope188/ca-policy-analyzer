import assert from "node:assert/strict";
import { POLICY_TEMPLATES } from "../src/data/policy-templates";

const highRiskRemediation = POLICY_TEMPLATES.find(
  (template) => template.id === "p2-high-risk-user-risk-remediation"
);
const mediumRiskRemediation = POLICY_TEMPLATES.find(
  (template) => template.id === "p2-medium-risk-user-risk-remediation"
);
const highRiskGuestBlock = POLICY_TEMPLATES.find(
  (template) => template.id === "p2-high-risk-user-block-guests"
);
const eamRiskRemediation = POLICY_TEMPLATES.find(
  (template) => template.id === "p2-eam-high-risk-user-risk-remediation"
);
const agentHighRisk = POLICY_TEMPLATES.find((template) => template.id === "agent-block-high-risk");
const agentAllowList = POLICY_TEMPLATES.find((template) => template.id === "agent-block-non-trusted");

assert.ok(highRiskRemediation);
assert.ok(mediumRiskRemediation);
assert.ok(highRiskGuestBlock);
assert.ok(eamRiskRemediation);
assert.ok(agentHighRisk);
assert.ok(agentAllowList);

for (const template of [highRiskRemediation, mediumRiskRemediation]) {
  const users = template.deploymentJson.conditions.users;
  assert.ok(users.excludeGuestsOrExternalUsers);
  assert.ok(template.deploymentJson.grantControls?.authenticationStrength);
  assert.equal(
    template.deploymentJson.sessionControls?.signInFrequency?.frequencyInterval,
    "everyTime"
  );
}

assert.deepEqual(
  mediumRiskRemediation.deploymentJson.grantControls?.builtInControls,
  ["riskRemediation"]
);
assert.match(mediumRiskRemediation.prerequisites ?? "", /medium-risk guests/i);

assert.equal(highRiskGuestBlock.fingerprint.targetsGuests, true);
assert.deepEqual(highRiskGuestBlock.fingerprint.userRiskLevels, ["high"]);
assert.deepEqual(highRiskGuestBlock.fingerprint.grantControls, ["block"]);
assert.ok(highRiskGuestBlock.deploymentJson.conditions.users.includeGuestsOrExternalUsers);
assert.deepEqual(highRiskGuestBlock.deploymentJson.conditions.users.includeUsers, []);
assert.deepEqual(highRiskGuestBlock.deploymentJson.conditions.users.includeGroups, []);
assert.deepEqual(highRiskGuestBlock.deploymentJson.conditions.users.includeRoles, []);
assert.equal(highRiskGuestBlock.deploymentJson.state, "disabled");
assert.match(highRiskGuestBlock.prerequisites ?? "", /does not cover medium-risk guests/i);

assert.match(eamRiskRemediation.prerequisites ?? "", /contains no guest or external users/i);

for (const template of [agentHighRisk, agentAllowList]) {
  assert.deepEqual(template.deploymentJson.conditions.users.includeUsers, ["None"]);
  assert.deepEqual(
    template.deploymentJson.conditions.clientApplications?.includeAgentIdServicePrincipals,
    ["All"]
  );
  assert.equal(template.fingerprint.targetsAllAgentIdentities, true);
}
assert.equal(agentHighRisk.licenseRequirement, "agent365");
assert.match(agentHighRisk.prerequisites ?? "", /Entra ID P2 or Microsoft 365 E5/i);
assert.equal(agentAllowList.fingerprint.requiresAgentApprovalFilter, true);
assert.equal(
  agentAllowList.deploymentJson.conditions.clientApplications?.agentIdServicePrincipalFilter?.mode,
  "exclude"
);
assert.match(
  agentAllowList.deploymentJson.conditions.clientApplications?.agentIdServicePrincipalFilter?.rule ?? "",
  /PLACEHOLDER_APPROVED_AGENT_STATUS/
);
