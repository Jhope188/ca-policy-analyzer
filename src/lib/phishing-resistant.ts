import type { ConditionalAccessPolicy, TenantContext } from "./graph-client";

export const BUILTIN_PHISHING_RESISTANT_ID =
  "00000000-0000-0000-0000-000000000004";

export const PHISHING_RESISTANT_METHOD_TOKENS: ReadonlyArray<string> = [
  "fido2",
  "windowshelloforbusiness",
  "x509certificatemultifactor",
];

export const PHISHING_RESISTANT_NAME_REGEX =
  /phishing.?resistant|fido2|windows hello|certificate.?based/i;

const RECOVERY_METHODS = new Set([
  "temporaryaccesspassonetime",
  "temporaryaccesspassmultiuse",
]);

export function assessPhishingResistantStrength(
  policy: ConditionalAccessPolicy,
  context?: TenantContext
): { phishingResistant: boolean; tapAllowed: boolean } {
  const strength = policy.grantControls?.authenticationStrength;
  if (!strength) return { phishingResistant: false, tapAllowed: false };

  const catalogStrength = context?.authStrengthPolicies?.get(strength.id) ??
    [...(context?.authStrengthPolicies?.values() ?? [])].find(
      (item) => item.id.toLowerCase() === strength.id.toLowerCase()
    );
  const combinations = catalogStrength?.allowedCombinations?.length
    ? catalogStrength.allowedCombinations
    : strength.allowedCombinations ?? [];
  if (combinations.length) {
    const methods = combinations.flatMap((combination) =>
      combination.toLowerCase().split(/[,\s]+/).filter(Boolean)
    );
    const phishingResistant = methods.some((method) =>
      PHISHING_RESISTANT_METHOD_TOKENS.includes(method)
    ) && methods.every((method) =>
      PHISHING_RESISTANT_METHOD_TOKENS.includes(method) || RECOVERY_METHODS.has(method)
    );
    return {
      phishingResistant,
      tapAllowed: phishingResistant && methods.some((method) => RECOVERY_METHODS.has(method)),
    };
  }

  return {
    phishingResistant: strength.id.toLowerCase() === BUILTIN_PHISHING_RESISTANT_ID ||
      PHISHING_RESISTANT_NAME_REGEX.test(strength.displayName),
    tapAllowed: false,
  };
}

export function policyUsesPhishingResistant(
  policy: ConditionalAccessPolicy,
  context?: TenantContext
): boolean {
  const grant = policy.grantControls;
  if (!grant || (grant.operator === "OR" &&
      (grant.builtInControls.length || grant.customAuthenticationFactors.length || grant.termsOfUse.length))) {
    return false;
  }
  return assessPhishingResistantStrength(policy, context).phishingResistant;
}
