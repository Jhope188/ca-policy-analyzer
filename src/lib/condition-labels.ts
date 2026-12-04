const GUEST_TYPE_LABELS: Record<string, string> = {
  internalGuest: "Internal guests",
  b2bCollaborationGuest: "B2B Collaboration guests",
  b2bCollaborationMember: "B2B Collaboration members",
  b2bDirectConnectUser: "B2B Direct Connect users",
  otherExternalUser: "Other external users",
  serviceProvider: "Service provider users",
};

function parseGuests(value: unknown): { types: string[]; tenants?: string } | null {
  if (!value || typeof value !== "object") return null;
  const record = value as Record<string, unknown>;
  const types = typeof record.guestOrExternalUserTypes === "string"
    ? record.guestOrExternalUserTypes.split(",").map((type) => type.trim()).filter((type) => type && type !== "none")
    : [];
  if (!types.length) return null;
  const external = record.externalTenants;
  if (!external || typeof external !== "object") return { types };
  const tenants = external as Record<string, unknown>;
  if (tenants.membershipKind === "all") return { types, tenants: "all external tenants" };
  if (Array.isArray(tenants.members)) {
    return { types, tenants: `${tenants.members.length} specific external tenant(s)` };
  }
  return { types };
}

export function summarizeGuestsOrExternalUsers(value: unknown): string | null {
  const parsed = parseGuests(value);
  if (!parsed) return null;
  if (parsed.types.length === 1 && parsed.types[0] === "all") return "All guest / external user types";
  if (parsed.types.length === 1) return GUEST_TYPE_LABELS[parsed.types[0]] ?? parsed.types[0];
  if (Object.keys(GUEST_TYPE_LABELS).every((type) => parsed.types.includes(type)) &&
      parsed.types.length === Object.keys(GUEST_TYPE_LABELS).length) return "All guest / external user types";
  return `Guests / external users (${parsed.types.length} types)`;
}

export function describeGuestsOrExternalUsers(value: unknown): string | null {
  const parsed = parseGuests(value);
  if (!parsed) return null;
  const labels = parsed.types.map((type) => type === "all" ? "All guest / external user types" : GUEST_TYPE_LABELS[type] ?? type).join(", ");
  return parsed.tenants ? `${labels} (${parsed.tenants})` : labels;
}

export function describeAuthenticationFlows(flows: { transferMethods?: string } | undefined): string | null {
  const labels: Record<string, string> = {
    deviceCodeFlow: "Device code flow",
    authenticationTransfer: "Authentication transfer",
  };
  const methods = (flows?.transferMethods ?? "").split(",").map((method) => method.trim())
    .filter((method) => method && method !== "none");
  return methods.length ? `Authentication flows: ${methods.map((method) => labels[method] ?? method).join(", ")}` : null;
}

export function describeTermsOfUse(ids: string[] | undefined): string | null {
  const count = ids?.length ?? 0;
  return count ? `📄 Accept terms of use${count > 1 ? ` (${count})` : ""}` : null;
}
