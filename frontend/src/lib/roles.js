export const ROLES = {
  USER: "USER",
  IDENTITY_ISSUER: "IDENTITY_ISSUER",
  BANK: "BANK",
};

export const ROLE_META = {
  USER: {
    key: "USER",
    label: "Identity Holder",
    shortLabel: "USER",
    dashboardPath: "/dashboard/user",
    requiresOrganization: false,
    description: "Store credentials, approve verification requests, and control what you prove.",
  },
  IDENTITY_ISSUER: {
    key: "IDENTITY_ISSUER",
    label: "Identity Issuer",
    shortLabel: "IDENTITY_ISSUER",
    dashboardPath: "/dashboard/issuer",
    requiresOrganization: true,
    description: "Issue signed identity commitments and manage credential lifecycle status.",
  },
  BANK: {
    key: "BANK",
    label: "Bank / Verifier",
    shortLabel: "BANK",
    dashboardPath: "/dashboard/bank",
    requiresOrganization: true,
    description: "Request KYC proofs, track customer consent, and maintain compliance audit logs.",
  },
};

export function getDashboardPath(role) {
  return ROLE_META[role]?.dashboardPath || "/dashboard/user";
}

export function formatDateTime(value) {
  if (!value) return "—";
  try {
    return new Intl.DateTimeFormat("en-US", {
      dateStyle: "medium",
      timeStyle: "short",
    }).format(new Date(value));
  } catch {
    return String(value);
  }
}

export function truncateHash(hash, lead = 10, tail = 6) {
  if (!hash || hash.length <= lead + tail + 3) return hash || "—";
  return `${hash.slice(0, lead)}...${hash.slice(-tail)}`;
}
