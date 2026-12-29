function normalizeBaseUrl(rawValue) {
  let cleaned = (rawValue || "").trim();
  if (
    cleaned.length >= 2 &&
    cleaned[0] === cleaned[cleaned.length - 1] &&
    (cleaned[0] === '"' || cleaned[0] === "'")
  ) {
    cleaned = cleaned.slice(1, -1).trim();
  }
  return cleaned.replace(/\/+$/, "");
}

const API_BASE_URL = normalizeBaseUrl(import.meta.env.VITE_API_BASE_URL);
const TOKEN_STORAGE_KEY = "privkyc_access_token";

export function getStoredToken() {
  try {
    const token = window.localStorage.getItem(TOKEN_STORAGE_KEY);
    if (!token || token === "null" || token === "undefined") {
      return null;
    }
    return token;
  } catch {
    return null;
  }
}

export function setStoredToken(token) {
  try {
    if (typeof token === "string" && token.trim().length > 0) {
      window.localStorage.setItem(TOKEN_STORAGE_KEY, token.trim());
    } else {
      window.localStorage.removeItem(TOKEN_STORAGE_KEY);
    }
  } catch {
    // Ignore storage failures in restricted browser modes.
  }
}

export class ApiError extends Error {
  constructor(message, status, data = null) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.data = data;
  }
}

export async function apiRequest(path, options = {}) {
  const { method = "GET", body, token, signal } = options;
  const headers = { Accept: "application/json" };

  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
  }

  const authToken = token !== undefined ? token : getStoredToken();
  if (authToken) {
    headers.Authorization = `Bearer ${authToken}`;
  }

  let response;
  try {
    response = await fetch(`${API_BASE_URL}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal,
    });
  } catch (err) {
    if (err.name === "AbortError") throw err;
    throw new ApiError(
      "Unable to reach the PrivKYC API server. Verify the backend is running.",
      0
    );
  }

  let data = null;
  let rawText = "";
  const contentType = (response.headers.get("content-type") || "").toLowerCase();

  if (response.status !== 204) {
    rawText = await response.text();
    const trimmed = rawText.trim();
    if (trimmed) {
      const looksJson =
        contentType.includes("application/json") ||
        contentType.includes("+json") ||
        trimmed.startsWith("{") ||
        trimmed.startsWith("[");
      if (looksJson) {
        try {
          data = JSON.parse(trimmed);
        } catch {
          data = null;
        }
      }
    }
  }

  if (!response.ok) {
    const rawDetail = data?.detail ?? data?.error ?? null;
    let message = `Request failed with status ${response.status}.`;
    if (Array.isArray(rawDetail)) {
      message = rawDetail.map((item) => item?.msg || String(item)).join(" ");
    } else if (rawDetail && typeof rawDetail === "object") {
      message = rawDetail.reason || rawDetail.message || JSON.stringify(rawDetail);
    } else if (rawDetail) {
      message = String(rawDetail);
    } else if (rawText.trim() && !contentType.includes("text/html")) {
      message = rawText.trim().slice(0, 200);
    }
    throw new ApiError(message, response.status, data);
  }

  if (response.status !== 204 && data === null) {
    const looksHtml =
      contentType.includes("text/html") || rawText.trim().toLowerCase().startsWith("<!doctype");
    throw new ApiError(
      looksHtml
        ? "API endpoint returned HTML instead of JSON. Verify VITE_API_BASE_URL points to your FastAPI backend URL and rebuild the frontend."
        : "API endpoint returned an empty or invalid JSON response.",
      response.status
    );
  }

  return data;
}

export const authApi = {
  register: (payload) =>
    apiRequest("/api/auth/register", { method: "POST", body: payload, token: null }),
  login: (payload) =>
    apiRequest("/api/auth/login", { method: "POST", body: payload, token: null }),
  me: (token) => apiRequest("/api/auth/me", { token }),
  logout: () => apiRequest("/api/auth/logout", { method: "POST" }),
};

export const dashboardApi = {
  getUser: () => apiRequest("/api/dashboard/user"),
  getIssuer: () => apiRequest("/api/dashboard/issuer"),
  getBank: () => apiRequest("/api/dashboard/bank"),
};

export const issuerApi = {
  publicKey: () => apiRequest("/api/issuer/public-key"),
  issueCredential: (payload) =>
    apiRequest("/api/issuer/credentials", { method: "POST", body: payload }),
  listCredentials: ({ q = "", status = "ALL", kyc_tier = "ALL" } = {}) => {
    const params = new URLSearchParams();
    if (q.trim()) params.set("q", q.trim());
    if (status && status !== "ALL") params.set("status", status);
    if (kyc_tier && kyc_tier !== "ALL") params.set("kyc_tier", kyc_tier);
    const qs = params.toString();
    return apiRequest(`/api/issuer/credentials${qs ? `?${qs}` : ""}`);
  },
  getCredential: (credentialId) =>
    apiRequest(`/api/issuer/credentials/${encodeURIComponent(credentialId)}`),
  verifyCredential: (credentialId) =>
    apiRequest(`/api/issuer/credentials/${encodeURIComponent(credentialId)}/verify`, {
      method: "POST",
    }),
  revokeCredential: (credentialId, reason) =>
    apiRequest(`/api/issuer/credentials/${encodeURIComponent(credentialId)}/revoke`, {
      method: "POST",
      body: { reason },
    }),
  updateExpiry: (credentialId, expiresAtIso) =>
    apiRequest(`/api/issuer/credentials/${encodeURIComponent(credentialId)}/expiry`, {
      method: "PATCH",
      body: { expires_at: expiresAtIso },
    }),
};

export const walletApi = {
  overview: () => apiRequest("/api/wallet/overview"),
  credentials: () => apiRequest("/api/wallet/credentials"),
  requests: (status = "ALL") =>
    apiRequest(`/api/wallet/requests${status && status !== "ALL" ? `?status=${status}` : ""}`),
  decideConsent: (requestId, { decision, credential_id = null, generate_proof = true }) =>
    apiRequest(`/api/wallet/requests/${encodeURIComponent(requestId)}/consent`, {
      method: "POST",
      body: { decision, credential_id, generate_proof },
    }),
  generateProof: (requestId, credential_id = null) =>
    apiRequest(`/api/wallet/requests/${encodeURIComponent(requestId)}/generate-proof`, {
      method: "POST",
      body: { credential_id },
    }),
  getZkInput: (requestId, credential_id = null) => {
    const qs = credential_id ? `?credential_id=${encodeURIComponent(credential_id)}` : "";
    return apiRequest(`/api/wallet/requests/${encodeURIComponent(requestId)}/zk-input${qs}`);
  },
  submitGroth16Proof: (requestId, { proof, publicSignals, credential_id = null }) =>
    apiRequest(`/api/wallet/requests/${encodeURIComponent(requestId)}/submit-groth16`, {
      method: "POST",
      body: { proof, publicSignals, credential_id },
    }),
};

export const zkApi = {
  issuerPublicKey: () => apiRequest("/api/zk/issuer-public-key", { token: null }),
  verifyProof: (payload) =>
    apiRequest("/api/zk/verify", { method: "POST", body: payload, token: null }),
};

export const bankApi = {
  overview: () => apiRequest("/api/bank/overview"),
  users: () => apiRequest("/api/bank/users"),
  createRequest: (payload) =>
    apiRequest("/api/bank/requests", { method: "POST", body: payload }),
  verifyProof: (requestId, payload) =>
    apiRequest(`/api/bank/requests/${encodeURIComponent(requestId)}/verify`, {
      method: "POST",
      body: payload,
    }),
};

export const healthApi = {
  api: (signal) => apiRequest("/health", { token: null, signal }),
  database: async (signal) => {
    try {
      return await apiRequest("/health/db", { token: null, signal });
    } catch (err) {
      if (err instanceof ApiError && err.data) {
        return err.data;
      }
      throw err;
    }
  },
};
