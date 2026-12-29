function normalizeBaseUrl(rawValue) {
  let cleaned = (rawValue || "").trim();
  if (
    cleaned.length >= 2 &&
    cleaned[0] === cleaned[cleaned.length - 1] &&
    (cleaned[0] === '"' || cleaned[0] === "'")
  ) {
    cleaned = cleaned.slice(1, -1).trim();
  }
  if (cleaned && !/^https?:\/\//i.test(cleaned) && !cleaned.startsWith("/")) {
    const isLocal = /^(localhost|127\.0\.0\.1)(:\d+)?(\/|$)/i.test(cleaned);
    cleaned = `${isLocal ? "http" : "https"}://${cleaned}`;
  }
  cleaned = cleaned.replace(/\/+$/, "");
  // Avoid double "/api/api/..." if VITE_API_BASE_URL ends with "/api".
  if (cleaned.toLowerCase().endsWith("/api")) {
    cleaned = cleaned.slice(0, -4).replace(/\/+$/, "");
  }
  return cleaned;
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
  const requestUrl = `${API_BASE_URL}${path}`;
  try {
    response = await fetch(requestUrl, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      cache: "no-store",
      signal,
    });
  } catch (err) {
    if (err.name === "AbortError") throw err;
    throw new ApiError(
      `Unable to reach the PrivKYC API server at ${API_BASE_URL || "the current origin"}. Verify the backend is running, CORS_ORIGINS includes this site, and VITE_API_BASE_URL is set correctly.`,
      0
    );
  }

  let data = null;
  let rawText = "";
  const contentType = (response.headers.get("content-type") || "").toLowerCase();

  if (response.status !== 204) {
    rawText = (await response.text()).replace(/^\uFEFF/, "");
    const trimmed = rawText.trim();
    if (trimmed) {
      try {
        data = JSON.parse(trimmed);
      } catch {
        data = null;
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
    const trimmedLower = rawText.trim().toLowerCase();
    const looksHtml =
      contentType.includes("text/html") ||
      trimmedLower.startsWith("<!doctype") ||
      trimmedLower.startsWith("<html");
    const resolvedUrl = response.url || requestUrl;
    const baseMissing = !API_BASE_URL;
    const details = `HTTP ${response.status}, content-type: ${contentType || "none"}, ${rawText.length} bytes from ${resolvedUrl}`;
    const hint = baseMissing
      ? "VITE_API_BASE_URL is empty in this build — set it on privkyc-frontend in Render Dashboard and redeploy."
      : looksHtml
      ? "Expected JSON from FastAPI but received HTML. Check that VITE_API_BASE_URL points to your backend service URL (not the frontend static site) and redeploy."
      : "Expected JSON from FastAPI but received an empty or non-JSON body. Check that VITE_API_BASE_URL points to your FastAPI backend service URL (not a static site or proxy).";
    throw new ApiError(`${hint} (${details})`, response.status);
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
