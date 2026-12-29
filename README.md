# PrivKYC — Privacy-Preserving KYC with Real Zero-Knowledge Proofs

**Your Identity. Your Privacy. Your Control.**

Full-stack privacy-preserving KYC platform built across Phases 1–6:

- **Identity Issuer** (`IDENTITY_ISSUER`) → Registers mock identities (never Aadhaar), generates BN254 Poseidon commitments, signs credentials with **Ed25519** + **EdDSA-Poseidon (Baby Jubjub)**, verifies authenticity, manages expiry and revocation.
- **User Digital Wallet** (`USER`) → Views signed credentials, controls **APPROVE / DENY** consent for bank requests, generates **real Groth16 proofs in the browser via SnarkJS**, and keeps raw DOB, address, mock ID, and salt completely private.
- **Bank Verifier** (`BANK`) → Creates `AGE >= 18` requests with Python `secrets` challenge nonces + expiry, verifies **real BN254 Groth16 proofs** purely in Python (`py_ecc`), enforces atomic nonce consumption (replay prevention), checks credential revocation/expiry, and sees only `VERIFIED` / `REJECTED` with zero raw PII.

> **Final Workflow:**  
> `Identity Issuer → Signed Credential → User Wallet → Consent → Browser SnarkJS Groth16 Proof → Pure-Python BN254 Pairing Verification → Bank VERIFIED / REJECTED`

---

## Architecture & Stack

| Layer | Technology |
| --- | --- |
| **Frontend** | React 18 + Vite 6 + Tailwind CSS v4 + **SnarkJS** (browser-side proving only) |
| **Backend** | Python 3.12 + **FastAPI** + SQLAlchemy 2.0 + `psycopg2-binary` (no Node.js backend) |
| **Database** | Existing **Neon PostgreSQL** (`dawn-sunset-67378117`) |
| **ZKP Circuit** | **Circom 2.2.3** (`circuits/age.circom`) + **Groth16** (BN254) + **Poseidon** + **EdDSA-Poseidon (Baby Jubjub)** |
| **Backend Verifier** | Pure-Python optimal Ate pairing verification via **`py_ecc.bn128`** (`backend/groth16_verifier.py`) |
| **Hosting** | Render Static Site (frontend) + Render Python Web Service (backend) |

---

## Repository Structure

```text
privkycc/
├── backend/
│   ├── main.py              # FastAPI app, CORS, auth & dashboard routes, /health & /health/db
│   ├── config.py            # Environment settings (reads root .env or backend/.env)
│   ├── database.py          # Neon PostgreSQL SQLAlchemy engine, SSL normalization & upgrades
│   ├── models.py            # 6 ORM tables: users, credentials, verification_requests,
│   │                        # consent_records, proof_records, audit_logs
│   ├── schemas.py           # Pydantic v2 request/response models
│   ├── auth.py              # bcrypt password hashing, JWT auth, RBAC guards
│   ├── crypto_utils.py      # BN254 Poseidon (circomlibpy) & Ed25519 signing/verification
│   ├── eddsa_poseidon.py    # Baby Jubjub EdDSA-Poseidon signer/verifier (circomlib-compatible)
│   ├── groth16_verifier.py  # Pure-Python BN254 Groth16 pairing verifier (py_ecc)
│   ├── issuer_routes.py     # Phase 2 Identity Issuer APIs
│   ├── wallet_routes.py     # Phase 3 User Wallet & Consent APIs
│   ├── zk_routes.py         # Phase 4 Browser Groth16 challenge & verification APIs
│   ├── bank_routes.py       # Phase 5 Bank Verifier APIs (CSPRNG nonce + atomic replay guard)
│   ├── zk/
│   │   └── verification_key.json  # Groth16 BN254 verification key (4 KB)
│   ├── tests/               # Full Phase 1–5 automated + real cryptographic pytest suite
│   ├── requirements.txt     # Python dependencies
│   └── .env.example
├── frontend/
│   ├── public/zk/
│   │   ├── age.wasm               # Precompiled Circom 2.2.3 witness generator (2.6 MB)
│   │   ├── age_final.zkey         # Groth16 BN254 proving key (5.2 MB)
│   │   └── verification_key.json  # Verification key copy (4 KB)
│   ├── src/
│   │   ├── lib/api.js             # Real Python FastAPI client
│   │   ├── lib/zkProver.js        # Browser-side SnarkJS Groth16 prover
│   │   ├── pages/LandingPage.jsx
│   │   ├── pages/LoginPage.jsx
│   │   ├── pages/RegisterPage.jsx
│   │   ├── pages/IssuerDashboard.jsx
│   │   ├── pages/CredentialDetailPage.jsx
│   │   ├── pages/UserDashboard.jsx
│   │   └── pages/BankDashboard.jsx
│   └── .env.example
├── circuits/
│   ├── age.circom                 # Real Circom 2 age >= 18 + EdDSA-Poseidon + nonce circuit
│   ├── scripts/build_circuit.mjs  # Offline circom2 + snarkjs artifact builder
│   └── README.md
├── render.yaml                    # Render Blueprint (backend + static frontend)
└── README.md
```

---

## Local Development

### 1. Backend (Python FastAPI)

```powershell
# Generate secrets (keep private — never commit)
python -c "import secrets; print(secrets.token_urlsafe(48))"
python -c "import base64, os; print(base64.b64encode(os.urandom(32)).decode())"

# Configure backend/.env from backend/.env.example with:
# - DATABASE_URL (existing Neon connection string with ?sslmode=require)
# - JWT_SECRET
# - ISSUER_ED25519_PRIVATE_KEY

pip install -r backend/requirements.txt
uvicorn main:app --app-dir backend --reload --host 127.0.0.1 --port 8000
```

Health checks:
- `GET http://127.0.0.1:8000/health` → API status
- `GET http://127.0.0.1:8000/health/db` → Live Neon PostgreSQL connectivity & required tables check

### 2. Frontend (React + Vite + Tailwind + SnarkJS)

```powershell
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173`. Vite proxies `/api` and `/health` to `http://127.0.0.1:8000`.

### 3. Rebuilding Circom Artifacts (Optional — Already Precompiled)

```powershell
cd circuits
npm install
node scripts/build_circuit.mjs
```

---

## Render Deployment Instructions

A root [`render.yaml`](./render.yaml) is preconfigured with the exact commands below.

### Backend — Render Python Web Service
- **Runtime:** Python 3
- **Build Command:** `pip install -r backend/requirements.txt`
- **Start Command:** `uvicorn main:app --app-dir backend --host 0.0.0.0 --port $PORT`
- **Health Check Path:** `/health`
- **Environment Variables (set in Render Dashboard):**
  - `DATABASE_URL` — existing Neon PostgreSQL connection string (`?sslmode=require`)
  - `JWT_SECRET` — strong random secret (>= 32 chars)
  - `JWT_ALGORITHM` — `HS256`
  - `ACCESS_TOKEN_EXPIRE_MINUTES` — `60`
  - `ISSUER_ED25519_PRIVATE_KEY` — base64 32-byte seed (also derives Baby Jubjub EdDSA-Poseidon key)
  - `CORS_ORIGINS` — your deployed frontend URL (e.g. `https://privkyc-frontend.onrender.com`)
  - `ENVIRONMENT` — `production`

### Frontend — Render Static Site
- **Build Command:** `cd frontend && npm install && npm run build`
- **Publish Directory:** `frontend/dist`
- **Environment Variables (set in Render Dashboard):**
  - `VITE_API_BASE_URL` — your deployed backend URL (e.g. `https://privkyc-backend.onrender.com`)
- **Rewrite Rule:** `/*` → `/index.html` (for React Router SPA routes)

---

## Automated & Cryptographic Testing

```powershell
python -m pytest backend/tests -v
```

Covers:
1. Health check & database schema verification (`test_api.py`)
2. Password hashing, JWT authentication, RBAC, and audit logs (`test_api.py`)
3. Poseidon BN254 `circomlib` vector, Ed25519 issuance, search, verify, expire, revoke, tamper detection (`test_issuer.py`)
4. User Wallet, consent-first enforcement, `AGE >= 18`, zero raw PII disclosure (`test_wallet.py`)
5. **Real Circom + SnarkJS Groth16 proving + pure-Python `py_ecc` pairing verification** (`test_zkp_groth16.py`):
   - Valid proof accepted
   - Underage DOB (17y 364d) rejected by circuit
   - Tampered DOB rejected by `EdDSAPoseidonVerifier` inside circuit
   - Tampered Groth16 proof rejected by BN254 pairing check
   - Untrusted Baby Jubjub issuer key rejected
   - Wrong date / wrong nonce rejected
6. **Bank Verifier 6 scenarios** (`test_bank_verifier.py`):
   - Valid customer (`VERIFIED`, atomic nonce consumed)
   - Underage customer (blocked in circuit)
   - Tampered proof (`REJECTED` / `INVALID_PROOF`)
   - Reused nonce (`REJECTED` HTTP `409` / `REUSED_NONCE`)
   - Expired nonce (`REJECTED` HTTP `400` / `EXPIRED_NONCE`)
   - Revoked credential (`REJECTED` HTTP `400` / `CREDENTIAL_REVOKED`)

> **Disclaimer:** All identity records in PrivKYC are **mock identity data only**. There is no Aadhaar integration. The bundled Groth16 trusted setup is a local development ceremony (`pot14`) suitable for academic/demo verification.
