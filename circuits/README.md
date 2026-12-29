# PrivKYC — Zero-Knowledge Circuits (Phase 2+ Commitment Spec)

This directory holds the planned zero-knowledge proof circuits compatible with the backend Poseidon commitment implementation in `backend/crypto_utils.py`.

## Poseidon Commitment Specification (`circomlib-bn254-poseidon-v1`)

- **Curve / Field**: BN254 (`alt_bn128`) scalar field
  `p = 21888242871839275222246405745257275088548364400416034343698204186575808495617`
- **Hash**: `Poseidon(9)` (`t = 10`, `nRoundsF = 8`, `nRoundsP = 63`, exact circomlib Grain LFSR constants & Cauchy MDS matrix)
- **Ordered Inputs**:
  1. `credential_id` (SHA-256 -> field element mod `p`)
  2. `full_name` (SHA-256 -> field element mod `p`)
  3. `dob_yyyymmdd` (integer `YYYYMMDD`)
  4. `address` (SHA-256 -> field element mod `p`)
  5. `mock_id_number` (uppercased SHA-256 -> field element mod `p`)
  6. `citizenship` (uppercased SHA-256 -> field element mod `p`)
  7. `kyc_tier_code` (`TIER_1=1`, `TIER_2=2`, `TIER_3=3`)
  8. `issued_at_unix` (integer UTC unix seconds)
  9. `salt` (cryptographically random field element mod `p`)

All identities used in Phase 2 are **mock identity records only**. There is no Aadhaar integration.
