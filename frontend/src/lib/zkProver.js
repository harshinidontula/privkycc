/**
 * Browser-side Zero-Knowledge Proof generator using SnarkJS (Groth16 + BN254).
 *
 * Runs strictly inside the user's browser — private DOB, salt, and EdDSA-Poseidon
 * signature NEVER leave the browser during proof generation.
 * Only `{ proof, publicSignals }` are sent to the Python FastAPI backend for
 * BN254 pairing verification.
 */
import * as snarkjs from "snarkjs";

export async function generateBrowserAgeProof({ input, wasmUrl = "/zk/age.wasm", zkeyUrl = "/zk/age_final.zkey" }) {
  const startedAt = performance.now();
  const { proof, publicSignals } = await snarkjs.groth16.fullProve(input, wasmUrl, zkeyUrl);
  const provingMs = Math.round(performance.now() - startedAt);
  return {
    proof,
    publicSignals: publicSignals.map((value) => String(value)),
    provingMs,
  };
}
