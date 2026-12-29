pragma circom 2.1.6;

include "node_modules/circomlib/circuits/poseidon.circom";
include "node_modules/circomlib/circuits/eddsaposeidon.circom";
include "node_modules/circomlib/circuits/comparators.circom";

/**
 * PrivKYC Phase 4 — Zero-Knowledge Age Verification Circuit (AGE >= 18)
 *
 * Proves, without revealing date of birth, identity details, or signature:
 *   1. The prover knows (credentialIdField, dobYear, dobMonth, dobDay, salt)
 *      whose BN254 Poseidon(5) hash equals `credentialCommitment`.
 *   2. `credentialCommitment` carries a valid issuer EdDSA-Poseidon signature
 *      under the public Baby Jubjub key (issuerPubKeyX, issuerPubKeyY).
 *   3. On the public verification date (currentYear, currentMonth, currentDay),
 *      the holder is strictly at least 18 years old (exact calendar check).
 *   4. A unique `nullifierHash = Poseidon(credentialCommitment, requestNonce)`
 *      binds the proof to the bank's public `requestNonce` to prevent replay.
 */
template AgeVerification() {
    // ------------------------------------------------------------------
    // Private witnesses (NEVER disclosed to the bank or verifier)
    // ------------------------------------------------------------------
    signal input credentialIdField;
    signal input dobYear;
    signal input dobMonth;
    signal input dobDay;
    signal input salt;

    // Issuer EdDSA-Poseidon signature (Baby Jubjub curve)
    signal input sigR8x;
    signal input sigR8y;
    signal input sigS;

    // ------------------------------------------------------------------
    // Public inputs (visible to verifier & bound into Groth16 proof)
    // ------------------------------------------------------------------
    signal input currentYear;
    signal input currentMonth;
    signal input currentDay;
    signal input issuerPubKeyX;
    signal input issuerPubKeyY;
    signal input requestNonce;

    // ------------------------------------------------------------------
    // Public output
    // ------------------------------------------------------------------
    signal output nullifierHash;

    // 1. Range-check private DOB and public verification date to prevent
    //    field-arithmetic wrap-around exploits.
    component dobYearRange = LessThan(16);
    dobYearRange.in[0] <== dobYear;
    dobYearRange.in[1] <== 9999;
    dobYearRange.out === 1;

    component dobYearMin = GreaterEqThan(16);
    dobYearMin.in[0] <== dobYear;
    dobYearMin.in[1] <== 1900;
    dobYearMin.out === 1;

    component dobMonthMin = GreaterEqThan(8);
    dobMonthMin.in[0] <== dobMonth;
    dobMonthMin.in[1] <== 1;
    dobMonthMin.out === 1;

    component dobMonthMax = LessEqThan(8);
    dobMonthMax.in[0] <== dobMonth;
    dobMonthMax.in[1] <== 12;
    dobMonthMax.out === 1;

    component dobDayMin = GreaterEqThan(8);
    dobDayMin.in[0] <== dobDay;
    dobDayMin.in[1] <== 1;
    dobDayMin.out === 1;

    component dobDayMax = LessEqThan(8);
    dobDayMax.in[0] <== dobDay;
    dobDayMax.in[1] <== 31;
    dobDayMax.out === 1;

    component curMonthMin = GreaterEqThan(8);
    curMonthMin.in[0] <== currentMonth;
    curMonthMin.in[1] <== 1;
    curMonthMin.out === 1;

    component curMonthMax = LessEqThan(8);
    curMonthMax.in[0] <== currentMonth;
    curMonthMax.in[1] <== 12;
    curMonthMax.out === 1;

    component curDayMin = GreaterEqThan(8);
    curDayMin.in[0] <== currentDay;
    curDayMin.in[1] <== 1;
    curDayMin.out === 1;

    component curDayMax = LessEqThan(8);
    curDayMax.in[0] <== currentDay;
    curDayMax.in[1] <== 31;
    curDayMax.out === 1;

    component curYearMin = GreaterEqThan(16);
    curYearMin.in[0] <== currentYear;
    curYearMin.in[1] <== 1918;
    curYearMin.out === 1;

    component curYearMax = LessEqThan(16);
    curYearMax.in[0] <== currentYear;
    curYearMax.in[1] <== 9999;
    curYearMax.out === 1;

    // 2. Compute BN254 Poseidon(5) credential commitment binding DOB to credential.
    component credHasher = Poseidon(5);
    credHasher.inputs[0] <== credentialIdField;
    credHasher.inputs[1] <== dobYear;
    credHasher.inputs[2] <== dobMonth;
    credHasher.inputs[3] <== dobDay;
    credHasher.inputs[4] <== salt;

    signal credentialCommitment;
    credentialCommitment <== credHasher.out;

    // 3. Verify issuer EdDSA-Poseidon signature over `credentialCommitment`
    //    inside the arithmetic circuit.
    component sigVerifier = EdDSAPoseidonVerifier();
    sigVerifier.enabled <== 1;
    sigVerifier.Ax <== issuerPubKeyX;
    sigVerifier.Ay <== issuerPubKeyY;
    sigVerifier.R8x <== sigR8x;
    sigVerifier.R8y <== sigR8y;
    sigVerifier.S <== sigS;
    sigVerifier.M <== credentialCommitment;

    // 4. Enforce exact calendar predicate: AGE >= 18 on public verification date.
    //    Both YYYYMMDD integers fit comfortably inside 25 bits (< 100,000,000).
    signal dobYyyymmdd;
    dobYyyymmdd <== dobYear * 10000 + dobMonth * 100 + dobDay;

    signal cutoffYear;
    cutoffYear <== currentYear - 18;

    signal cutoffYyyymmdd;
    cutoffYyyymmdd <== cutoffYear * 10000 + currentMonth * 100 + currentDay;

    component isAdult = LessEqThan(32);
    isAdult.in[0] <== dobYyyymmdd;
    isAdult.in[1] <== cutoffYyyymmdd;
    isAdult.out === 1;

    // 5. Bind proof to public verification request nonce via Poseidon(2) nullifier.
    component nullifierHasher = Poseidon(2);
    nullifierHasher.inputs[0] <== credentialCommitment;
    nullifierHasher.inputs[1] <== requestNonce;
    nullifierHash <== nullifierHasher.out;
}

component main {public [
    currentYear,
    currentMonth,
    currentDay,
    issuerPubKeyX,
    issuerPubKeyY,
    requestNonce
]} = AgeVerification();
