import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import { CircomRunner } from "circom2";
import * as snarkjs from "snarkjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CIRCUITS_DIR = path.resolve(__dirname, "..");
const ROOT_DIR = path.resolve(CIRCUITS_DIR, "..");
const BUILD_DIR = path.join(CIRCUITS_DIR, "build");
const FRONTEND_ZK_DIR = path.join(ROOT_DIR, "frontend", "public", "zk");
const BACKEND_ZK_DIR = path.join(ROOT_DIR, "backend", "zk");

function ensureDir(dir) {
  fs.mkdirSync(dir, { recursive: true });
}

async function compileAgeCircuit() {
  ensureDir(BUILD_DIR);
  console.log("1) Compiling age.circom with circom2 (WASM)...");

  // Change cwd to circuits/ so include paths like node_modules/circomlib/... resolve cleanly.
  process.chdir(CIRCUITS_DIR);

  const circom2Pkg = path.dirname(
    fileURLToPath(import.meta.resolve("circom2"))
  );
  const wasmPath = path.join(circom2Pkg, "circom.wasm");
  if (!fs.existsSync(wasmPath)) {
    throw new Error(`circom.wasm not found at ${wasmPath}`);
  }

  const r1csOut = path.join(BUILD_DIR, "age.r1cs");
  const symOut = path.join(BUILD_DIR, "age.sym");
  const wasmOutDir = path.join(BUILD_DIR, "age_js");
  const wasmOut = path.join(wasmOutDir, "age.wasm");

  const runner = new CircomRunner({
    args: [
      "age.circom",
      "--r1cs",
      "--wasm",
      "--sym",
      "-o",
      "build",
    ],
    env: {},
    preopens: {
      ".": ".",
    },
    bindings: {
      hrtime: () => process.hrtime.bigint ? Number(process.hrtime.bigint()) : Date.now() * 1e6,
      exit(code) {
        if (code !== 0) {
          throw new Error(`circom2 exited with status ${code}`);
        }
      },
      kill(signal) {
        throw new Error(`circom2 killed with signal ${signal}`);
      },
      randomFillSync: (buf, offset, size) => crypto.randomFillSync(buf, offset, size),
      isTTY: () => false,
      path,
      fs,
    },
  });

  await runner.execute(fs.readFileSync(wasmPath));

  if (!fs.existsSync(r1csOut) || !fs.existsSync(wasmOut)) {
    throw new Error("Circom compilation did not produce age.r1cs and age_js/age.wasm");
  }

  const info = await snarkjs.r1cs.info(r1csOut);
  console.log("   Compiled age.circom:", {
    nConstraints: info.nConstraints,
    nVars: info.nVars,
    nPubInputs: info.nPubInputs,
    nOutputs: info.nOutputs,
    nPrvInputs: info.nPrvInputs,
  });
  return { r1csOut, wasmOut, symOut, info };
}

async function runGroth16Setup(r1csOut) {
  console.log("2) Running BN254 Groth16 setup (Powers of Tau 2^14 + Phase 2 zkey)...");
  const ptau0 = path.join(BUILD_DIR, "pot14_0000.ptau");
  const ptau1 = path.join(BUILD_DIR, "pot14_0001.ptau");
  const ptauFinal = path.join(BUILD_DIR, "pot14_final.ptau");
  const zkey0 = path.join(BUILD_DIR, "age_0000.zkey");
  const zkeyFinal = path.join(BUILD_DIR, "age_final.zkey");
  const vkeyPath = path.join(BUILD_DIR, "verification_key.json");

  const curve = await snarkjs.curves.getCurveFromName("bn128");
  const entropy1 = crypto.randomBytes(32).toString("hex");
  const entropy2 = crypto.randomBytes(32).toString("hex");

  await snarkjs.powersOfTau.newAccumulator(curve, 14, ptau0);
  await snarkjs.powersOfTau.contribute(ptau0, ptau1, "PrivKYC Dev Contribution", entropy1);
  await snarkjs.powersOfTau.preparePhase2(ptau1, ptauFinal);

  await snarkjs.zKey.newZKey(r1csOut, ptauFinal, zkey0);
  await snarkjs.zKey.contribute(zkey0, zkeyFinal, "PrivKYC Phase 2 Dev", entropy2);
  const vKey = await snarkjs.zKey.exportVerificationKey(zkeyFinal);
  fs.writeFileSync(vkeyPath, JSON.stringify(vKey, null, 2));

  // Cleanup intermediate setup files to keep workspace clean & minimal
  for (const tmp of [ptau0, ptau1, zkey0]) {
    if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
  }

  console.log("   Generated zkeyFinal:", zkeyFinal);
  console.log("   Generated verification_key.json:", vkeyPath);
  return { zkeyFinal, vkeyPath, vKey };
}

function publishArtifacts(wasmOut, zkeyFinal, vkeyPath) {
  console.log("3) Publishing browser & backend artifacts...");
  ensureDir(FRONTEND_ZK_DIR);
  ensureDir(BACKEND_ZK_DIR);

  fs.copyFileSync(wasmOut, path.join(FRONTEND_ZK_DIR, "age.wasm"));
  fs.copyFileSync(zkeyFinal, path.join(FRONTEND_ZK_DIR, "age_final.zkey"));
  fs.copyFileSync(vkeyPath, path.join(FRONTEND_ZK_DIR, "verification_key.json"));
  fs.copyFileSync(vkeyPath, path.join(BACKEND_ZK_DIR, "verification_key.json"));

  console.log("   Copied age.wasm, age_final.zkey, verification_key.json -> frontend/public/zk/");
  console.log("   Copied verification_key.json -> backend/zk/");
}

async function main() {
  const { r1csOut, wasmOut } = await compileAgeCircuit();
  const { zkeyFinal, vkeyPath } = await runGroth16Setup(r1csOut);
  publishArtifacts(wasmOut, zkeyFinal, vkeyPath);
  console.log("DONE — Phase 4 Circom + Groth16 artifacts ready.");
  process.exit(0);
}

main().catch((err) => {
  console.error("Build failed:", err);
  process.exit(1);
});
