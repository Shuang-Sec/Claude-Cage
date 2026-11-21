// Prepare the Linux server and installation recipe for SSH deployment.
// Default packaging builds linux/amd64 only so desktop installers stay within
// the 512 MiB in-place updater limit. Pass --arch arm64|all (or set
// CAGE_CLOUD_KIT_ARCHES) to also build linux/arm64, or supply an offline kit.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { createGzip } from "node:zlib";
import { pipeline } from "node:stream/promises";
import { fetchBuildArtifact, sha256 as digest } from "./fetch-build-artifact.mjs";
import { isMainModule } from "./is-main-module.mjs";

const SUPPORTED_ARCHES = ["amd64", "arm64"];

export function resolveArches(spec) {
  const raw = (spec ?? "amd64").trim().toLowerCase();
  if (!raw) return ["amd64"];
  if (raw === "all") return [...SUPPORTED_ARCHES];
  const result = [];
  for (const part of raw.split(",")) {
    const arch = part.trim();
    if (!arch) continue;
    if (!SUPPORTED_ARCHES.includes(arch)) {
      throw new Error(`Unsupported cloud kit architecture: ${arch} (expected amd64, arm64, or all)`);
    }
    if (!result.includes(arch)) result.push(arch);
  }
  if (!result.length) throw new Error("No cloud kit architectures specified");
  return result;
}

export function parseBundleArgs(argv, env = process.env) {
  let prefetch = false;
  let destination = "";
  let archSpec = env.CAGE_CLOUD_KIT_ARCHES ?? "amd64";
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--prefetch") {
      prefetch = true;
    } else if (arg === "--arch") {
      if (i + 1 >= argv.length) throw new Error("Missing value for --arch");
      archSpec = argv[++i];
    } else if (arg.startsWith("--arch=")) {
      archSpec = arg.slice("--arch=".length);
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown option: ${arg}`);
    } else if (!destination) {
      destination = arg;
    } else {
      throw new Error(`Unexpected argument: ${arg}`);
    }
  }
  const arches = resolveArches(archSpec);
  if (!prefetch && !destination) {
    throw new Error("Usage: node scripts/bundle-cloud-kit.mjs [--arch amd64|arm64|all] (--prefetch | <destination>)");
  }
  return { prefetch, destination, arches };
}

export function kitFilename(arch) {
  if (!SUPPORTED_ARCHES.includes(arch)) throw new Error(`Unsupported cloud kit architecture: ${arch}`);
  return `cloud-linux-${arch}.tar`;
}

export function resolveLinuxMihomo(dependencies, arch) {
  const entry = dependencies?.architectures?.[arch]?.mihomo ?? (arch === "amd64" ? dependencies?.mihomo : null);
  if (!entry || !entry.file || !entry.url || !entry.sha256) {
    throw new Error(`Missing Linux ${arch} Mihomo metadata in packaging/linux/dependencies.json`);
  }
  return entry;
}

export function resolveRuntimeArtifacts(runtime, arch) {
  const key = `linux-${arch}`;
  const list = runtime?.platforms?.[key]?.artifacts ?? (arch === "amd64" ? runtime?.artifacts : null);
  if (!Array.isArray(list) || list.length === 0) {
    throw new Error(`Missing Docker runtime artifacts for ${key} in deploy/cloud/runtime-artifacts.json`);
  }
  for (const item of list) {
    if (!item?.sha256 || !item?.file || !item?.url) {
      throw new Error(`Incomplete Docker runtime artifact metadata for ${key}`);
    }
  }
  return list;
}

export function formatEngineDownloads(artifacts) {
  return artifacts.map(a => [a.sha256, a.file, a.url].join(" ")).join("\n") + "\n";
}

export function resolveOfflineKit(arch, env = process.env) {
  if (arch === "amd64") return env.CAGE_CLOUD_KIT || "";
  if (arch === "arm64") return env.CAGE_CLOUD_KIT_ARM64 || "";
  return "";
}

export function validateOfflineKitEnv(arches, env = process.env) {
  if (env.CAGE_CLOUD_KIT && !arches.includes("amd64")) {
    throw new Error("CAGE_CLOUD_KIT targets linux/amd64; set CAGE_CLOUD_KIT_ARM64 for an offline linux/arm64 kit");
  }
  if (env.CAGE_CLOUD_KIT_ARM64 && !arches.includes("arm64")) {
    throw new Error("CAGE_CLOUD_KIT_ARM64 targets linux/arm64; pass --arch arm64|all or include arm64 in CAGE_CLOUD_KIT_ARCHES");
  }
}

async function prepareCore(arch) {
  const dependencies = JSON.parse(fs.readFileSync("packaging/linux/dependencies.json", "utf8"));
  const mihomo = resolveLinuxMihomo(dependencies, arch);
  const archive = await fetchBuildArtifact(mihomo.url, mihomo.sha256, path.resolve("_output/linux-deps", mihomo.file));
  return { archive, checksum: mihomo.sha256 };
}

async function bundleArch(destination, arch) {
  const target = path.resolve(destination, kitFilename(arch));
  fs.mkdirSync(path.dirname(target), { recursive: true });
  const offline = resolveOfflineKit(arch);
  if (offline) {
    const expected = fs.readFileSync(offline + ".sha256", "utf8").trim();
    if (!/^[a-f0-9]{64}$/.test(expected) || await digest(offline) !== expected) {
      throw Error(`Cloud deployment kit checksum mismatch (${arch})`);
    }
    fs.copyFileSync(offline, target);
  } else {
    const { archive, checksum } = await prepareCore(arch);
    const stage = fs.mkdtempSync(path.join(os.tmpdir(), `cage-bootstrap-${arch}-`));
    try {
      const version = fs.readFileSync("VERSION", "utf8").trim();
      const binary = path.join(stage, "cage");
      for (const tailnetArch of SUPPORTED_ARCHES) {
        if (!fs.existsSync(path.resolve("internal/tailnetassets/assets/cage-tailnet-linux-" + tailnetArch + ".gz"))) {
          throw Error("Build Tailscale guest assets before packaging the cloud kit");
        }
      }
      execFileSync("go", ["build", "-trimpath", "-ldflags", "-s -w -X github.com/sylvinus/agent-vm/internal/version.Version=" + version, "-o", binary, "./cmd/cage"], {
        env: { ...process.env, CGO_ENABLED: "0", GOOS: "linux", GOARCH: arch }, stdio: "inherit"
      });
      await pipeline(fs.createReadStream(binary), createGzip(), fs.createWriteStream(binary + ".gz"));
      fs.unlinkSync(binary);
      const core = path.join(stage, "mihomo.gz");
      fs.copyFileSync(archive, core);
      if (await digest(core) !== checksum) throw Error(`Linux ${arch} Mihomo checksum mismatch`);
      const recipe = path.join(stage, "deploy/cloud");
      fs.mkdirSync(recipe, { recursive: true });
      for (const name of ["Dockerfile.guest", "restore-apt-sources.sh", "build-guest.sh"]) {
        fs.copyFileSync(path.join("deploy/cloud", name), path.join(recipe, name));
      }
      fs.mkdirSync(path.join(stage, "internal/cage"), { recursive: true });
      fs.copyFileSync("internal/cage/apt-bootstrap.sh", path.join(stage, "internal/cage/apt-bootstrap.sh"));
      for (const name of ["cage-server.service", "cage-container-engine.service"]) {
        fs.copyFileSync(path.join("deploy/cloud", name), path.join(stage, name));
      }
      const runtime = JSON.parse(fs.readFileSync("deploy/cloud/runtime-artifacts.json", "utf8"));
      const artifacts = resolveRuntimeArtifacts(runtime, arch);
      fs.writeFileSync(path.join(stage, "engine-downloads"), formatEngineDownloads(artifacts));
      // Git Bash's GNU tar treats the drive letter in a Windows path as a remote host.
      const tar = process.platform === "win32" ? path.join(process.env.SystemRoot, "System32", "tar.exe") : "tar";
      execFileSync(tar, ["-cf", target, "-C", stage, "."], { env: { ...process.env, COPYFILE_DISABLE: "1" }, stdio: "inherit" });
    } finally {
      fs.rmSync(stage, { recursive: true, force: true });
    }
  }
  fs.writeFileSync(target + ".sha256", await digest(target) + "\n");
}

async function main() {
  const { prefetch, destination, arches } = parseBundleArgs(process.argv.slice(2));
  validateOfflineKitEnv(arches);
  if (prefetch) {
    for (const arch of arches) {
      if (!resolveOfflineKit(arch)) {
        console.log(`Verified cloud kit dependency (${arch}) at ${(await prepareCore(arch)).archive}`);
      }
    }
    return;
  }
  for (const arch of arches) {
    await bundleArch(destination, arch);
  }
}

if (isMainModule(import.meta.url)) {
  await main();
}
