#!/usr/bin/env bash
# Inputs: trusted Linux Cage build, the verified guest build directory, Docker archives.
# Set CAGE_CLOUD_ARCH=amd64 (default) or arm64; server binary, Mihomo, Docker and guest image must all match.
set -euo pipefail
cd "$(dirname "$0")/../.."
arch="${CAGE_CLOUD_ARCH:-amd64}"
case "$arch" in
  amd64|arm64) ;;
  *) echo "Unsupported CAGE_CLOUD_ARCH: $arch (expected amd64 or arm64)" >&2; exit 2 ;;
esac
: "${CAGE_SERVER_BINARY:?Specify the Linux ${arch} Cage binary}"
: "${CAGE_GUEST_BUILD:?Specify the build-guest.sh output directory}"
: "${CAGE_DOCKER_DOWNLOADS:?Specify the directory containing the two pinned Docker archives}"
sha256_check() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c "$@"
  else
    shasum -a 256 -c "$@"
  fi
}
sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}
# Reject mixed-architecture server binaries before staging any kit artifacts.
node -e '
  const fs = require("fs");
  const [file, arch] = process.argv.slice(1);
  const fd = fs.openSync(file, "r");
  const buf = Buffer.alloc(20);
  try {
    if (fs.readSync(fd, buf, 0, 20, 0) < 20) throw new Error("truncated ELF");
  } finally {
    fs.closeSync(fd);
  }
  const expected = arch === "amd64" ? 62 : 183;
  if (buf[0] !== 0x7f || buf[1] !== 0x45 || buf[2] !== 0x4c || buf[3] !== 0x46 || buf[4] !== 2 || buf[5] !== 1 || buf.readUInt16LE(18) !== expected) {
    console.error(`CAGE_SERVER_BINARY does not match Linux ${arch} ELF architecture.`);
    process.exit(1);
  }
' "$CAGE_SERVER_BINARY" "$arch"
target="${CAGE_KIT_OUTPUT:-$PWD/_output/cloud-kit}"
mkdir -p "$target"
stage=$(mktemp -d "$target/kit.XXXXXX")
trap 'rm -rf "$stage"' EXIT
(cd "$CAGE_GUEST_BUILD"; sha256_check SHA256SUMS)
grep -Exq 'sha256:[a-f0-9]{64}' "$CAGE_GUEST_BUILD/image-id"
# Verify the exported guest image architecture matches CAGE_CLOUD_ARCH.
guest_config=$(tar -xOf "$CAGE_GUEST_BUILD/cage-guest.tar" manifest.json | node -e '
  const data = JSON.parse(require("fs").readFileSync(0, "utf8"));
  if (!Array.isArray(data) || !data[0] || typeof data[0].Config !== "string") process.exit(1);
  process.stdout.write(data[0].Config);
')
tar -xOf "$CAGE_GUEST_BUILD/cage-guest.tar" "$guest_config" | node -e '
  const cfg = JSON.parse(require("fs").readFileSync(0, "utf8"));
  const arch = process.argv[1];
  if (cfg.os !== "linux" || cfg.architecture !== arch) {
    console.error(`Guest image is ${cfg.os}/${cfg.architecture}; expected linux/${arch}.`);
    process.exit(1);
  }
' "$arch"
# Verify both pinned Docker archives for $arch before expensive zstd compression
# or fetching Mihomo, so wrong-architecture archives fail fast.
while read -r digest archive; do
  [[ -f "$CAGE_DOCKER_DOWNLOADS/$archive" ]] || { echo "Missing Docker archive for linux/${arch}: $archive" >&2; exit 1; }
  cp "$CAGE_DOCKER_DOWNLOADS/$archive" "$stage/"
  (cd "$stage"; printf '%s  %s\n' "$digest" "$archive" | sha256_check -)
done < <(node -e '
  const runtime = JSON.parse(require("fs").readFileSync("./deploy/cloud/runtime-artifacts.json", "utf8"));
  const key = "linux-" + process.argv[1];
  const artifacts = runtime.platforms && runtime.platforms[key]
    ? runtime.platforms[key].artifacts
    : (key === "linux-amd64" ? runtime.artifacts : null);
  if (!Array.isArray(artifacts) || artifacts.length === 0) {
    console.error("Missing runtime artifacts for " + key);
    process.exit(1);
  }
  for (const a of artifacts) console.log(a.sha256, a.file);
' "$arch")
cp "$CAGE_GUEST_BUILD/image-id" "$stage/"
zstd -q -T2 -4 "$CAGE_GUEST_BUILD/cage-guest.tar" -o "$stage/guest.tar.zst"
cp "$CAGE_SERVER_BINARY" "$stage/cage"
bash scripts/fetch-linux-proxy-core.sh --arch "$arch" --output "$stage/mihomo"
cp deploy/cloud/*.service "$stage/"
name="cloud-linux-${arch}.tar"
COPYFILE_DISABLE=1 tar -cf "$stage/$name" -C "$stage" cage mihomo cage-container-engine.service cage-server.service image-id guest.tar.zst docker-29.9.1.tgz docker-rootless-extras-29.9.1.tgz
sha256_of "$stage/$name" > "$stage/$name.sha256"
mv "$stage/$name" "$stage/$name.sha256" "$target/"
