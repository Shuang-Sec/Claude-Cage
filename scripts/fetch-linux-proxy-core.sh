#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
arch="${CAGE_LINUX_ARCH:-amd64}"
output_path=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --arch)
      [[ $# -ge 2 ]] || { echo 'Usage: scripts/fetch-linux-proxy-core.sh [--arch amd64|arm64] [--output PATH]' >&2; exit 2; }
      arch="$2"
      shift 2
      ;;
    --output)
      [[ $# -ge 2 ]] || { echo 'Usage: scripts/fetch-linux-proxy-core.sh [--arch amd64|arm64] [--output PATH]' >&2; exit 2; }
      output_path="$2"
      shift 2
      ;;
    *)
      echo 'Usage: scripts/fetch-linux-proxy-core.sh [--arch amd64|arm64] [--output PATH]' >&2
      exit 2
      ;;
  esac
done
case "$arch" in
  amd64|arm64) ;;
  *) echo "Unsupported Linux proxy core architecture: $arch (expected amd64 or arm64)" >&2; exit 2 ;;
esac
directory="$PWD/_output/linux-deps"
mkdir -p "$directory"
target="${output_path:-$directory/mihomo}"
mkdir -p "$(dirname "$target")"
mihomo_file=""
mihomo_version=""
mihomo_source_file=""
for component in mihomo mihomoSource; do
  metadata=$(node -e '
    const d = JSON.parse(require("fs").readFileSync("packaging/linux/dependencies.json", "utf8"));
    const [component, arch] = process.argv.slice(1);
    const entry = component === "mihomo"
      ? (d.architectures && d.architectures[arch] ? d.architectures[arch].mihomo : (arch === "amd64" ? d.mihomo : null))
      : d[component];
    if (!entry || !entry.file || !entry.url || !entry.sha256) {
      console.error(`Missing ${component} metadata for Linux ${arch}`);
      process.exit(1);
    }
    console.log([entry.file, entry.url, entry.sha256, entry.version || ""].join("\t"));
  ' "$component" "$arch")
  IFS=$'\t' read -r file url checksum version_field <<< "$metadata"
  if [[ "$component" == mihomo ]]; then
    mihomo_file="$file"
    mihomo_version="$version_field"
  else
    mihomo_source_file="$file"
  fi
  archive="$directory/$file"
  node scripts/fetch-build-artifact.mjs "$url" "$checksum" "$archive"
done
[[ "$mihomo_version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Invalid Mihomo version metadata: $mihomo_version" >&2; exit 1; }
gzip -dc "$directory/$mihomo_file" > "$target.part"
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
    console.error(`Extracted Mihomo binary does not match Linux ${arch} ELF architecture.`);
    process.exit(1);
  }
' "$target.part" "$arch"
chmod 755 "$target.part"
mv "$target.part" "$target"
tar -xOf "$directory/$mihomo_source_file" "mihomo-${mihomo_version#v}/LICENSE" > "$directory/LICENSE"
cat > "$directory/NOTICE" <<EOF
Mihomo $mihomo_version, unmodified executable distributed under GPL-3.0.
Source: https://github.com/MetaCubeX/mihomo/tree/$mihomo_version
Corresponding source accompanies the Cage Linux release as $mihomo_source_file.
Binary checksum and download URL: packaging/linux/dependencies.json in Cage sources.
EOF
