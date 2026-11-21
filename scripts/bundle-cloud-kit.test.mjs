import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import {
  formatEngineDownloads,
  kitFilename,
  parseBundleArgs,
  resolveArches,
  resolveLinuxMihomo,
  resolveOfflineKit,
  resolveRuntimeArtifacts,
  validateOfflineKitEnv,
} from './bundle-cloud-kit.mjs';

const SHA256_RE = /^[a-f0-9]{64}$/;

test('default bundle args target amd64 only to respect installer size limits', () => {
  const parsed = parseBundleArgs(['/tmp/resources'], {});
  assert.deepEqual(parsed, { prefetch: false, destination: '/tmp/resources', arches: ['amd64'] });

  const prefetch = parseBundleArgs(['--prefetch'], {});
  assert.deepEqual(prefetch, { prefetch: true, destination: '', arches: ['amd64'] });
});

test('parseBundleArgs supports arm64, all, comma lists and env override', () => {
  assert.deepEqual(parseBundleArgs(['--arch', 'arm64', '/tmp/out'], {}).arches, ['arm64']);
  assert.deepEqual(parseBundleArgs(['--arch=all', '--prefetch'], {}).arches, ['amd64', 'arm64']);
  assert.deepEqual(parseBundleArgs(['--arch=arm64,amd64,arm64', '/tmp/out'], {}).arches, ['arm64', 'amd64']);
  assert.deepEqual(parseBundleArgs(['/tmp/out'], { CAGE_CLOUD_KIT_ARCHES: 'arm64' }).arches, ['arm64']);
  // Explicit --arch overrides environment default.
  assert.deepEqual(parseBundleArgs(['--arch', 'amd64', '/tmp/out'], { CAGE_CLOUD_KIT_ARCHES: 'arm64' }).arches, ['amd64']);
});

test('parseBundleArgs and resolveArches reject invalid architectures and options', () => {
  assert.throws(() => resolveArches('riscv64'), /Unsupported cloud kit architecture/);
  assert.throws(() => parseBundleArgs(['--arch'], {}), /Missing value/);
  assert.throws(() => parseBundleArgs(['--unknown', '/tmp/out'], {}), /Unknown option/);
  assert.throws(() => parseBundleArgs([], {}), /Usage:/);
  assert.throws(() => kitFilename('riscv64'), /Unsupported cloud kit architecture/);
});

test('repository Linux dependencies and cloud runtime manifests are consistent for amd64 and arm64', async () => {
  const dependencies = JSON.parse(await readFile(new URL('../packaging/linux/dependencies.json', import.meta.url), 'utf8'));
  const runtime = JSON.parse(await readFile(new URL('../deploy/cloud/runtime-artifacts.json', import.meta.url), 'utf8'));

  const amd64Mihomo = resolveLinuxMihomo(dependencies, 'amd64');
  const arm64Mihomo = resolveLinuxMihomo(dependencies, 'arm64');
  assert.deepEqual(amd64Mihomo, dependencies.mihomo);
  assert.match(amd64Mihomo.sha256, SHA256_RE);
  assert.match(arm64Mihomo.sha256, SHA256_RE);
  assert.match(amd64Mihomo.url, /amd64/);
  assert.match(arm64Mihomo.url, /arm64/);
  assert.notEqual(amd64Mihomo.sha256, arm64Mihomo.sha256);

  const amd64Docker = resolveRuntimeArtifacts(runtime, 'amd64');
  const arm64Docker = resolveRuntimeArtifacts(runtime, 'arm64');
  assert.deepEqual(amd64Docker, runtime.artifacts);
  assert.equal(amd64Docker.length, 2);
  assert.equal(arm64Docker.length, 2);
  for (const item of amd64Docker) {
    assert.match(item.sha256, SHA256_RE);
    assert.match(item.url, /\/x86_64\//);
  }
  for (const item of arm64Docker) {
    assert.match(item.sha256, SHA256_RE);
    assert.match(item.url, /\/aarch64\//);
  }

  const lines = formatEngineDownloads(arm64Docker).trimEnd().split('\n');
  assert.equal(lines.length, 2);
  for (const line of lines) {
    const parts = line.split(' ');
    assert.equal(parts.length, 3);
    assert.match(parts[0], SHA256_RE);
    assert.match(parts[1], /^docker-.*\.tgz$/);
    assert.match(parts[2], /^https:\/\/download\.docker\.com\/linux\/static\/stable\/aarch64\//);
  }
});

test('offline kit resolution keeps amd64 and arm64 paths separate', () => {
  const env = {
    CAGE_CLOUD_KIT: '/tmp/cloud-linux-amd64.tar',
    CAGE_CLOUD_KIT_ARM64: '/tmp/cloud-linux-arm64.tar',
  };
  assert.equal(resolveOfflineKit('amd64', env), '/tmp/cloud-linux-amd64.tar');
  assert.equal(resolveOfflineKit('arm64', env), '/tmp/cloud-linux-arm64.tar');
  assert.equal(kitFilename('amd64'), 'cloud-linux-amd64.tar');
  assert.equal(kitFilename('arm64'), 'cloud-linux-arm64.tar');
});

test('validateOfflineKitEnv fails closed when an offline kit env var targets an unselected architecture', () => {
  assert.throws(
    () => validateOfflineKitEnv(['arm64'], { CAGE_CLOUD_KIT: '/tmp/cloud-linux-amd64.tar' }),
    /CAGE_CLOUD_KIT targets linux\/amd64/,
  );
  assert.throws(
    () => validateOfflineKitEnv(['amd64'], { CAGE_CLOUD_KIT_ARM64: '/tmp/cloud-linux-arm64.tar' }),
    /CAGE_CLOUD_KIT_ARM64 targets linux\/arm64/,
  );
  assert.doesNotThrow(() => validateOfflineKitEnv(['amd64'], { CAGE_CLOUD_KIT: '/tmp/cloud-linux-amd64.tar' }));
  assert.doesNotThrow(() => validateOfflineKitEnv(['arm64'], { CAGE_CLOUD_KIT_ARM64: '/tmp/cloud-linux-arm64.tar' }));
  assert.doesNotThrow(() => validateOfflineKitEnv(['amd64', 'arm64'], {
    CAGE_CLOUD_KIT: '/tmp/cloud-linux-amd64.tar',
    CAGE_CLOUD_KIT_ARM64: '/tmp/cloud-linux-arm64.tar',
  }));
});
