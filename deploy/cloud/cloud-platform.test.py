"""Verify cloud ARM64/AMD64 platform gates, lifecycle probe/ELF/retry checks, and pack-kit guards."""

import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import tarfile
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
BUILD_SCRIPT = REPO_ROOT / "deploy/cloud/build-guest.sh"
LIFECYCLE_SCRIPT = REPO_ROOT / "deploy/cloud/lifecycle.sh"
PACK_SCRIPT = REPO_ROOT / "deploy/cloud/pack-kit.sh"
ENGINE_UNIT = REPO_ROOT / "deploy/cloud/cage-container-engine.service"
RUNTIME_MANIFEST = REPO_ROOT / "deploy/cloud/runtime-artifacts.json"
LINUX_DEPS_MANIFEST = REPO_ROOT / "packaging/linux/dependencies.json"
ENGINE_MARKER = "CAGE_TEST_ENGINE_REACHED"


def make_elf_stub(machine: int) -> bytes:
    """Return a minimal 64-bit little-endian ELF header with the requested e_machine."""
    header = bytearray(64)
    header[0:4] = b"\x7fELF"
    header[4] = 2  # ELFCLASS64
    header[5] = 1  # ELFDATA2LSB
    header[6] = 1  # EV_CURRENT
    struct.pack_into("<H", header, 16, 2)  # ET_EXEC
    struct.pack_into("<H", header, 18, machine)
    return bytes(header)


def make_tar_bytes(entries: dict[str, bytes], compressed: bool = False) -> bytes:
    buf = io.BytesIO()
    mode = "w:gz" if compressed else "w"
    with tarfile.open(fileobj=buf, mode=mode) as tf:
        for name, data in entries.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o755
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class CloudConfigContractTests(unittest.TestCase):
    def test_engine_unit_sets_br_netfilter_compat_while_keeping_userland_proxy_disabled(self):
        text = ENGINE_UNIT.read_text(encoding="utf-8")
        self.assertIn("Environment=DOCKER_IGNORE_BR_NETFILTER_ERROR=1", text)
        self.assertIn("--userland-proxy=false", text)
        self.assertIn("--bridge=none", text)

    def test_lifecycle_uses_dynamic_arch_for_mirrors_preflight_od_and_elf_checks(self):
        text = LIFECYCLE_SCRIPT.read_text(encoding="utf-8")
        self.assertNotIn("static/stable/x86_64/$name", text)
        self.assertNotIn("binary-amd64/Packages.xz", text)
        self.assertIn("static/stable/$docker_arch/$name", text)
        self.assertIn("binary-$host_arch/Packages.xz", text)
        self.assertIn("check_elf_arch", text)
        self.assertIn("flock od; do", text)
        # Ensure kit-id is only recorded after architecture checks pass.
        self.assertLess(text.index("check_elf_arch \"$stage/$name\""), text.index('> "$root/kit-id"'))

    def test_manifests_keep_backward_compatible_amd64_and_pinned_arm64(self):
        runtime = json.loads(RUNTIME_MANIFEST.read_text(encoding="utf-8"))
        self.assertEqual(runtime["artifacts"], runtime["platforms"]["linux-amd64"]["artifacts"])
        arm64_artifacts = runtime["platforms"]["linux-arm64"]["artifacts"]
        self.assertEqual(len(arm64_artifacts), 2)
        for item in arm64_artifacts:
            self.assertIn("/aarch64/", item["url"])
            self.assertEqual(len(item["sha256"]), 64)

        deps = json.loads(LINUX_DEPS_MANIFEST.read_text(encoding="utf-8"))
        self.assertEqual(deps["mihomo"], deps["architectures"]["amd64"]["mihomo"])
        arm64_mihomo = deps["architectures"]["arm64"]["mihomo"]
        self.assertIn("linux-arm64", arm64_mihomo["file"])
        self.assertEqual(len(arm64_mihomo["sha256"]), 64)


@unittest.skipIf(os.name == "nt", "POSIX shell stub execution requires Linux/macOS")
class BuildGuestPlatformTests(unittest.TestCase):
    def run_platform(self, system: str, architecture: str) -> subprocess.CompletedProcess:
        with tempfile.TemporaryDirectory(prefix="cage-platform-") as directory:
            root = Path(directory)
            commands = root / "bin"
            commands.mkdir()
            fixtures = {
                "uname": (
                    '#!/bin/sh\ncase "$1" in\n'
                    '  -s) printf "%s\\n" "$CAGE_TEST_SYSTEM" ;;\n'
                    '  -m) printf "%s\\n" "$CAGE_TEST_ARCH" ;;\n'
                    '  *) exit 2 ;;\nesac\n'
                ),
                "cage": "#!/bin/sh\nexit 2\n",
                "docker": f"#!/bin/sh\nprintf '%s\\n' '{ENGINE_MARKER}' >&2\nexit 17\n",
            }
            for name, script in fixtures.items():
                path = commands / name
                path.write_text(script, encoding="utf-8")
                path.chmod(0o700)

            env = {
                "PATH": os.pathsep.join((str(commands), os.defpath)),
                "CAGE_TEST_SYSTEM": system,
                "CAGE_TEST_ARCH": architecture,
                "CAGE_SERVER_BINARY": str(commands / "cage"),
                "CAGE_CONTAINER_ENGINE": str(commands / "docker"),
                "CAGE_IMAGE_BUILD_DIR": str(root / "evidence"),
                "DOCKER_HOST": f"unix://{root / 'docker.sock'}",
            }
            return subprocess.run(
                ["bash", str(BUILD_SCRIPT)],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )

    def test_linux_arm64_reaches_engine_validation(self):
        result = self.run_platform("Linux", "aarch64")
        self.assertIn(ENGINE_MARKER, result.stderr)

    def test_linux_amd64_reaches_engine_validation(self):
        result = self.run_platform("Linux", "x86_64")
        self.assertIn(ENGINE_MARKER, result.stderr)

    def assert_platform_rejected(self, system: str, architecture: str):
        result = self.run_platform(system, architecture)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(ENGINE_MARKER, result.stderr)
        self.assertIn("Build the guest image on ", result.stderr)

    def test_unsupported_linux_architecture_does_not_touch_engine(self):
        self.assert_platform_rejected("Linux", "riscv64")

    def test_non_linux_does_not_touch_engine(self):
        for architecture in ("x86_64", "aarch64"):
            with self.subTest(architecture=architecture):
                self.assert_platform_rejected("Darwin", architecture)


@unittest.skipIf(os.name == "nt", "POSIX shell stub execution requires Linux/macOS")
class LifecycleAndPackKitTests(unittest.TestCase):
    def run_lifecycle_arch_helpers(
        self,
        system: str,
        arch: str,
        elf_bytes: bytes | None = None,
        as_symlink: bool = False,
    ):
        script_body = LIFECYCLE_SCRIPT.read_text(encoding="utf-8")
        start = script_body.index("arch_info()")
        end = script_body.index("preflight()")
        helper_src = script_body[start:end]
        with tempfile.TemporaryDirectory(prefix="cage-lifecycle-") as directory:
            root = Path(directory)
            commands = root / "bin"
            commands.mkdir()
            uname_path = commands / "uname"
            uname_path.write_text(
                '#!/bin/sh\ncase "$1" in\n'
                '  -s) printf "%s\\n" "$CAGE_TEST_SYSTEM" ;;\n'
                '  -m) printf "%s\\n" "$CAGE_TEST_ARCH" ;;\n'
                '  *) exit 2 ;;\nesac\n',
                encoding="utf-8",
            )
            uname_path.chmod(0o700)
            target = root / "sample.bin"
            if elf_bytes is not None:
                if as_symlink:
                    real = root / "real.bin"
                    real.write_bytes(elf_bytes)
                    target.symlink_to(real)
                else:
                    target.write_bytes(elf_bytes)
            runner = (
                "set -eu\n"
                + helper_src
                + '\narch_info || exit 61\n'
                + 'printf "missing:%s|%s\\n" "$host_arch" "$docker_arch"\n'
            )
            if elf_bytes is not None:
                runner += f'check_elf_arch "{target}" || exit 78\nprintf "ELF_OK\\n"\n'
            env = {
                "PATH": os.pathsep.join((str(commands), os.defpath)),
                "CAGE_TEST_SYSTEM": system,
                "CAGE_TEST_ARCH": arch,
            }
            return subprocess.run(
                ["bash", "-c", runner],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )

    def test_lifecycle_arch_info_and_elf_matching(self):
        ok_arm64 = self.run_lifecycle_arch_helpers("Linux", "aarch64", make_elf_stub(183))
        self.assertEqual(ok_arm64.returncode, 0, ok_arm64.stderr)
        self.assertIn("missing:arm64|aarch64", ok_arm64.stdout)
        self.assertIn("ELF_OK", ok_arm64.stdout)

        ok_amd64 = self.run_lifecycle_arch_helpers("Linux", "x86_64", make_elf_stub(62))
        self.assertEqual(ok_amd64.returncode, 0, ok_amd64.stderr)
        self.assertIn("missing:amd64|x86_64", ok_amd64.stdout)
        self.assertIn("ELF_OK", ok_amd64.stdout)

        mismatch_arm = self.run_lifecycle_arch_helpers("Linux", "aarch64", make_elf_stub(62))
        self.assertEqual(mismatch_arm.returncode, 78)

        mismatch_amd = self.run_lifecycle_arch_helpers("Linux", "x86_64", make_elf_stub(183))
        self.assertEqual(mismatch_amd.returncode, 78)

        symlink_reject = self.run_lifecycle_arch_helpers("Linux", "aarch64", make_elf_stub(183), as_symlink=True)
        self.assertEqual(symlink_reject.returncode, 78)

        truncated_reject = self.run_lifecycle_arch_helpers("Linux", "aarch64", b"\x7fELF")
        self.assertEqual(truncated_reject.returncode, 78)

        rejected = self.run_lifecycle_arch_helpers("Linux", "riscv64")
        self.assertEqual(rejected.returncode, 61)

    def test_lifecycle_delegation_exit_77_remains_separate_from_arch_mismatch_78(self):
        script_body = LIFECYCLE_SCRIPT.read_text(encoding="utf-8")
        start = script_body.index("delegated()")
        end = script_body.index("arch_info()")
        delegated_src = script_body[start:end]
        with tempfile.TemporaryDirectory(prefix="cage-delegated-") as directory:
            root = Path(directory)
            commands = root / "bin"
            commands.mkdir()
            cgroup_root = root / "cgroup"
            group_dir = cgroup_root / "user.slice/user-1000.slice/user@1000.service"
            group_dir.mkdir(parents=True)
            systemctl = commands / "systemctl"
            systemctl.write_text('#!/bin/sh\nprintf "/user.slice/user-1000.slice/user@1000.service\\n"\n', encoding="utf-8")
            systemctl.chmod(0o700)

            env = {
                "PATH": os.pathsep.join((str(commands), os.defpath)),
                "CGROUP_FS_ROOT": str(cgroup_root),
            }
            runner = "set -eu\n" + delegated_src + "\ndelegated || exit 77\nprintf 'DELEGATED_OK\\n'\n"

            # Missing cpu controller must exit 77 (upstream behavior).
            (group_dir / "cgroup.controllers").write_text("memory pids\n", encoding="utf-8")
            res_missing = subprocess.run(["bash", "-c", runner], env=env, capture_output=True, text=True, timeout=10, check=False)
            self.assertEqual(res_missing.returncode, 77)

            # Complete cpu memory pids delegation passes.
            (group_dir / "cgroup.controllers").write_text("cpuset cpu io memory pids\n", encoding="utf-8")
            res_ok = subprocess.run(["bash", "-c", runner], env=env, capture_output=True, text=True, timeout=10, check=False)
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
            self.assertIn("DELEGATED_OK", res_ok.stdout)

    def test_lifecycle_mismatch_exit_78_leaves_no_kit_id_and_allows_retry(self):
        # Replace only host-kernel preflight checks so the real probe/install
        # state machine runs identically in headless CI containers without
        # systemd user sessions, /dev/fuse, /dev/net/tun, or 7 GiB free space.
        script_body = LIFECYCLE_SCRIPT.read_text(encoding="utf-8")
        pre_start = script_body.index("preflight() {")
        pre_end = script_body.index("vacant() {")
        stubbed_preflight = (
            "preflight() {\n"
            '  arch_info && [[ $(id -u) != 0 ]] || exit 61\n'
            '  [[ "$config" =~ ^/[a-zA-Z0-9._/-]+$ && "$config" != *\x27/../\x27* && "$profile" != / ]] || exit 64\n'
            "}\n"
        )
        harness_script = script_body[:pre_start] + stubbed_preflight + script_body[pre_end:]

        with tempfile.TemporaryDirectory(prefix="cage-lifecycle-retry-") as directory:
            root = Path(directory)
            commands = root / "bin"
            commands.mkdir()
            home = root / "home"
            home.mkdir()
            config_path = home / "profile" / "config.json"
            cloud_root = config_path.parent / "cloud-host"

            stubs = {
                "uname": (
                    '#!/bin/sh\ncase "$1" in\n'
                    '  -s) printf "Linux\\n" ;;\n'
                    '  -m) printf "aarch64\\n" ;;\n'
                    '  *) exit 2 ;;\nesac\n'
                ),
                "df": '#!/bin/sh\nprintf "Filesystem 1024-blocks Used Available Capacity Mounted\\n"\nprintf "tmpfs 99999999 0 99999999 0%% /\\n"\n',
                "systemctl": (
                    '#!/bin/sh\n'
                    'case "$*" in\n'
                    '  *daemon-reload*) exit 0 ;;\n'
                    '  *start*) exit 1 ;;\n'
                    '  *) exit 0 ;;\n'
                    'esac\n'
                ),
            }
            for name, content in stubs.items():
                p = commands / name
                p.write_text(content, encoding="utf-8")
                p.chmod(0o700)

            env = {
                "PATH": os.pathsep.join((str(commands), os.defpath)),
                "HOME": str(home),
            }

            def run_action(action: str, extra: list[str] | None = None, stdin_bytes: bytes | None = None):
                args = ["bash", "-c", harness_script, "cage-cloud", action, "cage", str(config_path)]
                if extra:
                    args.extend(extra)
                return subprocess.run(
                    args,
                    input=stdin_bytes,
                    env=env,
                    capture_output=True,
                    timeout=15,
                    check=False,
                )

            # 1. Probe reports missing:arm64 on an empty directory.
            probe1 = run_action("probe")
            self.assertEqual(probe1.returncode, 0, probe1.stderr.decode("utf-8", "replace"))
            self.assertEqual(probe1.stdout.decode("utf-8"), "missing:arm64")

            # 2. Wrong-arch online kit (amd64 ELF on aarch64) must fail with 78 and write NO kit-id or bin/.
            amd_online_kit = make_tar_bytes({
                "engine-downloads": b"deadbeef docker-29.9.1.tgz https://example.invalid/docker-29.9.1.tgz\n",
                "cage.gz": gzip.compress(make_elf_stub(62)),
                "mihomo.gz": gzip.compress(make_elf_stub(62)),
            })
            amd_online_digest = hashlib.sha256(amd_online_kit).hexdigest()
            res_online_bad = run_action("install", [amd_online_digest], amd_online_kit)
            self.assertEqual(res_online_bad.returncode, 78, res_online_bad.stderr.decode("utf-8", "replace"))
            self.assertFalse((cloud_root / "kit-id").exists(), "exit 78 must not record sticky kit-id")
            self.assertFalse((cloud_root / "bin").exists(), "exit 78 must not create bin directory")

            # 3. Probe on the same directory must still succeed with missing:arm64 (not exit 65).
            probe2 = run_action("probe")
            self.assertEqual(probe2.returncode, 0, probe2.stderr.decode("utf-8", "replace"))
            self.assertEqual(probe2.stdout.decode("utf-8"), "missing:arm64")

            # 4. Offline kit with matching cage/mihomo but wrong-arch docker binaries must also exit 78 with no kit-id.
            bad_docker_tgz = make_tar_bytes({"docker/docker": make_elf_stub(62), "docker/dockerd": make_elf_stub(62)}, compressed=True)
            bad_offline_kit = make_tar_bytes({
                "cage": make_elf_stub(183),
                "mihomo": make_elf_stub(183),
                "cage-container-engine.service": b"[Service]\nExecStart=/bin/true\n",
                "cage-server.service": b"[Service]\nExecStart=/bin/true\n",
                "docker-29.9.1.tgz": bad_docker_tgz,
            })
            bad_offline_digest = hashlib.sha256(bad_offline_kit).hexdigest()
            res_offline_bad = run_action("install", [bad_offline_digest], bad_offline_kit)
            self.assertEqual(res_offline_bad.returncode, 78, res_offline_bad.stderr.decode("utf-8", "replace"))
            self.assertFalse((cloud_root / "kit-id").exists(), "wrong-arch docker in offline kit must not record kit-id")
            self.assertFalse((cloud_root / "engine").exists(), "wrong-arch docker in offline kit must not create engine dir")

            # 5. Retrying the SAME directory with a matching arm64 offline kit must pass architecture checks
            #    (never blocked by exit 65/78), record kit-id, install bin/ and engine/tools/, and reach systemctl start (exit 70).
            good_docker_tgz = make_tar_bytes({"docker/docker": make_elf_stub(183), "docker/dockerd": make_elf_stub(183)}, compressed=True)
            good_offline_kit = make_tar_bytes({
                "cage": make_elf_stub(183),
                "mihomo": make_elf_stub(183),
                "cage-container-engine.service": b"[Service]\nExecStart=/bin/true\n",
                "cage-server.service": b"[Service]\nExecStart=/bin/true\n",
                "docker-29.9.1.tgz": good_docker_tgz,
            })
            good_offline_digest = hashlib.sha256(good_offline_kit).hexdigest()
            res_retry_ok = run_action("install", [good_offline_digest], good_offline_kit)
            self.assertEqual(res_retry_ok.returncode, 70, res_retry_ok.stderr.decode("utf-8", "replace"))
            self.assertEqual((cloud_root / "kit-id").read_text(encoding="utf-8"), good_offline_digest)
            self.assertTrue((cloud_root / "bin/cage").is_file())
            self.assertTrue((cloud_root / "bin/mihomo").is_file())
            self.assertTrue((cloud_root / "engine/tools/.complete").is_file())

    def test_pack_kit_rejects_mismatched_binary_guest_image_and_docker_archives(self):
        with tempfile.TemporaryDirectory(prefix="cage-pack-guard-") as directory:
            root = Path(directory)
            amd_bin = root / "cage-amd64"
            arm_bin = root / "cage-arm64"
            amd_bin.write_bytes(make_elf_stub(62))
            arm_bin.write_bytes(make_elf_stub(183))
            amd_bin.chmod(0o700)
            arm_bin.chmod(0o700)

            def make_guest_dir(name: str, arch: str) -> Path:
                guest_dir = root / name
                guest_dir.mkdir()
                config_bytes = json.dumps({"os": "linux", "architecture": arch}).encode("utf-8")
                manifest_bytes = json.dumps([{"Config": "cfg.json", "Layers": []}]).encode("utf-8")
                guest_tar = guest_dir / "cage-guest.tar"
                guest_tar.write_bytes(make_tar_bytes({"manifest.json": manifest_bytes, "cfg.json": config_bytes}))
                tar_hash = hashlib.sha256(guest_tar.read_bytes()).hexdigest()
                (guest_dir / "SHA256SUMS").write_text(f"{tar_hash}  cage-guest.tar\n", encoding="utf-8")
                (guest_dir / "image-id").write_text(f"sha256:{'a' * 64}\n", encoding="utf-8")
                return guest_dir

            guest_amd64 = make_guest_dir("guest-amd64", "amd64")
            guest_arm64 = make_guest_dir("guest-arm64", "arm64")

            downloads = root / "docker-downloads"
            downloads.mkdir()
            # Populate wrong-content Docker archives to verify fast SHA-256 mismatch before zstd/network.
            (downloads / "docker-29.9.1.tgz").write_bytes(b"not-matching-arm64-docker")
            (downloads / "docker-rootless-extras-29.9.1.tgz").write_bytes(b"not-matching-arm64-extras")

            base_env = os.environ.copy()
            base_env.update({
                "CAGE_CLOUD_ARCH": "arm64",
                "CAGE_DOCKER_DOWNLOADS": str(downloads),
                "CAGE_KIT_OUTPUT": str(root / "out"),
            })

            # 1. amd64 server binary must be rejected when CAGE_CLOUD_ARCH=arm64.
            res_bin = subprocess.run(
                ["bash", str(PACK_SCRIPT)],
                env=dict(base_env, CAGE_SERVER_BINARY=str(amd_bin), CAGE_GUEST_BUILD=str(guest_amd64)),
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertNotEqual(res_bin.returncode, 0)
            self.assertIn("does not match Linux arm64 ELF", res_bin.stderr)

            # 2. arm64 server binary with amd64 guest image must be rejected.
            res_img = subprocess.run(
                ["bash", str(PACK_SCRIPT)],
                env=dict(base_env, CAGE_SERVER_BINARY=str(arm_bin), CAGE_GUEST_BUILD=str(guest_amd64)),
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertNotEqual(res_img.returncode, 0)
            self.assertIn("expected linux/arm64", res_img.stderr)

            # 3. arm64 server binary + arm64 guest image with wrong Docker archive must fail fast on checksum.
            res_docker = subprocess.run(
                ["bash", str(PACK_SCRIPT)],
                env=dict(base_env, CAGE_SERVER_BINARY=str(arm_bin), CAGE_GUEST_BUILD=str(guest_arm64)),
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertNotEqual(res_docker.returncode, 0)
            self.assertIn("FAILED", res_docker.stdout + res_docker.stderr)
            self.assertFalse((root / "out/cloud-linux-arm64.tar").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
