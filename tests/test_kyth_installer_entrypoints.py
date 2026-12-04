import ast
import re
import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
INSTALLER_ROOT = ROOT / "build_files" / "kyth-installer"
INSTALLER_RS = ROOT / "src" / "kyth-installer-web" / "src-tauri" / "src"
INSTALLER_BUILD = ROOT / "installer" / "build.sh"
sys.path.insert(0, str(ROOT / "build_files" / "kyth_shared"))
sys.path.insert(0, str(INSTALLER_ROOT))

# Every program the native installer executes by absolute path, mapped to the
# Fedora package that provides it. A new tool in the Rust sources fails the
# gate below until it is mapped (so its absence from the live payload cannot
# go unnoticed) and installer/build.sh installs the package.
PROGRAM_PACKAGES = {
    "blkid": "util-linux",
    "blockdev": "util-linux",
    "findmnt": "util-linux",
    "lsblk": "util-linux",
    "mount": "util-linux",
    "sfdisk": "util-linux",
    "mkswap": "util-linux",
    "umount": "util-linux",
    "btrfs": "btrfs-progs",
    "mkfs.btrfs": "btrfs-progs",
    "cryptsetup": "cryptsetup",
    "mkfs.fat": "dosfstools",
    "e2fsck": "e2fsprogs",
    "mkfs.ext4": "e2fsprogs",
    "resize2fs": "e2fsprogs",
    "efibootmgr": "efibootmgr",
    "sgdisk": "gdisk",
    "mokutil": "mokutil",
    "ntfsfix": "ntfs-3g",
    "ntfsresize": "ntfs-3g",
    "openssl": "openssl",
    "parted": "parted",
    "restorecon": "policycoreutils",
    "useradd": "shadow-utils",
    "tpm2_pcrread": "tpm2-tools",
    "mkfs.xfs": "xfsprogs",
}

# Base-image essentials and payload-local binaries: no image layer needs to
# install these, because every Fedora base (including fedora-bootc) carries
# them or installer/build.sh builds/installs them itself. NetworkManager is
# here for nmcli: both bases ship it, so the payload must not add it.
BASE_PROVIDED_PROGRAMS = {
    "bash": "bash",
    "bootc": "bootc",
    "busctl": "systemd",
    "chmod": "coreutils",
    "chown": "coreutils",
    "cp": "coreutils",
    "kyth-installer-exec": "kyth-installer-exec",
    "localectl": "systemd",
    "mkdir": "coreutils",
    "nmcli": "NetworkManager",
    "sh": "bash",
    "sha256sum": "coreutils",
    "systemctl": "systemd",
    "systemd-cryptenroll": "systemd",
    "timedatectl": "systemd",
}

# Classified but deliberately not installed. Konsole is the terminal the shell
# launches for an interactive Wi-Fi connect: the live base ships it (the ISO
# build asserts that rather than trusting it), and the offline image needs no
# network because its image is embedded. NetworkManager is listed above as
# base-provided for nmcli.
NOT_INSTALLED_PROGRAMS = {
    "konsole": "konsole",
}


class InstallerEntrypointTests(unittest.TestCase):
    def test_python_entrypoint_compiles_and_imports_package_main(self):
        entrypoint = INSTALLER_ROOT / "kyth-installer"
        tree = ast.parse(entrypoint.read_text())
        imports_main = any(
            isinstance(node, ast.ImportFrom)
            and node.module == "kyth_installer.app"
            and any(alias.name == "main" for alias in node.names)
            for node in ast.walk(tree)
        )

        self.assertTrue(imports_main)

    def test_installer_package_imports_without_starting_browser(self):
        from kyth_installer import app, partition_cli, server  # noqa: PLC0415

        self.assertEqual(app.PORT, 7777)
        self.assertTrue(hasattr(server, "Handler"))
        self.assertTrue(callable(partition_cli.main))

    def test_desktop_launcher_shell_syntax(self):
        import subprocess  # noqa: PLC0415

        subprocess.run(
            ["bash", "-n", str(ROOT / "build_files" / "kyth-launch-installer")],
            check=True,
        )

    def test_live_image_installs_native_installer_runtime(self):
        containerfile = (ROOT / "installer" / "Containerfile").read_text()
        build_script = (ROOT / "installer" / "build.sh").read_text()

        self.assertIn("COPY --from=installer-web-builder /build/kyth-installer-shell /usr/bin/kyth-installer-shell", containerfile)
        self.assertIn("COPY --from=installer-web-builder /build/kyth-installerd /usr/bin/kyth-installerd", containerfile)
        self.assertIn("kyth-launch-installer", build_script)
        self.assertIn("kyth-installerd.service", build_script)
        self.assertNotIn("python3 -m pip install", build_script)
        self.assertNotIn("kyth-installer-package", build_script)

    def test_installer_socket_service_is_packaged_but_not_boot_enabled(self):
        unit = (ROOT / "build_files" / "kyth-installerd.service").read_text()
        build = (ROOT / "installer" / "build.sh").read_text()
        cargo = (ROOT / "src" / "kyth-installer-web" / "src-tauri" / "Cargo.toml").read_text()
        self.assertIn('name = "kyth-installerd"', cargo)
        self.assertIn("kyth-installerd.service", build)
        self.assertIn("/usr/bin/kyth-installerd", (ROOT / "installer" / "Containerfile").read_text())
        # A missing session token must fail visibly (daemon token validation
        # exits nonzero -> Restart=on-failure loop), never skip silently via
        # a path condition while the WebUI waits on the socket forever.
        conditions = [
            line for line in unit.splitlines()
            if line.startswith("ConditionPathExists=") and "session-token" in line
        ]
        self.assertEqual(conditions, [])
        self.assertIn("Restart=on-failure", unit)
        self.assertIn("User=root", unit)
        self.assertIn("Group=root", unit)
        self.assertIn("--socket-group liveuser", unit)
        self.assertNotIn("systemctl enable kyth-installerd.service", build)

    def test_installer_service_does_not_reown_launcher_session_tokens(self):
        unit = (ROOT / "build_files" / "kyth-installerd.service").read_text()
        launcher = (ROOT / "build_files" / "kyth-launch-installer").read_text()

        # The launcher places a 0600 tokens.json in a session-user-owned
        # directory below /run/kyth-installer. RuntimeDirectory on that same
        # path would recursively chown the tree to User=/Group= (root:root),
        # making the live user's token unreadable and causing an API 403.
        self.assertNotIn("RuntimeDirectory=kyth-installer", unit)
        self.assertIn('install -d -m 0750 -o root -g liveuser "${LAUNCH_DIR}"', launcher)
        self.assertIn('install -d -m 0700 -o "${session_user}" -g "${session_gid}" "${CLIENT_TOKEN_DIR}"', launcher)

    def test_installer_service_sandbox_allows_stdio_and_all_block_device_groups(self):
        unit = (ROOT / "build_files" / "kyth-installerd.service").read_text()
        device_policy = next(
            line for line in unit.splitlines() if line.startswith("DevicePolicy=")
        )
        device_allow = [
            line for line in unit.splitlines() if line.startswith("DeviceAllow=")
        ]

        # The daemon's default systemd stdin is /dev/null, and the installer
        # needs device-group matching for arbitrary disks. Path globs such as
        # /dev/nvme* are not valid DeviceAllow path selectors.
        self.assertEqual(device_policy, "DevicePolicy=closed")
        self.assertIn("DeviceAllow=block-* rw", device_allow)
        self.assertFalse(
            any(line.startswith("DeviceAllow=/dev/") and "*" in line for line in device_allow),
            "systemd DeviceAllow path entries do not support wildcards",
        )

    def test_live_payload_ships_every_program_the_installer_invokes(self):
        programs = set()
        for source in sorted(INSTALLER_RS.glob("*.rs")):
            # Test modules spawn fixtures (python3, sleep); only shipped code
            # reaches the live image.
            production = source.read_text().split("#[cfg(test)]", 1)[0]
            programs.update(
                re.findall(r'"/(?:usr/)?s?bin/([A-Za-z0-9._+_-]+)"', production)
            )

        self.assertGreater(len(programs), 20, "installer programs were not discovered")
        # Both exemption buckets switch the gate off for whatever lands in
        # them, so pin their contents: reclassifying a required tool has to
        # edit these lines and cannot pass silently.
        self.assertEqual({"konsole"}, set(NOT_INSTALLED_PROGRAMS))
        # Pin the programs, not just the packages they name: a new tool mapped
        # to an already-exempt package ("parted": "coreutils") would otherwise
        # slip through and switch the gate off for it.
        self.assertEqual(
            {
                "bash",
                "bootc",
                "busctl",
                "chmod",
                "chown",
                "cp",
                "kyth-installer-exec",
                "localectl",
                "mkdir",
                "nmcli",
                "sh",
                "sha256sum",
                "systemctl",
                "systemd-cryptenroll",
                "timedatectl",
            },
            set(BASE_PROVIDED_PROGRAMS),
        )
        mapping = {**PROGRAM_PACKAGES, **BASE_PROVIDED_PROGRAMS, **NOT_INSTALLED_PROGRAMS}
        unmapped = sorted(programs - set(mapping))
        self.assertEqual(
            [],
            unmapped,
            "map each new installer program to its providing package and install it "
            "from installer/build.sh",
        )

        build = INSTALLER_BUILD.read_text()
        self.assertIn("installer_runtime_packages=(", build)
        body = []
        for line in build.split("installer_runtime_packages=(", 1)[1].splitlines():
            if line.strip() == ")":
                break
            body.append(line.split("#", 1)[0])
        packages = set(" ".join(body).split())
        # Only genuinely required programs pull a package into the image;
        # base-provided and optional tools never do.
        required = {
            PROGRAM_PACKAGES[program]
            for program in programs
            if program in PROGRAM_PACKAGES
        }
        missing = sorted(package for package in required if package not in packages)
        self.assertEqual(
            [],
            missing,
            "the live payload must install the tools the installer executes",
        )
        # Base-provided and optional packages stay out of the ISO: no second
        # NetworkManager, and no terminal for the optional Wi-Fi step.
        for package in ("NetworkManager", "konsole", "kde-cli-tools"):
            self.assertNotIn(
                package,
                packages,
                "base-provided or optional UI packages must not grow the payload",
            )
        # The payload installs them before it installs the launcher, because
        # the launcher needs them before any UI exists.
        self.assertLess(
            build.index("installer_runtime_packages=("),
            build.index("kyth-launch-installer"),
        )

    def test_launcher_reports_failures_instead_of_exiting_silently(self):
        path = ROOT / "build_files" / "kyth-launch-installer"
        launcher = path.read_text()
        subprocess.run(["bash", "-n", str(path)], check=True)

        # A silent exit reads as "the shortcut does nothing": every failure
        # after the root re-exec must log and raise a dialog naming the log.
        self.assertIn("fail() {", launcher)
        self.assertIn('printf \'ERROR: %s\\n\' "${message}" >>"${LAUNCH_LOG}"', launcher)
        self.assertIn("kdialog --error", launcher)
        for message in (
            "could not obtain its native root session",
            "could not identify the live desktop session user",
            "unusable live session account",
            "service could not be restarted",
            "service is not running",
            "did not create its control socket",
            "window exited unexpectedly",
        ):
            self.assertIn(message, launcher)
        # is-active is true for a crashed simple service, so readiness is the
        # control socket itself, waited for with a bound.
        self.assertIn('if [ -S "${SOCKET_PATH}" ]; then', launcher)
        self.assertIn('for _ in $(/usr/bin/seq 1 50); do', launcher)

    def test_launcher_preserves_only_fixed_installer_transport_settings(self):
        launcher = (ROOT / "build_files" / "kyth-launch-installer").read_text()
        sudoers = (ROOT / "installer" / "build.sh").read_text()
        self.assertIn("KYTH_INSTALLER_SOCKET", launcher)
        self.assertNotIn("KYTH_INSTALLER_SESSION_TOKEN", launcher)
        self.assertIn("--tokens-file", launcher)
        for name in ("KYTH_INSTALLER_SOCKET", "KYTH_INSTALLER_SOCKET_GROUP", "KYTH_INSTALLER_TOKEN_FILE"):
            self.assertIn(name, sudoers)


if __name__ == "__main__":
    unittest.main()
