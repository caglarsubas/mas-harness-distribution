"""Air-gap runtime: nothing the distribution ships or runs can reach a network or a mutable reference."""

from __future__ import annotations

import ast
import errno
import io
import os
import shutil
import socket
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from planeon_distribution import signing
from planeon_distribution.airgap import MAX_ARCHIVE_BYTES, MAX_FILE_BYTES, AirgapError, export_archive, import_archive
from planeon_distribution.canonical import decode
from tests.airgap.helpers import LAYER_COUNT, evidence_map, large_release, released_fixture, tenant_trust
from tests.signing.helpers import NOW, prepare, sha

ROOT = Path(__file__).resolve().parents[2]
# Product code plus the campaign tooling under scripts/: none of it may open a network path.
SHIPPED = [*sorted((ROOT / "src/planeon_distribution").glob("*.py")), *sorted((ROOT / "cmd/harness-bundlectl").glob("*.py")), *sorted((ROOT / "scripts").glob("*.py"))]
NETWORK_MODULES = {"_socket", "_ssl", "aiohttp", "asyncio", "ftplib", "http", "httpx", "imaplib", "multiprocessing", "poplib", "requests", "smtplib", "socket", "socketserver", "ssl", "telnetlib", "urllib", "urllib3", "xmlrpc"}
# The same OS denial errnos the offline network canary accepts for each isolation backend.
DENIAL_ERRNOS = {"darwin-sandbox": {errno.EACCES, errno.EPERM}, "linux-firejail": {errno.EACCES, errno.EPERM, errno.ENETUNREACH, errno.EHOSTUNREACH}}


def imported_modules(path: Path) -> set[str]:
    modules: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            modules.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            modules.add(node.module.split(".")[0])
        elif isinstance(node, ast.Call) and dynamic_import(node.func):
            argument = node.args[0] if node.args else None
            if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
                modules.add(argument.value.split(".")[0])
            else:
                modules.add("<non-constant dynamic import>")
    return modules


def dynamic_import(function: ast.expr) -> bool:
    """``__import__(...)`` and ``importlib.import_module(...)`` count as imports of their named module."""
    if isinstance(function, ast.Name):
        return function.id == "__import__"
    return isinstance(function, ast.Attribute) and function.attr == "import_module" and isinstance(function.value, ast.Name) and function.value.id == "importlib"

# Linux creates these fallback tunnel devices in every new network namespace when their modules are loaded; they are
# down and carry no address or route, so a session holding only them and loopback still has no network.
FALLBACK_TUNNELS = {"erspan0", "gre0", "gretap0", "ip6_vti0", "ip6erspan0", "ip6gre0", "ip6gretap0", "ip6tnl0", "ip_vti0", "sit0", "tunl0"}


def only_loopback_network(route_table: Path = Path("/proc/net/route")) -> bool:
    """True when the session has no usable interface besides loopback (fails closed on anything else)."""
    try:
        names = {name for _, name in socket.if_nameindex()}
    except OSError:
        # A netlink filter can refuse the interface list; then the main IPv4 table must hold only its header line.
        try:
            return len(route_table.read_text(encoding="ascii").splitlines()) == 1
        except (OSError, UnicodeError):
            return False
    return "lo" in names and names - {"lo"} <= FALLBACK_TUNNELS


def strings(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [item for key, child in value.items() for item in (*strings(key), *strings(child))]
    if isinstance(value, list):
        return [item for child in value for item in strings(child)]
    return []


class AirgapRuntimeTests(unittest.TestCase):
    def test_shipped_code_imports_no_network_module(self) -> None:
        self.assertGreater(len(SHIPPED), 15)
        for path in SHIPPED:
            with self.subTest(path=path.relative_to(ROOT).as_posix()):
                self.assertEqual(imported_modules(path) & (NETWORK_MODULES | {"<non-constant dynamic import>"}), set())

    def test_external_signing_tool_runs_offline_with_a_closed_environment(self) -> None:
        calls: list[tuple[list[str], dict[str, str]]] = []
        real_run = subprocess.run

        def recording_run(command: list[str], *args: object, **kwargs: object) -> subprocess.CompletedProcess[bytes]:
            calls.append((list(command), dict(kwargs["env"])))
            return real_run(command, *args, **kwargs)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fixture = prepare(root)
            with mock.patch.object(signing.subprocess, "run", recording_run):
                signing.sign_candidate(fixture["bundle"], fixture["approvalPath"], fixture["approvalBundle"], fixture["trustPath"], fixture["publicKeys"], fixture["releaseId"], fixture["releasePrivate"], root / "signed", NOW, minimum_sequence=1)
                signing.verify_signed_release(root / "signed", NOW)
        self.assertTrue(calls)
        operations = {command[1] for command, _ in calls}
        self.assertEqual(operations, {"sign-blob", "verify-blob"})
        for command, environment in calls:
            with self.subTest(command=command[1]):
                self.assertEqual(command[0], str(signing.COSIGN))
                self.assertFalse(any("://" in argument for argument in command))
                if command[1] == "sign-blob":
                    self.assertIn("--tlog-upload=false", command)
                    self.assertIn("--use-signing-config=false", command)
                else:
                    self.assertIn("--offline", command)
                    self.assertIn("--insecure-ignore-tlog", command)
                self.assertLessEqual(set(environment), {"COSIGN_PASSWORD", "HOME", "PATH"})
                self.assertEqual(environment["PATH"], "/opt/planeon/bin:/usr/bin:/bin")

    def test_imported_release_holds_no_remote_or_mutable_reference(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            released = released_fixture(root)
            archive = root / "transfer.tar"
            exported = export_archive(released, evidence_map(root, released), archive, NOW)
            imported = root / "imported"
            import_archive(archive, exported["archiveDigest"], imported, NOW, tenant_trust=tenant_trust(root))
            documents = sorted(path for path in imported.rglob("*.json") if path.is_file())
            self.assertGreater(len(documents), 10)
            for path in documents:
                # Cosign's sigstore bundles are valid JSON but not this repository's canonical form.
                values = strings(decode(path.read_bytes(), require_canonical=False))
                with self.subTest(path=path.relative_to(imported).as_posix()):
                    self.assertFalse([value for value in values if "://" in value or ":latest" in value.casefold()])

    def test_outbound_connection_is_denied_by_the_os_inside_the_offline_session(self) -> None:
        backend = os.environ.get("HARNESS_OFFLINE_BACKEND", "")
        if os.environ.get("HARNESS_OFFLINE_ENFORCED") != "1" or backend not in DENIAL_ERRNOS:
            self.skipTest("runs only inside the OS-enforced offline session; never probes an open network")
        if backend == "linux-firejail":
            # Unreachable errnos are accepted on this backend, so prove the session itself has no network: a host
            # without a route outside the sandbox would otherwise return the same errno.
            self.assertTrue(only_loopback_network(), "a usable non-loopback interface is present")
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
                client.settimeout(0.5)
                # TEST-NET-1 (RFC 5737): never a real host.
                result = client.connect_ex(("192.0.2.1", 443))
        except OSError as exc:
            result = exc.errno
        self.assertIn(result, DENIAL_ERRNOS[backend])

    def test_loopback_rule_allows_fallback_tunnels_and_refuses_real_interfaces(self) -> None:
        """Exercises the firejail-only rule on any host, without touching the network."""
        cases = {("lo",): True, ("lo", "sit0", "tunl0", "ip6tnl0"): True, ("lo", "eth0"): False, ("sit0",): False, ("lo", "tunl0", "wlan0"): False}
        for names, expected in cases.items():
            with self.subTest(names=names), mock.patch.object(socket, "if_nameindex", return_value=list(enumerate(names, 1))):
                self.assertIs(only_loopback_network(), expected)
        with tempfile.TemporaryDirectory() as directory:
            header = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
            table = Path(directory) / "route"
            with mock.patch.object(socket, "if_nameindex", side_effect=OSError(errno.EPERM, "netlink filtered")):
                table.write_text(header, encoding="ascii")
                self.assertTrue(only_loopback_network(table))
                table.write_text(header + "eth0\t00000000\t0102A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n", encoding="ascii")
                self.assertFalse(only_loopback_network(table))
                self.assertFalse(only_loopback_network(Path(directory) / "missing"))


class LargeTransferTests(unittest.TestCase):
    def test_release_archive_over_four_mib_exports_and_imports(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            released, evidence, tenant = large_release(root)
            archive = root / "transfer.tar"
            exported = export_archive(released, evidence, archive, NOW)
            size = archive.stat().st_size
            self.assertGreater(size, MAX_FILE_BYTES)
            self.assertLessEqual(size, MAX_ARCHIVE_BYTES)
            receipt = import_archive(archive, exported["archiveDigest"], root / "imported", NOW, tenant_trust=tenant)
            self.assertEqual(receipt["state"], "VERIFIED_IMPORT")
            self.assertEqual(len(list((root / "imported/payload/bundle/oci/blobs/sha256").iterdir())), 3 + LAYER_COUNT)

    def test_member_over_the_file_limit_is_refused_inside_an_admissible_archive(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "member.tar"
            data = b"\0" * (MAX_FILE_BYTES + 1)
            info = tarfile.TarInfo("payload/large")
            info.size, info.mode, info.mtime, info.uid, info.gid, info.uname, info.gname = len(data), 0o644, 0, 0, 0, "", ""
            with tarfile.open(path, "w", format=tarfile.USTAR_FORMAT) as archive:
                archive.addfile(info, io.BytesIO(data))
            self.assertLess(path.stat().st_size, MAX_ARCHIVE_BYTES)
            with self.assertRaisesRegex(AirgapError, "ARCHIVE_FILE_TOO_LARGE"):
                import_archive(path, sha(path.read_bytes()), Path(directory) / "imported", NOW, tenant_trust=Path(directory) / "tenant-trust/trust-bundle.json")


if __name__ == "__main__":
    unittest.main()
