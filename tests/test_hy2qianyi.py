"""HY2 migration tests. All addresses and credentials below are fixtures."""
import base64
import contextlib
import copy
from dataclasses import asdict
import datetime as dt
from io import BytesIO
import os
from pathlib import Path
import queue
import re
import shlex
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from urllib.parse import quote

# Only the Windows test interpreter lacks fcntl; no test acquires OS locks.
if os.name == "nt":
    from types import ModuleType
    sys.modules.setdefault("fcntl", ModuleType("fcntl"))

import hy2qianyi as q


def node(tag, port, *, quota=False, iplimit=False, nat=False, label="source",
         domain="migration.example.org"):
    main = tag == "main"
    password = f"{label}-{port}-fixture-password"
    meta = dict(STATE_SCHEMA="1", HY_DOMAIN=domain, MASQ_URL="https://www.example.org/",
                ENABLE_SALAMANDER="0", SALAMANDER_PASSWORD="")
    if main:
        meta.update(MAIN_PORT=str(port), HY_LISTEN=f"0.0.0.0:{port}",
                    MAIN_PASSWORD=password, MAIN_PASSWORD_FILE=q.MAIN_FILES["password"],
                    TLS_CERT=f"/etc/hysteria/certs/{domain}/fullchain.pem",
                    TLS_KEY=f"/etc/hysteria/certs/{domain}/privkey.pem", NODE_NAME="Fixture main")
    else:
        created = int(time.time()) - 10
        meta.update(TAG=tag, ID=tag.removeprefix("hy2-temp-"), PORT=str(port),
                    PASSWORD=password, PUBLIC_DOMAIN=domain, SERVER_ADDR=domain,
                    IP_VERSION="4", LISTEN_ADDR=f"0.0.0.0:{port}",
                    CREATE_EPOCH=str(created), EXPIRE_EPOCH=str(created + 7200),
                    DURATION_SECONDS="7200", LANDING="nat" if nat else "local",
                    PQ_LIMIT_BYTES="100" if quota else "", IP_LIMIT="2" if iplimit else "0",
                    IP_STICKY_SECONDS="120")
    if nat:
        meta.update(WG_IF="wg-nat", MARK="2333", TABLE_ID="100", RULE_PRIORITY="31000",
                    OIF_RULE_PRIORITY="30999", HANDSHAKE_MAX="180")
    title = meta["NODE_NAME"] if main else tag
    url = f"hy2://{quote(password, safe='')}@{domain}:{port}/?sni={domain}#{quote(title)}"
    owner = dict(PORT=str(port), OWNER_KIND="manual" if main else "temp", OWNER_TAG="" if main else tag)
    limits = dict(owner, ORIGINAL_LIMIT_BYTES="100", SAVED_USED_BYTES="60", LIMIT_BYTES="40",
                  REBUILD_PENDING="0", RESET_INTERVAL_SECONDS="0", NEXT_RESET_EPOCH="0",
                  CREATED_EPOCH=str(int(time.time())), LAST_RESET_EPOCH="0", USED_BYTES="60", LEFT_BYTES="40",
                  DURATION_SECONDS=meta.get("DURATION_SECONDS", "0"), EXPIRE_EPOCH=meta.get("EXPIRE_EPOCH", "0")) if quota else None
    slots = dict(owner, IP_VERSION="4", IP_LIMIT="2", IP_STICKY_SECONDS="120") if iplimit else None
    result = q.Node(tag, port, meta, "", url, limits, slots)
    result.config = render(result)
    return result


def render(value):
    def quoted(text):
        return "'" + text.replace("'", "''") + "'"
    meta = value.meta
    domain = meta["HY_DOMAIN"]
    listen = meta["HY_LISTEN"] if value.main else meta["LISTEN_ADDR"]
    password = meta["MAIN_PASSWORD"] if value.main else meta["PASSWORD"]
    result = (f"listen: {quoted(listen)}\n\n"
              f"tls:\n  cert: '/etc/hysteria/certs/{domain}/fullchain.pem'\n"
              f"  key: '/etc/hysteria/certs/{domain}/privkey.pem'\n\n"
              f"auth:\n  type: password\n  password: {quoted(password)}\n\n")
    if meta["ENABLE_SALAMANDER"] == "1":
        result += ("obfs:\n  type: salamander\n  salamander:\n"
                   f"    password: {quoted(meta['SALAMANDER_PASSWORD'])}\n\n")
    if value.nat:
        result += ("outbounds:\n  - name: nat\n    type: direct\n    direct:\n"
                   f"      mode: 4\n      bindDevice: {quoted(meta['WG_IF'])}\n\n")
    result += ("masquerade:\n  type: proxy\n  proxy:\n"
               f"    url: {quoted(meta['MASQ_URL'])}\n    rewriteHost: true\n\n"
               "speedTest: false\ndisableUDP: false\nudpIdleTimeout: 60s\n")
    return result


def tls_fixture(label):
    body = base64.b64encode(label.encode())
    return {"cert": b"-----BEGIN CERTIFICATE-----\n" + body + b"\n-----END CERTIFICATE-----\n",
            "key": b"-----BEGIN PRIVATE KEY-----\n" + body + b"\n-----END PRIVATE KEY-----\n"}


def packet(nodes, origin="a" * 64, **extra):
    tls = {domain: {name: base64.b64encode(raw).decode() for name, raw in tls_fixture(domain).items()}
           for domain in {n.meta["HY_DOMAIN"] for n in nodes}}
    fields = dict(format=q.FORMAT, origin=origin, profile={"test": "profile"},
                  nodes=[asdict(n) for n in nodes], blacklist=[], whitelist=[], dedicated=[], daily=None, tls=tls)
    fields.update(extra)
    return q.encode_json(fields)


class FakeHost(q.Host):
    def __init__(self, work):
        super().__init__(work)
        self.active_units = set()
        self.enabled_units = set()
        self.fences = set()
        self.actions = []
        self.fail_start = None
        self.fail_publish = False
        self.foreign = {}
        self.restored_slots = []

    @contextlib.contextmanager
    def lock(self, *_names):
        yield

    def identity(self):
        return "b" * 64

    def profile(self, _nat):
        return {"test": "profile"}

    def test_config(self, value):
        q.validate_node(value)

    def validate_tls_files(self, _domain, cert, key):
        cert_body = Path(cert).read_bytes().splitlines()[1]
        key_body = Path(key).read_bytes().splitlines()[1]
        if cert_body != key_body:
            raise q.MigrationError("fixture TLS certificate and key do not match")

    def check_unit(self, value):
        if not Path(q.SYSTEMD, value.unit).is_file():
            raise q.MigrationError("missing fixture unit")

    def property(self, unit, name):
        path = Path(q.SYSTEMD) / unit
        if name == "LoadState":
            return "loaded" if path.is_file() else "not-found"
        if name == "FragmentPath":
            return str(path) if path.is_file() else ""
        return ""

    def active(self, unit):
        return unit in self.active_units

    def enabled(self, unit):
        return unit in self.enabled_units

    def sys(self, action, *units, **_kwargs):
        self.actions.append((action, *units))
        if action == "start":
            for unit in units:
                if unit == self.fail_start:
                    self.fail_start = None
                    raise q.MigrationError("simulated start failure")
                self.active_units.add(unit)
        elif action == "stop":
            self.active_units.difference_update(units)
        elif action == "enable":
            self.enabled_units.update(units)
        elif action == "disable":
            self.enabled_units.difference_update(units)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    def listeners(self, ports):
        listeners = dict(self.foreign)
        for entry in self.inventory().values():
            if entry.unit in self.active_units:
                listeners[entry.port] = {entry.unit}
        return {port: listeners[port] for port in ports if port in listeners}

    def owns(self, unit, pids):
        return pids == {unit}

    def wait_ready(self, nodes):
        by_port = {value.port: value for value in nodes}
        if set(self.inspect_owners(set(by_port), by_port)) != set(by_port):
            raise q.MigrationError("simulated listener check")

    def check_optional_policies(self, _ports, *, source=None):
        pass

    def adapt_nat(self, value):
        if value.nat:
            value.meta.update(MARK="8080", TABLE_ID="200", RULE_PRIORITY="31001", OIF_RULE_PRIORITY="31000")

    def capture_ip_slots(self, value):
        return [["192.0.2.5", int(time.time()) + 60]] if value.iplimit else []

    def restore_ip_slots(self, value, slots):
        if slots:
            self.restored_slots.append((value.port, slots))

    def native(self, script, *args):
        if script.startswith("for port;"):
            for port in args:
                for path in q.policy_paths(port).values():
                    q.remove_file(path)
        if script.startswith("hy2_pq_snapshot_unlocked"):
            limit = q.env_decode(Path(q.policy_paths(args[0])["quota"]).read_bytes())
            return f"active|{limit['ORIGINAL_LIMIT_BYTES']}|{limit['SAVED_USED_BYTES']}|{limit['LIMIT_BYTES']}"
        if script.startswith("hy2_il"):
            return "active"
        return ""

    def policy_state(self, value):
        q.validate_policies(value)

    def tables(self):
        return set(self.fences)

    def source_blacklist(self, _ports):
        return set(), set(), set()

    def guard_verify(self):
        return None

    def source_daily(self, _nodes):
        return None

    def fence(self, table, ports):
        self.actions.append(("fence", *sorted(ports)))
        self.fences.add(table)

    def unfence(self, table):
        self.actions.append(("unfence",))
        self.fences.discard(table)

    def clear_guards(self, table, units):
        if self.fail_publish:
            self.fail_publish = False
            raise q.MigrationError("simulated cleanup failure")
        super().clear_guards(table, units)

    def refresh_subscription(self):
        self.actions.append(("refresh",))


class TransactionTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        state, systemd, cfg, run = (root / name for name in ("state", "systemd", "config", "run"))
        cert_root = cfg / "certs"
        for path in (state / "temp", state / "main", state / "quota", state / "iplimit", systemd,
                     cfg / "temp", cert_root, run):
            path.mkdir(parents=True)
        main = {"meta": str(state / "main/main.env"), "config": str(cfg / "main.yaml"),
                "url": str(root / "main.url"), "password": str(state / "main/main.password")}
        updates = dict(STATE=str(state), LOCK_DIR=str(run), SYSTEMD=str(systemd), XRAY_DIR=str(cfg),
                       CERT_ROOT=cert_root, ACME_ROOT=root / "acme",
                       MAIN_FILES=main, MAIN_SUB=str(root / "main.sub"), MAIN_DEFAULTS=str(root / "defaults"),
                       JOURNAL=str(state / ".hy2qianyi-recovery.json"), LEGACY={},
                       permit_file=lambda table: run / f"{table}.permit")
        self.enterContext(patch.multiple(q, **updates))
        real_paths = q.Node.paths
        def local_paths(value):
            paths = real_paths(value)
            if not value.main:
                paths["config"] = str(cfg / "temp" / f"{value.tag}.yaml")
            return paths
        self.enterContext(patch.object(q.Node, "paths", local_paths))
        self.enterContext(patch.object(q, "secure_read", lambda path, *args: Path(path).read_bytes()))
        self.host = FakeHost(run)
        self.defaults = b"HY_DOMAIN=migration.example.org\nHY_IPV6_DOMAIN=target6.example.org\n"
        Path(q.MAIN_DEFAULTS).write_bytes(self.defaults)
        self.main = node("main", 443, label="target")
        self.old = node("hy2-temp-old", 40000, quota=True, iplimit=True, label="target")
        self.keep = node("hy2-temp-keep", 40001, label="target")
        (systemd / "hy2.service").write_text("[Service]\n")
        self.host.install([self.main, self.old, self.keep])
        self.host.active_units.update(n.unit for n in (self.main, self.old, self.keep))
        self.host.enabled_units.update(self.host.active_units)

    def save_tls_fixture(self, domain, label):
        fixture = tls_fixture(label)
        for kind, path in q.tls_paths(domain).items():
            path.parent.mkdir(mode=0o700, exist_ok=True)
            q.write_file(path, fixture[kind], mode=0o600)
        return fixture

    def read_tls(self, domain):
        return {name: path.read_bytes() for name, path in q.tls_paths(domain).items()}

    def current(self, port):
        return self.host.read_node(self.host.inventory()[port])

    def assert_clean(self):
        self.assertFalse(Path(q.JOURNAL).exists())
        self.assertFalse(self.host.fences)
        self.assertFalse(list(Path(q.SYSTEMD).glob("*.service.d")))
        self.assertFalse(list(self.host.work.glob("*.permit")))
        self.assertFalse(list(self.host.work.glob("tls-check-*")))
        self.assertFalse(list(Path(q.STATE).rglob("*.hy2qianyi-new")))
        self.assertFalse(list(q.CERT_ROOT.rglob("*.hy2qianyi-new")))

    def test_default_import_adopts_tls_domain_and_preserves_target_only_certificate(self):
        original_domain = self.main.meta["HY_DOMAIN"]
        target_tls = self.save_tls_fixture(original_domain, "target only")
        source_domain = "source.example.org"
        incoming = node("main", 443, domain=source_domain)
        additional = node("hy2-temp-add", 40003, domain=source_domain)
        q.apply_bundle(self.host, packet([incoming, additional]))
        self.assertEqual(self.read_tls(source_domain), tls_fixture(source_domain))
        self.assertEqual(self.read_tls(original_domain), target_tls)
        self.assertEqual(self.current(443).url, incoming.url)
        self.assertEqual(self.current(40003).url, additional.url)
        self.assertEqual(self.current(self.keep.port).url, self.keep.url)
        self.assertIn(f"HY_DOMAIN={source_domain}\n", Path(q.MAIN_DEFAULTS).read_text())
        self.assert_clean()

    def test_failed_import_removes_copied_tls_and_restores_old_domain(self):
        original_domain = self.main.meta["HY_DOMAIN"]
        target_tls = self.save_tls_fixture(original_domain, "target only")
        source_domain = "source.example.org"
        incoming = node("main", 443, domain=source_domain)
        self.host.fail_start = incoming.unit
        with self.assertRaisesRegex(q.MigrationError, "simulated start failure"):
            q.apply_bundle(self.host, packet([incoming]))
        self.assertFalse((q.CERT_ROOT / source_domain).exists())
        self.assertEqual(self.read_tls(original_domain), target_tls)
        self.assertEqual(self.current(443).url, self.main.url)
        self.assertEqual(Path(q.MAIN_DEFAULTS).read_bytes(), self.defaults)
        self.assert_clean()

    def test_failed_import_restores_preexisting_files_for_incoming_domain(self):
        domain = self.main.meta["HY_DOMAIN"]
        self.save_tls_fixture(domain, "previous certificate")
        key = q.tls_paths(domain)["key"]
        q.write_file(key, tls_fixture("previous mismatched key")["key"], mode=0o600)
        old = self.read_tls(domain)
        incoming = node("main", 443)
        self.host.fail_start = incoming.unit
        with self.assertRaisesRegex(q.MigrationError, "simulated start failure"):
            q.apply_bundle(self.host, packet([incoming]))
        self.assertEqual(self.read_tls(domain), old)
        self.assertEqual(self.current(443).url, self.main.url)
        self.assert_clean()

    def test_import_reuses_existing_valid_certificate_for_incoming_domain(self):
        domain = "source.example.org"
        preexisting = self.save_tls_fixture(domain, "target matching certificate")
        q.apply_bundle(self.host, packet([node("main", 443, domain=domain)]))
        self.assertEqual(self.read_tls(domain), preexisting)
        self.assert_clean()

    def test_mismatched_certificate_is_rejected_before_changing_target(self):
        incoming = node("main", 443, domain="source.example.org")
        raw = q.decode_json(packet([incoming]))
        raw["tls"][incoming.meta["HY_DOMAIN"]]["key"] = base64.b64encode(tls_fixture("unmatched")["key"]).decode()
        with self.assertRaisesRegex(q.MigrationError, "certificate and key do not match"):
            q.apply_bundle(self.host, q.encode_json(raw))
        self.assertEqual(self.host.actions, [])
        self.assertEqual(self.current(443).url, self.main.url)
        self.assert_clean()

    def test_default_export_includes_certificate_and_key_with_no_source_mutation(self):
        domain = self.main.meta["HY_DOMAIN"]
        source_tls = self.save_tls_fixture(domain, "source")
        self.host.actions.clear()
        before = {kind: path.stat().st_mtime_ns for kind, path in q.tls_paths(domain).items()}
        _, _, nodes, _, _, exported_tls = q.decode_bundle(q.source_bundle(self.host))
        self.assertEqual({value.port for value in nodes}, {443, self.old.port, self.keep.port})
        self.assertEqual(exported_tls, {
            domain: {kind: base64.b64encode(material).decode() for kind, material in source_tls.items()}
        })
        self.assertEqual(self.read_tls(domain), source_tls)
        self.assertEqual({kind: path.stat().st_mtime_ns for kind, path in q.tls_paths(domain).items()}, before)
        self.assertEqual(self.host.actions, [])
        self.assert_clean()

    def test_replace_matching_port_keep_disjoint_and_remap_tag(self):
        incoming = node("main", 443, quota=True)
        replacing = node("hy2-temp-keep", 40000, quota=True, iplimit=True)
        additional = node("hy2-temp-add", 40002)
        q.apply_bundle(self.host, packet([incoming, replacing, additional]))
        self.assertEqual(self.current(443).url, incoming.url)
        self.assertEqual(Path(q.MAIN_FILES["password"]).read_text().strip(), incoming.meta["MAIN_PASSWORD"])
        self.assertEqual(Path(q.MAIN_SUB).read_bytes(), base64.b64encode(incoming.url.encode()))
        self.assertEqual(self.current(40001).url, self.keep.url)
        self.assertEqual(self.current(40000).url, replacing.url)
        self.assertNotEqual(self.current(40000).tag, self.keep.tag)
        self.assertEqual(self.current(40000).quota["OWNER_TAG"], self.current(40000).tag)
        self.assertEqual(self.current(40000).quota["LIMIT_BYTES"], "40")
        self.assertEqual(self.current(40002).url, additional.url)
        self.assertFalse(any(self.keep.unit in action[1:] for action in self.host.actions))
        self.assert_clean()

    def test_failed_start_restores_main_password_limits_and_ip_slots(self):
        new = node("hy2-temp-new", 40000)
        self.host.fail_start = new.unit
        with self.assertRaisesRegex(q.MigrationError, "simulated start failure"):
            q.apply_bundle(self.host, packet([node("main", 443), new, node("hy2-temp-add", 40002)]))
        self.assertEqual(self.current(443).url, self.main.url)
        self.assertEqual(Path(q.MAIN_FILES["password"]).read_text().strip(), self.main.meta["MAIN_PASSWORD"])
        self.assertEqual(Path(q.MAIN_DEFAULTS).read_bytes(), self.defaults)
        self.assertEqual(self.current(40000).url, self.old.url)
        self.assertEqual(self.current(40000).quota["LIMIT_BYTES"], "40")
        self.assertEqual(self.host.restored_slots[0][0], 40000)
        self.assertNotIn(40002, self.host.inventory())
        self.assertEqual(self.host.active_units, {n.unit for n in (self.main, self.old, self.keep)})
        self.assert_clean()

    def test_publish_recovery_keeps_post_commit_quota_usage(self):
        new = node("hy2-temp-new", 40000, quota=True)
        self.host.fail_publish = True
        with self.assertRaises(q.MigrationError):
            q.apply_bundle(self.host, packet([node("main", 443), new]))
        self.assertEqual(q.journal_read()["phase"], "publish")
        domain = new.meta["HY_DOMAIN"]
        q.pending_file(q.tls_paths(domain)["key"]).write_bytes(b"interrupted test write")
        live = dict(new.quota, SAVED_USED_BYTES="70", LIMIT_BYTES="30")
        q.write_file(q.policy_paths(40000)["quota"], q.env_encode(live))
        q.recover_target(self.host)
        self.assertEqual(self.current(40000).quota["LIMIT_BYTES"], "30")
        self.assertEqual(self.read_tls(domain), tls_fixture(domain))
        self.assert_clean()

    def test_foreign_listener_rejected_before_mutation(self):
        self.host.foreign[40002] = {"unrelated-service"}
        with self.assertRaises(q.MigrationError):
            q.apply_bundle(self.host, packet([node("main", 443), node("hy2-temp-new", 40002)]))
        self.assertEqual(self.host.actions, [])
        self.assertEqual(self.current(443).url, self.main.url)
        self.assert_clean()

    def test_same_machine_rejected_before_mutation(self):
        with self.assertRaisesRegex(q.MigrationError, "machine-id"):
            q.apply_bundle(self.host, packet([node("main", 443)], origin=self.host.identity()))
        self.assertEqual(self.host.actions, [])
        self.assert_clean()

    def test_dead_stop_markers_only_for_journal_nodes(self):
        old_marker = Path(q.LOCK_DIR) / f"stoppost-preserve.{self.old.tag}"
        other_marker = Path(q.LOCK_DIR) / f"stoppost-preserve.{self.keep.tag}"
        for marker in (old_marker, other_marker):
            marker.write_text("2147483647")
        tx = dict(new=[asdict(self.main)], old=[dict(node=asdict(self.old))])
        q.clean_dead_markers(tx)
        self.assertFalse(old_marker.exists())
        self.assertTrue(other_marker.exists())
        old_marker.write_text(str(os.getpid()))
        with self.assertRaises(q.MigrationError):
            q.clean_dead_markers(tx)
        self.assertTrue(old_marker.exists())

    def test_identical_instance_rejected_even_after_tag_change(self):
        for values in ([self.main], [node("main", 443), self.old]):
            with self.subTest(size=len(values)), self.assertRaisesRegex(q.MigrationError, "重复导入"):
                q.apply_bundle(self.host, packet(values))
        repeated = node("hy2-temp-renamed", 40000, label="target")
        repeated.meta.update({k: self.old.meta[k] for k in ("CREATE_EPOCH", "EXPIRE_EPOCH")})
        with self.assertRaisesRegex(q.MigrationError, "重复导入"):
            q.apply_bundle(self.host, packet([node("main", 443), repeated]))
        self.assertEqual(self.current(40000).quota["LIMIT_BYTES"], "40")
        self.assert_clean()

    def test_quota_snapshot_mirrors_live_bytes_and_keeps_cycle(self):
        for span, step in ((0, 0), (6000000, 0), (6000000, 2592000)):
            n = node("hy2-temp-new", 40002, quota=True)
            start = int(n.meta["CREATE_EPOCH"])
            n.meta.update(DURATION_SECONDS="6000000", EXPIRE_EPOCH=str(start+6000000))
            qmeta = n.quota
            anchor = start + 2
            qmeta.update(CREATED_EPOCH=str(anchor), DURATION_SECONDS=str(span),
                         EXPIRE_EPOCH=str(start+span if span else 0),
                         RESET_INTERVAL_SECONDS=str(step), NEXT_RESET_EPOCH=str(anchor+step if step else 0))
            original = dict(qmeta)
            for used in (75, 100):
                status = "active" if used < 100 else "exhausted"
                with patch.object(self.host, "native", return_value=f"{status}|100|{used}|{100-used}"):
                    self.host.capture_quota(n)
                q.validate_snapshot(n)
                self.assertEqual(qmeta, dict(original, SAVED_USED_BYTES=str(used), USED_BYTES=str(used),
                                             LEFT_BYTES=str(100-used), LIMIT_BYTES=str(100-used),
                                             LAST_SAVE_EPOCH=qmeta["LAST_SAVE_EPOCH"]))
            qmeta["NEXT_RESET_EPOCH"] = str(anchor + step + 1)
            with self.assertRaises(q.MigrationError):
                q.validate_snapshot(n)

    def test_daily_verification_checks_high_water_on_clock_rollback(self):
        now = dt.datetime.now(dt.timezone.utc).date()
        later = (now + dt.timedelta(days=3)).isoformat()
        counts = dict(upload=27, download=42)
        actual = dict(key="k", days={})
        module = SimpleNamespace(TZ=dt.timezone.utc, load_state=lambda _: {"users": {"main": actual}},
                                 discover=lambda *_: {"main": {"key": "k"}},
                                 accounting_day=lambda today, days: max(today, dt.date.fromisoformat(max(days))))
        plan = {"incoming": {"main": dict(key="k", days={later: counts})}}
        with patch.object(q, "secure_read", return_value=b""), patch.object(self.host, "daily_module", return_value=module):
            with self.assertRaisesRegex(q.MigrationError, "历史不完整"):
                self.host.verify_daily(plan)
            actual["days"][later] = counts
            self.host.verify_daily(plan)

    def test_expired_transfer_node_preserves_existing_target_node(self):
        old = node("hy2-temp-expiring", 40000)
        old.meta.update(CREATE_EPOCH="1", EXPIRE_EPOCH="7201")
        q.apply_bundle(self.host, packet([node("main", 443), old]))
        self.assertEqual(self.current(40000).url, self.old.url)
        self.assert_clean()

    def test_old_temp_stop_marker_covers_preflight_replacement_and_publication(self):
        marker = Path(q.LOCK_DIR) / f"stoppost-preserve.{self.old.tag}"
        other_marker = Path(q.LOCK_DIR) / f"stoppost-preserve.{self.keep.tag}"
        events = []
        locked = False

        @contextlib.contextmanager
        def track_lock(*names):
            nonlocal locked
            if names == ("temp.lock",):
                self.assertFalse(locked)
                locked = True
                try:
                    yield
                finally:
                    self.assertFalse(marker.exists())
                    locked = False
            else:
                self.assertTrue(locked)
                self.assertEqual(marker.read_text(), f"{os.getpid()}\n")
                yield

        def checked(name, original):
            def call(*args, **kwargs):
                self.assertTrue(locked, name)
                self.assertEqual(marker.read_text(), f"{os.getpid()}\n", name)
                self.assertFalse(other_marker.exists(), name)
                events.append(name)
                return original(*args, **kwargs)
            return call

        phases = ("profile", "fence", "guard_units", "clear_policies", "remove_temp_nodes",
                  "install", "sys", "wait_ready", "refresh_subscription", "clear_guards", "unfence")
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(self.host, "lock", track_lock))
            for name in phases:
                stack.enter_context(patch.object(self.host, name, checked(name, getattr(self.host, name))))
            q.apply_bundle(self.host, packet([node("main", 443), node("hy2-temp-new", 40000)]))
        self.assertEqual(set(events), set(phases))
        self.assertFalse(locked)
        self.assertFalse(list(Path(q.LOCK_DIR).glob("stoppost-preserve.*")))
        self.assert_clean()

    def test_nested_stop_reuses_same_pid_marker_without_removing_outer_protection(self):
        marker = Path(q.LOCK_DIR) / f"stoppost-preserve.{self.old.tag}"
        with q.preserve_stops(self.host, {443, self.old.port}):
            original = marker.read_bytes()
            stop = self.host.sys
            def stop_while_protected(*args, **kwargs):
                self.assertEqual(marker.read_bytes(), original)
                return stop(*args, **kwargs)
            with patch.object(self.host, "sys", side_effect=stop_while_protected):
                q.stop_defined(self.host, {self.main.unit, self.old.unit})
                self.assertEqual(marker.read_bytes(), original)
                q.stop_defined(self.host, {self.old.unit})
                self.assertEqual(marker.read_bytes(), original)
        self.assertFalse(marker.exists())
        self.assertNotIn(self.old.unit, self.host.active_units)

    def test_stop_markers_are_removed_after_failure_in_the_protected_scope(self):
        marker = Path(q.LOCK_DIR) / f"stoppost-preserve.{self.old.tag}"
        with self.assertRaisesRegex(RuntimeError, "protected failure"):
            with q.preserve_stops(self.host, {self.old.port}):
                self.assertTrue(marker.exists())
                raise RuntimeError("protected failure")
        self.assertFalse(marker.exists())
        with patch.object(self.host, "sys", side_effect=q.MigrationError("stop failed")):
            with self.assertRaisesRegex(q.MigrationError, "stop failed"):
                q.stop_defined(self.host, {self.old.unit})
        self.assertFalse(marker.exists())

    def test_nested_stop_failure_leaves_outer_marker_until_scope_exits(self):
        marker = Path(q.LOCK_DIR) / f"stoppost-preserve.{self.old.tag}"
        with q.preserve_stops(self.host, {self.old.port}):
            with patch.object(self.host, "sys", side_effect=q.MigrationError("stop failed")):
                with self.assertRaisesRegex(q.MigrationError, "stop failed"):
                    q.stop_defined(self.host, {self.old.unit})
            self.assertEqual(marker.read_text(), f"{os.getpid()}\n")
        self.assertFalse(marker.exists())

    def test_stale_pid_stop_markers_are_replaced_and_scoped(self):
        marker = Path(q.LOCK_DIR) / f"stoppost-preserve.{self.old.tag}"
        stale = os.getpid() + 100000
        for operation in ("preserve", "stop"):
            with self.subTest(operation=operation):
                marker.write_text(f"{stale}\n")
                with patch.object(q.os, "kill", side_effect=ProcessLookupError) as probe:
                    if operation == "preserve":
                        with q.preserve_stops(self.host, {self.old.port}):
                            self.assertEqual(marker.read_text(), f"{os.getpid()}\n")
                    else:
                        with patch.object(self.host, "sys") as stop:
                            def observe(*args, **kwargs):
                                self.assertEqual(marker.read_text(), f"{os.getpid()}\n")
                            stop.side_effect = observe
                            q.stop_defined(self.host, {self.old.unit})
                        stop.assert_called_once()
                    probe.assert_called_once_with(stale, 0)
                self.assertFalse(marker.exists())

    def test_live_foreign_pid_stop_markers_are_preserved_and_stop_is_refused(self):
        marker = Path(q.LOCK_DIR) / f"stoppost-preserve.{self.old.tag}"
        other_pid = os.getpid() + 100000
        before = f"{other_pid}\n".encode()
        marker.write_bytes(before)
        with patch.object(q.os, "kill", return_value=None), patch.object(self.host, "sys") as stop:
            with self.assertRaises(q.MigrationError):
                with q.preserve_stops(self.host, {self.old.port}):
                    self.fail("foreign stop protection was ignored")
            self.assertEqual(marker.read_bytes(), before)
            with self.assertRaises(q.MigrationError):
                q.stop_defined(self.host, {self.old.unit})
            self.assertEqual(marker.read_bytes(), before)
            stop.assert_not_called()

    def test_old_cleanup_is_waited_out_with_preserve_marker_already_installed(self):
        marker = Path(q.LOCK_DIR) / f"stoppost-preserve.{self.old.tag}"
        state = {"cleaning": True}
        original = self.host.property
        def property_value(unit, name):
            if unit == self.old.unit and name == "ControlPID":
                return "1234" if state["cleaning"] else "0"
            return original(unit, name)
        def cleanup_finishes(_seconds):
            self.assertEqual(marker.read_text(), f"{os.getpid()}\n")
            state["cleaning"] = False
        with patch.object(self.host, "property", side_effect=property_value), \
                patch.object(q.time, "sleep", side_effect=cleanup_finishes) as sleep:
            with q.preserve_stops(self.host, {self.old.port}):
                self.assertFalse(state["cleaning"])
                self.assertEqual(marker.read_text(), f"{os.getpid()}\n")
            sleep.assert_called_once()
        self.assertFalse(marker.exists())

    def test_source_daily_exports_saved_sample_without_collecting_or_writing(self):
        program = self.host.work / "traffic.py"
        program.write_bytes(b"fixture program")
        path = Path(q.STATE) / "traffic/daily.json"
        path.parent.mkdir()
        record = dict(tag=self.old.tag, port=self.old.port, key=q.daily_key(self.old),
                      days={"2026-11-17": {"upload": 1234, "download": 5678}},
                      sampled_at="2026-11-17T12:00:00+08:00", last={"u": {"bytes": 1234}})
        state = dict(schema=1, users={self.old.tag: record, "unselected": {"fixture": True}})
        path.write_bytes(q.encode_json(state))
        before = path.read_bytes(), path.stat().st_mtime_ns
        module = SimpleNamespace(load_state=Mock(side_effect=lambda source: q.decode_json(Path(source).read_bytes())),
                                 collect=Mock(side_effect=AssertionError("must not collect source traffic")))
        with patch.object(q, "TRAFFIC_PROGRAM", str(program)), \
                patch.object(self.host, "daily_module", return_value=module), \
                patch.object(self.host, "collect_daily", side_effect=AssertionError("must not collect source traffic")), \
                patch.object(self.host, "run", side_effect=AssertionError("must not invoke source commands")), \
                patch.object(q, "write_file", side_effect=AssertionError("must not rewrite source state")):
            result = q.Host.source_daily(self.host, [self.old])
        module.load_state.assert_called_once_with(path)
        module.collect.assert_not_called()
        self.assertEqual(result, {"program_sha256": q.TRAFFIC_SHA256,
                                  "users": {self.old.tag: q.portable_daily(record)}})
        self.assertEqual((path.read_bytes(), path.stat().st_mtime_ns), before)
        self.assertNotIn("last", result["users"][self.old.tag])

    def test_source_daily_missing_sample_fails_without_initializing_counters(self):
        program = self.host.work / "traffic.py"
        program.write_bytes(b"fixture program")
        module = SimpleNamespace(collect=Mock(side_effect=AssertionError("must not initialize source counters")))
        with patch.object(q, "TRAFFIC_PROGRAM", str(program)), \
                patch.object(self.host, "daily_module", return_value=module), \
                patch.object(self.host, "collect_daily", side_effect=AssertionError("must not initialize source counters")):
            with self.assertRaisesRegex(q.MigrationError, "尚未采样"):
                q.Host.source_daily(self.host, [self.old])
        module.collect.assert_not_called()
        self.assertFalse(q.daily_path().exists())

    def test_daily_collection_uses_persisted_state_without_display_names(self):
        path = q.daily_path()
        path.parent.mkdir()
        saved = {"version": 1, "users": {self.old.tag: {"tag": self.old.tag}}}
        display = copy.deepcopy(saved)
        display["users"][self.old.tag]["display_name"] = "Friendly node name"

        def collect(root):
            self.assertEqual(root, Path(q.STATE))
            path.write_bytes(q.encode_json(saved))
            return display

        module = SimpleNamespace(collect=collect,
                                 load_state=lambda source: q.decode_json(source.read_bytes()))
        self.assertEqual(self.host.collect_daily(module), saved)

    def test_fresh_daily_migration_rejects_previous_component(self):
        previous = b"release = 'previous'\n"
        current = b"release = 'current'\n"
        program = self.host.work / "traffic.py"
        program.write_bytes(previous)
        current_hash = q.sha(current)
        incoming = node("main", 443)
        daily = {"program_sha256": current_hash, "users": {}}
        with patch.multiple(q, TRAFFIC_PROGRAM=str(program), TRAFFIC_SHA256=current_hash,
                            PREVIOUS_TRAFFIC_SHA256=q.sha(previous)):
            self.assertEqual(self.host.daily_module(current).release, "current")
            with self.assertRaisesRegex(q.MigrationError, "版本不支持"):
                q.Host.source_daily(self.host, [self.main])
            with self.assertRaisesRegex(q.MigrationError, "版本不支持"):
                q.apply_bundle(self.host, packet([incoming], daily=daily))
        self.assertEqual(self.current(443).url, self.main.url)
        self.assert_clean()

    def test_published_daily_journal_can_finish_with_previous_component(self):
        previous = b"""from datetime import timezone
TZ = timezone.utc

def load_state(path):
    return {"users": {}}

def discover(root, now):
    return {}
"""
        program = self.host.work / "traffic.py"
        program.write_bytes(previous)
        plan = dict(install=False, directory_created=False, program=base64.b64encode(previous).decode(),
                    incoming={}, before={})
        tx = dict(fence="hy2qianyi_" + "f" * 16, phase="publish", new=[asdict(self.main)],
                  old=[dict(node=asdict(self.main), active=True, enabled=True, slots=[])],
                  defaults="", main_subscription="", daily=plan)
        with patch.multiple(q, TRAFFIC_PROGRAM=str(program), PREVIOUS_TRAFFIC_SHA256=q.sha(previous)):
            for version in (q.LEGACY_JOURNAL_FORMAT, 3, 4, q.FORMAT):
                with self.subTest(format=version):
                    journal = dict(tx, format=version)
                    if version >= 3:
                        journal["target_tls"] = {}
                    q.journal_write(journal)
                    q.recover_target(self.host)
                    self.assert_clean()

    def test_missing_target_daily_component_refuses_before_replacing_services(self):
        incoming = node("main", 443)
        record = dict(tag=incoming.tag, port=incoming.port, key=q.daily_key(incoming),
                      days={"2026-11-17": {"upload": 10, "download": 20}},
                      sampled_at="2026-11-17T12:00:00+08:00")
        daily = {"program_sha256": q.TRAFFIC_SHA256, "users": {incoming.tag: record}}
        active_units = set(self.host.active_units)
        program = self.host.work / "missing-traffic.py"
        with patch.object(q, "TRAFFIC_PROGRAM", str(program)):
            with self.assertRaisesRegex(q.MigrationError, "预先部署匹配版本的 hy2_traffic"):
                q.apply_bundle(self.host, packet([incoming], daily=daily))
            self.assertFalse(any(path.exists() for path in q.daily_files()))
        self.assertEqual(self.current(443).url, self.main.url)
        self.assertEqual(self.host.active_units, active_units)
        self.assert_clean()


class ValidationTests(unittest.TestCase):
    def test_standard_main_temp_and_nat_configs(self):
        for value in (node("main", 443), node("hy2-temp-local", 40000, quota=True, iplimit=True),
                      node("hy2-temp-nat", 40001, nat=True)):
            self.assertIs(q.validate_node(value), value)

    def test_modified_yaml_is_rejected(self):
        value = node("main", 443)
        value.config += "resolver:\n  type: https\n  https:\n    addr: https://untrusted.example/dns-query\n"
        with self.assertRaises(q.MigrationError):
            q.validate_node(value)

    def test_metadata_newlines_and_shell_values_rejected(self):
        for text in ("a\nPORT=22", "a\rPORT=22"):
            value = node("main", 443)
            value.meta["MAIN_PASSWORD"] = text
            with self.assertRaises(q.MigrationError):
                q.validate_node(value)

    def test_link_credential_mismatch_rejected(self):
        value = node("main", 443)
        value.url = value.url.replace("source-443-fixture-password", "incorrect-password")
        with self.assertRaises(q.MigrationError):
            q.validate_node(value)

    def test_corrupt_quota_cannot_reset_usage(self):
        value = node("hy2-temp-quota", 40000, quota=True)
        value.quota["LIMIT_BYTES"] = "100"
        with self.assertRaises(q.MigrationError):
            q.validate_node(value)

    def test_duplicate_ports_and_main_collision_rejected(self):
        for values in ([node("main", 443), node("hy2-temp-new", 443)],
                       [node("main", 443), node("hy2-temp-a", 40000), node("hy2-temp-b", 40000)]):
            with self.assertRaises(q.MigrationError):
                q.decode_bundle(packet(values))

    def test_foreign_project_packet_rejected(self):
        raw = q.decode_json(packet([node("main", 443)]))
        raw["format"] = 1 if q.FORMAT != 1 else "vless"
        with self.assertRaises(q.MigrationError):
            q.decode_bundle(q.encode_json(raw))

    def test_udp_fence_uses_only_selected_ports(self):
        host = q.Host(Path("/run"))
        with patch.object(host, "nft") as nft:
            host.fence("hy2qianyi_0123456789abcdef", {443, 40000})
        batch = nft.call_args.args[0]
        self.assertIn("udp dport", batch)
        self.assertIn("udp sport", batch)
        self.assertIn("443, 40000", batch)
        self.assertNotIn("flush ruleset", batch)

    def test_bundle_does_not_include_wireguard_private_key(self):
        raw = q.decode_json(packet([node("main", 443), node("hy2-temp-nat", 40000, nat=True)]))
        self.assertEqual(set(raw), {"format", "origin", "profile", "nodes", "blacklist", "whitelist", "daily", "tls", "dedicated"})
        self.assertNotIn("PrivateKey", q.encode_json(raw).decode())
        self.assertNotIn("/etc/wireguard/", q.encode_json(raw).decode())

    def test_default_packet_requires_exact_tls_domains_and_key_pairs(self):
        incoming = node("main", 443)
        domain = incoming.meta["HY_DOMAIN"]
        good = q.decode_json(packet([incoming]))
        cases = [None, {}, {"../wrong": good["tls"][domain]}, {domain: {"cert": "bm90IGEga2V5"}},
                 {domain: {"cert": "invalid!", "key": "invalid!"}}]
        for tls in cases:
            with self.subTest(tls=tls), self.assertRaises(q.MigrationError):
                q.decode_bundle(packet([incoming], tls=tls))

class NativeAdapterTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL is required")
    def test_tls_validation_checks_trusted_hostname_and_matching_private_key(self):
        work = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        host = q.Host(work)
        domain = "source.example.org"
        ca_key, ca_cert = work / "ca.key", work / "ca.pem"
        request, key, cert = work / "leaf.csr", work / "leaf.key", work / "chain.pem"
        leaf = work / "leaf.pem"

        def openssl(*args):
            subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True, timeout=10)

        openssl("req", "-x509", "-newkey", "ed25519", "-nodes", "-days", 1,
                "-subj", "/CN=Migration fixture CA", "-addext", "basicConstraints=critical,CA:TRUE",
                "-keyout", ca_key, "-out", ca_cert)
        openssl("req", "-new", "-newkey", "ed25519", "-nodes", "-subj", f"/CN={domain}",
                "-addext", f"subjectAltName=DNS:{domain}", "-keyout", key, "-out", request)
        openssl("x509", "-req", "-in", request, "-CA", ca_cert, "-CAkey", ca_key,
                "-set_serial", 1, "-days", 1, "-copy_extensions", "copy", "-out", leaf)
        cert.write_bytes(leaf.read_bytes() + ca_cert.read_bytes())
        with patch.dict(os.environ, {"SSL_CERT_FILE": str(ca_cert)}):
            host.validate_tls_files(domain, cert, key)
            with self.assertRaises(q.MigrationError):
                host.validate_tls_files("other.example.org", cert, key)
            with self.assertRaises(q.MigrationError):
                host.validate_tls_files(domain, cert, ca_key)

    def nat_host(self, *, handshake=None, wrong_peer=False, prohibit=True):
        host = q.Host(Path("/run"))
        # Unit tests must not read the runner's real WireGuard registry.
        registry = patch.object(q, "exists", return_value=False)
        registry.start()
        self.addCleanup(registry.stop)
        now = int(time.time())
        handshake = now if handshake is None else handshake
        def run(*args, **kwargs):
            if args[:5] == ("ip", "-j", "-4", "route", "show"):
                routes = [{"dst": "default", "dev": "wg-nat"}]
                if prohibit:
                    routes.append({"dst": "default", "type": "prohibit"})
                text = q.encode_json(routes).decode()
            elif args[:5] == ("ip", "-j", "-4", "rule", "show"):
                text = '[{"oif":"wg-nat","table":200,"priority":31000}]'
            elif args[:5] == ("ip", "-j", "-4", "route", "get"):
                text = '[{"dev":"wg-nat"}]'
            elif args == ("wg", "show", "wg-nat", "allowed-ips"):
                text = "default-peer\t0.0.0.0/0\nother-peer\t10.0.0.0/24\n"
            elif args == ("wg", "show", "wg-nat", "latest-handshakes"):
                default_stamp = 0 if wrong_peer else handshake
                text = f"default-peer\t{default_stamp}\nother-peer\t{now}\n"
            else:
                raise AssertionError(args)
            return SimpleNamespace(returncode=0, stdout=text, stderr="")
        host.run = run
        host.active = lambda unit: True
        host.enabled = lambda unit: True
        host.inventory = lambda: {}
        return host

    def test_nat_rebinds_to_target_route_without_copying_peer_keys(self):
        host = self.nat_host()
        incoming = node("hy2-temp-nat", 40000, nat=True)
        with patch.object(q, "secure_read", return_value=b"MARK=8080\nTABLE_ID=200\nRULE_PRIORITY=31001\n"):
            host.adapt_nat(incoming)
        self.assertEqual(incoming.meta["MARK"], "8080")
        self.assertEqual(incoming.meta["TABLE_ID"], "200")
        self.assertEqual(incoming.meta["OIF_RULE_PRIORITY"], "31000")

    def test_nat_requires_recent_handshake_from_default_peer(self):
        cases = [dict(handshake=int(time.time()) - 1000), dict(handshake=int(time.time()) + 1000),
                 dict(wrong_peer=True)]
        for case in cases:
            with self.subTest(case=case), patch.object(q, "secure_read", return_value=b"MARK=8080\nTABLE_ID=200\nRULE_PRIORITY=31001\n"):
                with self.assertRaises(q.MigrationError):
                    self.nat_host(**case).adapt_nat(node("hy2-temp-nat", 40000, nat=True))

    def test_nat_rejects_missing_fail_closed_route(self):
        with patch.object(q, "secure_read", return_value=b"MARK=8080\nTABLE_ID=200\nRULE_PRIORITY=31001\n"):
            with self.assertRaises(q.MigrationError):
                self.nat_host(prohibit=False).adapt_nat(node("hy2-temp-nat", 40000, nat=True))

    def test_tbf_independent_owner_and_orphan(self):
        host = q.Host(Path("/run"))
        rule = dict(revision="c"*32, base=dict(up=10, down=12), auto=None)
        config = dict(version=1, iface="eth0", ports={"443": rule})
        devices = [dict(ifname="pbwtu443", ifalias="portbw-tbf:1:443:up")]
        directions = {d: dict(healthy=True) for d in ("up", "down")}

        def run(*args, **kwargs):
            if args[0] == "ip":
                rows = devices
            elif args[0] == "tc":
                rows = []
            else:
                rows = [dict(port=443, policy=rule, directions=directions)]
            return SimpleNamespace(stdout=q.encode_json(rows).decode())

        with patch.object(host, "run", side_effect=run), patch.object(q, "exists", return_value=True), \
                patch.object(q, "secure_read", side_effect=lambda p: q.encode_json(config)), \
                patch.object(q, "sha", return_value="747d6c5435db71e8efdc6d02f6541405ac3198a70f8db8f4e18ce79fb422d7e3"):
            self.assertIn("a3ddb2b6c524315132f5f58b07495746094739640e769e04075d42ee30e7bfce", q.TBF_HASHES)
            for digest in q.TBF_HASHES:
                with patch.object(q, "sha", return_value=digest):
                    self.assertEqual(host.check_tbf({443}), {443: rule})
            with patch.object(q, "sha", return_value="0"*64), self.assertRaisesRegex(q.MigrationError, "版本"):
                host.check_tbf({443})
            for bad in ("", False, None, 0, [], {}, "bad"):
                rule["owner"] = bad
                with self.assertRaisesRegex(q.MigrationError, "归属异常"):
                    host.check_tbf({443})
            del rule["owner"]
            directions["up"]["healthy"] = False
            with self.assertRaisesRegex(q.MigrationError, "内核不一致"):
                host.check_tbf({443})
            rule["owner"] = "a"*32
            with self.assertRaisesRegex(q.MigrationError, "专属限速"):
                host.check_tbf({443})
            config["ports"].clear()
            with self.assertRaisesRegex(q.MigrationError, "孤立"):
                host.check_tbf({443})

    def test_source_tbf_matches_local_token_only(self):
        host = q.Host(Path("/run"))
        n = node("hy2-temp-owned", 40000)
        n.meta["PORTBW_OWNER"] = "a"*32
        rule = dict(revision="c"*32, base=dict(up=10, down=12), owner="a"*32)
        config = dict(version=1, iface="eth0", ports={"40000": rule})
        with patch.object(q, "exists", return_value=True), patch.object(
                q, "secure_read", side_effect=lambda p: q.encode_json(config)):
            with self.assertRaisesRegex(q.MigrationError, "版本"):
                host.check_tbf({40000}, {40000: n})
            with patch.object(q, "sha", return_value=next(iter(q.TBF_HASHES))):
                host.check_tbf({40000}, {40000: n})
            for token in (None, "", "b"*32):
                n.meta["PORTBW_OWNER"] = token
                with self.assertRaises(q.MigrationError):
                    host.check_tbf({40000}, {40000: n})

    def test_target_tcp_service_on_selected_udp_port_is_rejected(self):
        host = q.Host(Path("/run"))
        with patch.object(host, "run", return_value=SimpleNamespace(stdout='LISTEN 0 128 0.0.0.0:40000 0.0.0.0:* users:(("sshd",pid=10,fd=3))\n')):
            with self.assertRaises(q.MigrationError):
                host.listeners({40000})


class GuardDataTests(unittest.TestCase):
    def test_scoped_guard_rebind_rollback_and_no_implicit_claim(self):
        old, new = node("hy2-temp-old", 40000), node("hy2-temp-new", 40000)
        key = "ban:40000:192.0.2.1/32"
        keep = "allow:40001"
        state = dict(schema=1, paused=[], bans={"40000": ["192.0.2.1/32"]},
                     allowed={"40001": ["::1/128"]}, owners={key: q.guard_instance(old), keep: "b"*32})
        previous = q.encode_json(state)
        host = q.Host(Path("/run"))
        with patch.object(host, "guard_verify", return_value=previous), patch.object(q, "exists", return_value=False), \
                patch.object(q, "secure_read", return_value=b"guard"):
            with self.assertRaisesRegex(q.MigrationError, "失配"):
                host.prepare_blacklist(set(), set(), {40000}, {40000: new})
            args = ({(40000, "192.0.2.1/32")}, {(40000, "::1/128")}, {40000}, {40000: old})
            owners = {"allow:40000": q.guard_instance(new)}
            with self.assertRaisesRegex(q.MigrationError, "升级"):
                host.prepare_blacklist(*args, owners)
            with patch.object(q, "OWNED_GUARD_SHA", q.sha(b"guard")):
                plan = host.prepare_blacklist(*args, owners)
            after, _ = q.guard_state(q.guard_after(plan, {40000}))
            self.assertEqual(after["owners"], {keep: "b"*32, **owners})
            self.assertEqual(q.ban_plan_state(plan, {40000})[0], previous)
            self.assertEqual(q.owned_rules(after, {40000}, {40000: new}), set(owners))
            cleared = host.prepare_blacklist(set(), set(), {40000}, {40000: old})
            self.assertEqual(q.guard_state(q.guard_after(cleared, {40000}))[0]["owners"], {keep: "b"*32})

    def test_unknown_owners_and_unlisted_rules_rejected(self):
        for owners in (None, {"allow:443": "a"*32}, {"ban:443:192.0.2.1/32": ""}):
            with self.assertRaises(q.MigrationError):
                q.guard_state(q.encode_json(dict(schema=1, paused=[], bans={"443": ["192.0.2.1/32"]}, owners=owners)))
        with self.assertRaisesRegex(q.MigrationError, "归属"):
            q.decode_bundle(packet([node("main", 443)], dedicated=["allow:443"]))

    def test_live_guard_stamp_must_match_and_both_families_are_required(self):
        token = "d"*32
        state = dict(schema=1, paused=[], bans={}, allowed={"443": ["::1/128"]}, owners={"allow:443": token})
        rows = [{"chain": dict(name=name, hook=hook, prio=prio, policy="accept")}
                for name, hook, prio in (("pre", "prerouting", -150), ("input", "input", -20))]
        dest = dict(match=dict(left=dict(payload=dict(protocol="udp", field="dport")), op="==", right=443))
        for version, match in ((4, dict(left=dict(meta=dict(key="nfproto")), op="==", right="ipv4")),
                               (6, dict(left=dict(payload=dict(protocol="ip6", field="saddr")), op="!=", right="::1"))):
            rows.append({"rule": dict(chain="input", comment=f"hy2-guard-allow:443:{version} jieshu-node:{token}",
                                      expr=[dict(match=match), dest, dict(counter={"bytes": 789}), dict(drop=None)])})
        q.verify_guard_rules({"nftables": rows}, state, set())
        with self.assertRaises(q.MigrationError):
            q.verify_guard_rules({"nftables": rows[:-1]}, state, set())
        state["owners"]["allow:443"] = "e"*32
        with self.assertRaises(q.MigrationError):
            q.verify_guard_rules({"nftables": rows}, state, set())

    def verify_allowlist(self, networks, right, *, family=4, empty_family=None):
        state = dict(schema=1, paused=[], bans={}, allowed={"40000": networks})
        rows = [{"chain": dict(name=name, hook=hook, prio=prio, policy="accept")}
                for name, hook, prio in (("pre", "prerouting", -150), ("input", "input", -20))]
        dest = dict(match=dict(left=dict(payload=dict(protocol="udp", field="dport")), op="==", right=40000))
        for version in (4, 6):
            if version == family:
                proto = "ip" if version == 4 else "ip6"
                match = dict(left=dict(payload=dict(protocol=proto, field="saddr")), op="!=", right=right)
            else:
                match = dict(left=dict(meta=dict(key="nfproto")), op="==",
                             right=f"ipv{version}" if empty_family is None else empty_family)
            rows.append({"rule": dict(chain="input", comment=f"hy2-guard-allow:40000:{version}",
                                      expr=[dict(match=match), dest, dict(counter={}), dict(drop=None)])})
        q.verify_guard_rules({"nftables": rows}, state, set())

    def test_live_allowlist_accepts_equivalent_nft_representations(self):
        # nftables 1.1.3 on Debian 13 folds adjacent addresses into a prefix inside a set.
        for family, networks, address, length in (
                (4, ["192.0.2.0/32", "192.0.2.1/32"], "192.0.2.0", 31),
                (4, ["192.0.2.0/25", "192.0.2.128/25"], "192.0.2.0", 24),
                (6, ["2001:db8::/128", "2001:db8::1/128"], "2001:db8::", 127)):
            with self.subTest(networks=networks):
                self.verify_allowlist(networks, {"set": [{"prefix": {"addr": address, "len": length}}]},
                                      family=family)
        self.verify_allowlist(["192.0.2.1/32", "192.0.2.2/32"],
                              {"range": ["192.0.2.1", "192.0.2.2"]}, empty_family=10)
        self.verify_allowlist(["2001:db8::/127"], {"set": [{"range": ["2001:db8::", "2001:db8::1"]}]},
                              family=6, empty_family=2)
        self.verify_allowlist(["192.0.2.1/32", "192.0.2.3/32"], {"set": ["192.0.2.3", "192.0.2.1"]})

    def test_live_allowlist_rejects_different_addresses_and_wrong_family(self):
        for right in ({"set": [{"prefix": {"addr": "192.0.2.0", "len": 30}}]},
                      {"range": ["192.0.2.0", "192.0.2.2"]},
                      {"range": ["192.0.2.1", "192.0.2.0"]},
                      {"set": ["192.0.2.0", "2001:db8::1"]},
                      "192.0.2.0"):
            with self.subTest(right=right), self.assertRaises(q.MigrationError):
                self.verify_allowlist(["192.0.2.0/32", "192.0.2.1/32"], right)
        with self.assertRaisesRegex(q.MigrationError, "协议族"):
            self.verify_allowlist(["192.0.2.1/32"], "192.0.2.1", empty_family=2)

    def test_guard_program_versions(self):
        host = q.Host(Path("/run"))
        for digest in (q.GUARD_SHA, q.OWNED_GUARD_SHA, q.V3_GUARD_SHA, "0"*64):
            with patch.object(q, "sha", return_value=digest):
                self.assertEqual(host.trusted_guard(b""), digest in (q.GUARD_SHA, q.OWNED_GUARD_SHA))
                host.legacy_guard = True
                self.assertEqual(host.trusted_guard(b""), digest != "0"*64)
                host.legacy_guard = False

    def test_prepared_blacklist_plan_is_usable_before_journal_serialization(self):
        # Production applies this exact in-memory plan before reading its JSON
        # journal; a JSON round-trip here would conceal tuple/list mismatches.
        previous = q.encode_json(dict(schema=1, paused=[45000], bans={"45000": ["192.0.2.0/24"]}))
        requested = {(40002, "198.51.100.0/24"), (40003, "2001:db8::/64")}
        host = q.Host(Path("/unused-migration-test"))
        with patch.object(host, "guard_verify", return_value=previous), \
                patch.object(q, "exists", return_value=False):
            plan = host.prepare_blacklist(requested, set(), {443, 40002, 40003}, set())
        original, before, additions = q.ban_plan_state(plan, {443, 40002, 40003})
        self.assertEqual(original, previous)
        self.assertEqual(before, {(45000, "192.0.2.0/24")})
        self.assertEqual(additions, requested)
        state, merged = q.guard_state(q.merged_guard(original, additions))
        self.assertEqual(state["paused"], [45000])
        self.assertEqual(merged, before | requested)

    def test_merging_bans_keeps_other_ports_pauses_and_ipv6(self):
        before = q.encode_json(dict(schema=1, paused=[40001], bans={"40001": ["192.0.2.0/24"]}))
        merged = q.merged_guard(before, {(40000, "2001:db8::/32"), (443, "198.51.100.5/32")})
        state, entries = q.guard_state(merged)
        self.assertEqual(state["paused"], [40001])
        self.assertEqual(entries, {(40001, "192.0.2.0/24"), (40000, "2001:db8::/32"), (443, "198.51.100.5/32")})

    def test_replacement_clears_old_rules_and_preserves_other_nodes(self):
        host = q.Host(Path("/unused"))
        previous = q.encode_json(dict(schema=1, paused=[45000],
            bans={"443": ["192.0.2.1/32"], "45000": ["192.0.2.0/24"]},
            allowed={"443": ["192.0.2.2/32"], "45000": ["2001:db8::/64"]}))
        ports = {443, 40000}
        with patch.object(host, "guard_verify", return_value=previous), patch.object(q, "exists", return_value=False):
            with self.assertRaisesRegex(q.MigrationError, "无节点归属"):
                host.prepare_blacklist(set(), set(), ports, set())
            plan = host.prepare_blacklist(set(), {(40000, "203.0.113.0/24")}, ports, {443})
        state = q.decode_json(q.guard_after(plan, ports))
        self.assertEqual(state["paused"], [45000])
        self.assertEqual(state["bans"], {"45000": ["192.0.2.0/24"]})
        self.assertEqual(state["allowed"], {"40000": ["203.0.113.0/24"], "45000": ["2001:db8::/64"]})
        self.assertEqual(base64.b64decode(plan["previous"]), previous)

    def test_noncanonical_network_and_foreign_port_are_rejected(self):
        with self.assertRaises((q.MigrationError, ValueError)):
            q.ban_entry(443, "192.0.2.1/24")
        with self.assertRaises(q.MigrationError):
            q.ban_entries([[22, "192.0.2.1/32"]], {443})


class SourceEndpointTests(unittest.TestCase):
    def settings(self, connection, argv=(), replies=None):
        with patch.dict(os.environ, {"SSH_CONNECTION": connection}), \
                patch.object(q.sys.stdin, "isatty", return_value=replies is not None), \
                patch("builtins.input", side_effect=replies) as prompt:
            value = q.source_endpoint(q.parse_args(["send", *argv]))
            return value, prompt.call_args_list

    def test_detected_custom_ssh_port_is_default_and_transport_is_ephemeral(self):
        result, prompts = self.settings("192.0.2.1 50000 8.8.8.8 22022", replies=["", ""])
        self.assertEqual(result, ("8.8.8.8", 22022, 0))
        self.assertIn("22022", prompts[1].args[0])

    def test_private_server_address_and_external_mapping_can_be_entered(self):
        result, prompts = self.settings("192.0.2.1 50000 10.0.0.5 22", replies=["203.0.113.10", "2222"])
        self.assertEqual(result, ("203.0.113.10", 2222, 0))
        self.assertNotIn("10.0.0.5", prompts[0].args[0])

    def test_console_uses_22_when_no_ssh_session(self):
        result, prompts = self.settings("", replies=["203.0.113.10", ""])
        self.assertEqual(result, ("203.0.113.10", 22, 0))
        self.assertIn("22", prompts[1].args[0])

    def test_mapped_ipv4_and_noninteractive_cli(self):
        result, prompts = self.settings("192.0.2.1 50000 ::ffff:8.8.8.8 22022")
        self.assertEqual(result, ("8.8.8.8", 22022, 0))
        self.assertEqual(prompts, [])

    def test_explicit_overrides_and_direct_mode_remain_supported(self):
        login = "192.0.2.1 50000 8.8.8.8 22022"
        explicit, prompts = self.settings(login, ["--host", "203.0.113.10", "--ssh-port", "22",
                                                 "--port", "49000"], replies=[])
        self.assertEqual(explicit, ("203.0.113.10", 22, 49000))
        self.assertEqual(prompts, [])
        direct, prompts = self.settings(login, ["--direct"], replies=[""])
        self.assertEqual(direct, ("8.8.8.8", 22022, 48999))
        self.assertEqual(len(prompts), 1)


class SshFrameTests(unittest.TestCase):
    def test_binary_snapshot_round_trips_after_a_bounded_banner(self):
        snapshot = bytes(range(256)) * 1024
        output = BytesIO(b"ssh banner\n")
        output.seek(0, os.SEEK_END)
        q.write_ssh_frame(output, snapshot)
        self.assertEqual(q.read_ssh_frame(BytesIO(output.getvalue())), snapshot)

    def test_truncated_modified_or_extended_frames_are_rejected(self):
        output = BytesIO()
        q.write_ssh_frame(output, b"secret snapshot")
        frame = output.getvalue()
        for invalid in (frame[:-1], frame[:-1] + b"z", frame + b"unexpected",
                        b"x" * q.MAX_SSH_PREAMBLE + b"\n" + frame):
            with self.subTest(frame=invalid[:12]), self.assertRaises(q.MigrationError):
                q.read_ssh_frame(BytesIO(invalid))

    def test_source_workspace_is_cleaned_before_emitting_a_frame(self):
        events = []
        class Output(BytesIO):
            def write(self, data):
                self_test.assertEqual(events, ["legacy checked", "legacy cleaned", "workspace removed"])
                return super().write(data)

        self_test = self
        stream = Output()
        output = SimpleNamespace(isatty=lambda: False, buffer=stream)
        host = SimpleNamespace(legacy=lambda remove=False: events.append("legacy cleaned" if remove else "legacy checked"))
        workspace = SimpleNamespace(cleanup=lambda: events.append("workspace removed"))
        with patch.object(q.sys, "stdout", output), patch.object(q, "source_bundle", return_value=b"snapshot"):
            q.export_ssh(host, workspace)
        self.assertEqual(q.read_ssh_frame(BytesIO(stream.getvalue())), b"snapshot")

    def test_interactive_export_does_not_print_a_snapshot(self):
        with patch.object(q.sys.stdout, "isatty", return_value=True), self.assertRaises(q.MigrationError):
            q.export_ssh(None, None)


class TransportTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL is required")
    def test_pinned_transfer_proves_source_workspace_removed(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / "source"
            work.mkdir()
            workspace = q.Workspace(work)
            context, pin = q.ssl_server(q.Host(work), work)
            body = b"test snapshot"
            token = "a" * 43
            ready, done = queue.Queue(), queue.Queue()
            def serve():
                try:
                    q.serve_packet("127.0.0.1", 0, context, body, token, 10, ready.put, workspace.cleanup)
                    done.put(None)
                except Exception as error:
                    done.put(error)
            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            port = ready.get(timeout=5)
            with socket.create_connection(("127.0.0.1", port)) as raw:
                with self.assertRaisesRegex(q.MigrationError, "证书指纹不符"):
                    q.fetch_packet(raw, "0" * 64, token, q.sha(body))
            self.assertTrue(work.exists())
            with socket.create_connection(("127.0.0.1", port)) as raw:
                with self.assertRaises(OSError):
                    q.fetch_packet(raw, pin, "b" * 43, q.sha(body))
            self.assertTrue(work.exists())
            with socket.create_connection(("127.0.0.1", port)) as raw:
                self.assertEqual(q.fetch_packet(raw, pin, token, q.sha(body)), body)
                self.assertFalse(work.exists())
            thread.join(timeout=5)
            self.assertIsNone(done.get(timeout=1))
            with self.assertRaises(ConnectionRefusedError):
                socket.create_connection(("127.0.0.1", port), timeout=1)

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL is required")
    def test_tls_over_unix_socket_like_ssh_forwarding(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            context, pin = q.ssl_server(q.Host(work), work)
            token = "a" * 43
            source, target = socket.socketpair()
            failures = queue.Queue()
            def serve():
                try:
                    with context.wrap_socket(source, server_side=True) as conn:
                        if not q.check_request(conn, token, time.monotonic() + 3):
                            raise AssertionError("unexpected authorization")
                        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx")
                except Exception as error:
                    failures.put(error)
            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            with target:
                self.assertEqual(q.fetch_packet(target, pin, token, q.sha(b"x")), b"x")
            thread.join(timeout=3)
            self.assertFalse(thread.is_alive())
            self.assertTrue(failures.empty())

    def test_bootstrap_checks_hash_and_cleans_on_exit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sample = b"import pathlib,sys\npathlib.Path(sys.argv[1]).write_text('ran')\n"
            (root / "sample").write_bytes(sample)
            (root / "curl").write_text(f"#!/bin/sh\nfor out; do :; done\ncp {shlex.quote(str(root / 'sample'))} \"$out\"\n")
            (root / "curl").chmod(0o755)
            environment = dict(os.environ, PATH=f"{root}:{os.environ['PATH']}")
            script = q.BOOTSTRAP.replace("/run/hy2qianyi.XXXXXXXX", str(root / "hy2qianyi.XXXXXXXX"))
            for digest, expected in (("0" * 64, False), (q.sha(sample), True)):
                result = subprocess.run(["bash", "-c", script, "hy2qianyi", q.SOURCE_URL, digest, str(root / "flag")],
                                        capture_output=True, env=environment)
                self.assertEqual(result.returncode == 0, expected, result.stderr)
                self.assertEqual((root / "flag").exists(), expected)
                self.assertFalse(list(root.glob("hy2qianyi.*")))


class ExportCleanupTests(unittest.TestCase):
    def test_export_without_guard_does_not_create_runtime_lock(self):
        host = q.Host(Path("/unused"))
        with patch.object(q, "exists", return_value=False), \
                patch.object(host, "blacklist_lock", side_effect=AssertionError("must not create a lock")), \
                patch.object(host, "guard_verify", return_value=None):
            self.assertEqual(host.source_blacklist({443}), (set(), set(), set()))

    def test_guard_state_without_native_lock_is_rejected_read_only(self):
        host = q.Host(Path("/unused"))
        with patch.object(q, "exists", side_effect=lambda p: p == q.GUARD_STATE), \
                patch.object(host, "blacklist_lock", side_effect=AssertionError("must not create a lock")):
            with self.assertRaises(q.MigrationError):
                host.source_blacklist({443})


if __name__ == "__main__":
    unittest.main()
