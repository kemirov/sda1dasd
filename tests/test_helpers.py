import asyncio
import hashlib
import json
import queue
import threading
import sqlite3
import sys
import types
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

PROJECT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_DIR))

import app  # noqa: E402


class HelperTests(unittest.TestCase):
    def test_window_geometry_is_validated_and_clamped(self):
        self.assertEqual(app.normalize_window_geometry("1280x820+100+50"), "1280x820")
        self.assertEqual(app.normalize_window_geometry("400x300"), "920x600")
        self.assertEqual(app.normalize_window_geometry("9000x9000"), "5000x4000")
        self.assertEqual(app.normalize_window_geometry("bad-value"), "1280x820")
    def test_proxy_config_socks5_with_auth(self):
        config = app.build_proxy_config(True, "SOCKS5", " proxy.example ", "1080", " user ", "secret")
        self.assertEqual(config["proxy_type"], "socks5")
        self.assertEqual(config["addr"], "proxy.example")
        self.assertEqual(config["port"], 1080)
        self.assertEqual(config["username"], "user")
        self.assertEqual(config["password"], "secret")
        self.assertTrue(config["rdns"])

    def test_proxy_config_http_without_auth(self):
        config = app.build_proxy_config(True, "HTTP CONNECT", "127.0.0.1", "8080", "", "")
        self.assertEqual(config["proxy_type"], "http")
        self.assertNotIn("username", config)
        self.assertNotIn("password", config)

    def test_proxy_config_rejects_bad_port_and_partial_auth(self):
        with self.assertRaises(ValueError):
            app.build_proxy_config(True, "SOCKS5", "localhost", "70000", "", "")
        with self.assertRaises(ValueError):
            app.build_proxy_config(True, "SOCKS5", "localhost", "1080", "user", "")

    def test_proxy_disabled_returns_none(self):
        self.assertIsNone(app.build_proxy_config(False, "SOCKS5", "", "not-a-port", "", ""))

    def test_empty_proxy_assignment_uses_windows_system_route(self):
        with TemporaryDirectory() as temp_dir:
            session_path = Path(temp_dir) / "windows-vpn.session"
            assignments = {}
            profile_id = app.resolve_proxy_profile_id(session_path, assignments, "")
            self.assertEqual(profile_id, "")
            self.assertIsNone(app.profile_to_telethon_proxy(None))

    def test_age_format_and_bad_cached_value(self):
        self.assertEqual(app.format_age(1_000, now=91_000), "1 д 1 ч")
        self.assertEqual(app.format_age(None, now=10), "—")
        self.assertEqual(app.format_age("bad", now=10), "—")

    def test_session_age_tick_updates_only_age_reminder_and_rotation_columns(self):
        original = [
            "account.session", "123456", "~ июль 2021", "Активна",
            "старый возраст", "старый таймер", "ВЫКЛ", "3",
            "09.12.2026 00:00 UTC", "Proxy A",
        ]
        updated = app.update_session_age_values(
            original, created_unix=1_000, rotation_enabled=True, now=4_600
        )
        self.assertEqual(updated[3], "Активна")
        self.assertEqual(updated[4], "1 ч 0 мин")
        self.assertEqual(updated[5], "23 ч 0 мин")
        self.assertEqual(updated[6], "ВКЛ")
        self.assertEqual(updated[7], "3")
        self.assertEqual(updated[8], "09.12.2026 00:00 UTC")
        self.assertEqual(updated[9], "Proxy A")
        self.assertEqual(original[4], "старый возраст")

    def test_auth_reminder_counts_down_from_current_authorization(self):
        self.assertEqual(app.seconds_until_auth_reminder(1_000, now=1_000), 86_400)
        self.assertEqual(app.format_auth_reminder(1_000, now=1_000), "24 ч 0 мин")
        self.assertEqual(app.format_auth_reminder(1_000, now=1_000 + 3_600), "23 ч 0 мин")

    def test_auth_reminder_reports_threshold_reached(self):
        self.assertEqual(app.seconds_until_auth_reminder(1_000, now=87_400), 0)
        self.assertEqual(app.format_auth_reminder(1_000, now=87_400), "24 ч пройдено · проверь")
        self.assertEqual(app.format_auth_reminder(1_000, now=87_460), "24 ч пройдено · проверь")

    def test_auth_reminder_handles_missing_or_invalid_date(self):
        self.assertIsNone(app.seconds_until_auth_reminder(None, now=1_000))
        self.assertIsNone(app.seconds_until_auth_reminder("bad", now=1_000))
        self.assertEqual(app.format_auth_reminder(None, now=1_000), "Нет данных")

    def test_utc_format_handles_bad_value(self):
        self.assertEqual(app.format_utc("bad"), "—")
        self.assertEqual(app.format_utc(None), "—")
        self.assertEqual(app.format_utc(1796119200), "01.12.2026 10:00 UTC")

    def test_phone_number_normalization(self):
        self.assertEqual(app.normalize_phone_number(" +7 (999) 000-00-00 "), "+79990000000")
        for invalid in ("79990000000", "+123", "+1234567abc", "++79990000000"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                app.normalize_phone_number(invalid)

    def test_atomic_json_roundtrip(self):
        with TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "state.json"
            app.write_json_atomic(path, {"ok": True, "label": "Renat"})
            self.assertEqual(app.read_json(path, {}), {"ok": True, "label": "Renat"})
            self.assertFalse(path.with_name(path.name + ".tmp").exists())

    def test_extract_telegram_app_login_code(self):
        self.assertEqual(app.extract_telegram_login_code("Telegram login code: 12345"), "12345")
        self.assertEqual(app.extract_telegram_login_code("Код входа: 654321"), "654321")
        self.assertEqual(app.extract_telegram_login_code("12345"), "12345")
        self.assertIsNone(app.extract_telegram_login_code("Hello, how are you? 12345"))

    def test_sqlite_backup_is_consistent_and_independent(self):
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = root / "input.session"
            destination = root / "backups" / "input.session"
            connection = sqlite3.connect(source)
            try:
                connection.execute("PRAGMA journal_mode=WAL")
                connection.execute("CREATE TABLE sessions (dc_id INTEGER, auth_key BLOB)")
                connection.execute("INSERT INTO sessions VALUES (?, ?)", (2, b"sample-auth-key"))
                connection.commit()
            finally:
                connection.close()

            app.backup_sqlite_session(source, destination)
            copied = sqlite3.connect(destination)
            try:
                self.assertEqual(copied.execute("PRAGMA integrity_check").fetchone()[0], "ok")
                self.assertEqual(copied.execute("SELECT dc_id, auth_key FROM sessions").fetchone(), (2, b"sample-auth-key"))
            finally:
                copied.close()
            self.assertTrue(destination.is_file())

    def test_corrupt_sqlite_backup_fails_without_final_file(self):
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = root / "bad.session"
            destination = root / "backups" / "bad.session"
            source.write_text("not a sqlite database", encoding="utf-8")
            with self.assertRaises(sqlite3.DatabaseError):
                app.backup_sqlite_session(source, destination)
            self.assertFalse(destination.exists())


    def test_windows_secret_storage_is_disabled_off_windows(self):
        if sys.platform == "win32":
            self.skipTest("DPAPI runtime test is Windows-only")
        self.assertIsNone(app.protect_windows_secret("sensitive-value"))
        self.assertIsNone(app.protect_windows_secret(""))
        self.assertEqual(app.unprotect_windows_secret("dpapi:not-valid"), "")

    def test_atomic_replace_rejects_invalid_replacement_and_keeps_source(self):
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = root / "current.session"
            replacement = root / "replacement.session"
            source.write_bytes(b"original-file")
            replacement.write_bytes(b"not-sqlite")
            before = hashlib.sha256(source.read_bytes()).hexdigest()
            with self.assertRaises(sqlite3.DatabaseError):
                app.atomic_replace_session(source, replacement)
            self.assertEqual(hashlib.sha256(source.read_bytes()).hexdigest(), before)

    def test_auto_code_reader_only_accepts_recent_777000_message(self):
        class MessageSource:
            async def iter_messages(self, entity, limit=20):
                self.entity = entity
                now = datetime.now(timezone.utc)
                yield types.SimpleNamespace(id=3, sender_id=12345, date=now, message="Login code: 11111")
                yield types.SimpleNamespace(id=2, sender_id=777000, date=now.replace(year=now.year - 1), message="Login code: 22222")
                yield types.SimpleNamespace(id=1, sender_id=777000, date=now, message="Login code: 33333")
        source = MessageSource()
        code = asyncio.run(app.wait_for_telegram_app_code(source, datetime.now(timezone.utc), timeout_seconds=1))
        self.assertEqual(code, "33333")
        self.assertEqual(source.entity, 777000)


class FakeClient:
    last_instance = None
    instances = []
    default_authorized = True
    fail_connect = False

    def __init__(self, *args, **kwargs):
        self.args = args
        self.kwargs = kwargs
        self.connected = False
        self.disconnected = False
        self.session_closed = False
        self.session = types.SimpleNamespace(close=self.close_session)
        self.authorized = FakeClient.default_authorized
        FakeClient.last_instance = self
        FakeClient.instances.append(self)

    def close_session(self):
        self.session_closed = True

    async def connect(self):
        if FakeClient.fail_connect:
            raise OSError("simulated network failure before connected")
        self.connected = True

    def is_connected(self):
        return self.connected

    async def is_user_authorized(self):
        return self.authorized

    async def get_me(self):
        return types.SimpleNamespace(id=123456789)

    async def __call__(self, _request):
        date_created = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
        auth = types.SimpleNamespace(current=True, date_created=date_created)
        other = types.SimpleNamespace(current=False, date_created=date_created)
        return types.SimpleNamespace(authorizations=[auth, other])

    async def disconnect(self):
        self.disconnected = True
        self.connected = False
        self.close_session()


class InspectionTests(unittest.TestCase):
    def setUp(self):
        self.fake_telethon = types.ModuleType("telethon")
        self.fake_telethon.TelegramClient = FakeClient
        self.fake_telethon.functions = types.SimpleNamespace(
            account=types.SimpleNamespace(GetAuthorizationsRequest=lambda: object())
        )

    def _create_session_db(self, path: Path) -> None:
        connection = sqlite3.connect(path)
        try:
            connection.execute("CREATE TABLE sessions (dc_id INTEGER, auth_key BLOB)")
            connection.execute("INSERT INTO sessions VALUES (?, ?)", (2, b"sample-auth-key"))
            connection.commit()
        finally:
            connection.close()

    def test_inspect_session_returns_account_and_leaves_source_unchanged(self):
        with TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "sample.session"
            self._create_session_db(source)
            before = hashlib.sha256(source.read_bytes()).hexdigest()
            with patch.dict(sys.modules, {"telethon": self.fake_telethon}):
                result = asyncio.run(app.inspect_session(source, 123, "a" * 32, None))
            after = hashlib.sha256(source.read_bytes()).hexdigest()
        self.assertEqual(result["account_id"], "123456789")
        self.assertEqual(result["auth_count"], 2)
        self.assertEqual(result["status"], "Активна")
        self.assertEqual(result["created_unix"], 1796119200)
        self.assertTrue(FakeClient.last_instance.disconnected)
        self.assertNotEqual(Path(FakeClient.last_instance.args[0]).resolve(), source.resolve())
        self.assertEqual(before, after)

    def test_inspection_closes_session_when_connect_fails_before_connected(self):
        with TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "sample.session"
            self._create_session_db(source)
            FakeClient.fail_connect = True
            try:
                with patch.dict(sys.modules, {"telethon": self.fake_telethon}):
                    with self.assertRaisesRegex(OSError, "simulated network failure"):
                        asyncio.run(app.inspect_session(source, 123, "a" * 32, None))
            finally:
                FakeClient.fail_connect = False
            client = FakeClient.last_instance
            inspection_path = Path(client.args[0]).with_suffix(".session")
            self.assertTrue(client.disconnected)
            self.assertTrue(client.session_closed)
            self.assertFalse(inspection_path.exists())

    def test_inspection_passes_proxy_to_telethon(self):
        proxy = {"proxy_type": "socks5", "addr": "127.0.0.1", "port": 1080, "rdns": True}
        with TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "sample.session"
            self._create_session_db(source)
            with patch.dict(sys.modules, {"telethon": self.fake_telethon}):
                asyncio.run(app.inspect_session(source, 123, "a" * 32, proxy))
        self.assertEqual(FakeClient.last_instance.kwargs["proxy"], proxy)

    def test_session_check_uses_short_timeout_and_no_hidden_retry_loop(self):
        with TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "sample.session"
            self._create_session_db(source)
            with patch.dict(sys.modules, {"telethon": self.fake_telethon}):
                asyncio.run(app.inspect_session(source, 123, "a" * 32, None))
        kwargs = FakeClient.last_instance.kwargs
        self.assertIsNone(kwargs["proxy"])
        self.assertEqual(kwargs["timeout"], app.CHECK_CONNECT_TIMEOUT)
        self.assertEqual(kwargs["connection_retries"], 0)
        self.assertEqual(kwargs["request_retries"], 0)

    def test_inspect_many_caps_parallel_checks(self):
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            files = [root / f"{index}.session" for index in range(7)]
            active = 0
            max_active = 0
            async def fake_inspect(path, api_id, api_hash, proxy):
                nonlocal active, max_active
                active += 1
                max_active = max(max_active, active)
                await asyncio.sleep(0.02)
                active -= 1
                return {
                    "file": path.name, "path": str(path), "status": "Активна",
                    "account_id": "123", "registration_estimate": None,
                    "phone": "", "first_name": "", "last_name": "", "username": "",
                    "created_unix": 1, "auth_count": 1, "last_checked": 1,
                    "details": "test",
                }
            events = queue.Queue()
            stop = threading.Event()
            with patch("app.inspect_session", new=fake_inspect):
                asyncio.run(app.inspect_many(files, 123, "a" * 32, None, events, stop))
            self.assertEqual(max_active, app.MAX_PARALLEL_SESSION_CHECKS)
            queued = []
            while not events.empty():
                queued.append(events.get_nowait())
            done = [event for event in queued if event[0] == "done"][-1]
            self.assertEqual(done[1:4], (7, 0, 7))

    def test_inspect_many_uses_proxy_assigned_to_each_session(self):
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            first = root / "first.session"
            second = root / "second.session"
            self._create_session_db(first)
            self._create_session_db(second)
            proxy_first = {"proxy_type": "socks5", "addr": "proxy-one.test", "port": 1080, "rdns": True}
            proxy_second = {"proxy_type": "http", "addr": "proxy-two.test", "port": 8080, "rdns": True}
            proxy_map = {str(first.resolve()): proxy_first, str(second.resolve()): proxy_second}
            events = queue.Queue()
            FakeClient.instances = []
            with patch.dict(sys.modules, {"telethon": self.fake_telethon}):
                asyncio.run(app.inspect_many(
                    [first, second], 123, "a" * 32, None, events, threading.Event(),
                    proxy_by_file=proxy_map,
                ))
            self.assertEqual(len(FakeClient.instances), 2)
            self.assertEqual(FakeClient.instances[0].kwargs["proxy"], proxy_first)
            self.assertEqual(FakeClient.instances[1].kwargs["proxy"], proxy_second)
            self.assertTrue(FakeClient.instances[0].disconnected)
            self.assertTrue(FakeClient.instances[1].disconnected)

    def test_unauthorized_session_is_reported_without_revocation(self):
        with TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "sample.session"
            self._create_session_db(source)
            FakeClient.default_authorized = False
            try:
                with patch.dict(sys.modules, {"telethon": self.fake_telethon}):
                    result = asyncio.run(app.inspect_session(source, 123, "a" * 32, None))
            finally:
                FakeClient.default_authorized = True
        self.assertEqual(result["status"], "Не авторизована")
        self.assertTrue(FakeClient.last_instance.disconnected)

class SystemConnectionTests(unittest.TestCase):
    def test_system_connection_uses_memory_session_and_no_proxy(self):
        class MemorySession:
            pass
        class FakeSystemClient:
            last_instance = None
            def __init__(self, session, api_id, api_hash, **kwargs):
                self.session = session
                self.api_id = api_id
                self.api_hash = api_hash
                self.kwargs = kwargs
                self.connected = False
                self.disconnected = False
                FakeSystemClient.last_instance = self
            async def connect(self):
                self.connected = True
            def is_connected(self):
                return self.connected
            async def disconnect(self):
                self.disconnected = True
                self.connected = False
        fake_telethon = types.ModuleType("telethon")
        fake_telethon.TelegramClient = FakeSystemClient
        fake_sessions = types.ModuleType("telethon.sessions")
        fake_sessions.MemorySession = MemorySession
        with patch.dict(sys.modules, {"telethon": fake_telethon, "telethon.sessions": fake_sessions}):
            result = asyncio.run(app.test_system_telegram_connection(123, "a" * 32))
        client = FakeSystemClient.last_instance
        self.assertIsInstance(client.session, MemorySession)
        self.assertIsNone(client.kwargs["proxy"])
        self.assertTrue(client.disconnected)
        self.assertTrue(result["ok"])
        self.assertEqual(result["route"], "Windows system network / VPN")


class ReauthenticationTests(unittest.TestCase):
    class FakeSession:
        def __init__(self, path: Path):
            self.path = path

        def save(self):
            connection = sqlite3.connect(self.path)
            try:
                connection.execute("CREATE TABLE IF NOT EXISTS sessions (dc_id INTEGER, auth_key BLOB)")
                connection.execute("INSERT INTO sessions VALUES (?, ?)", (2, b"new-auth-key"))
                connection.commit()
            finally:
                connection.close()

    class FakePasswordNeeded(Exception):
        pass

    class FakeAuthClient:
        expected_code = "12345"
        expected_password = "secret-2fa"
        account_id = 123456789
        require_password = False
        last_instance = None

        def __init__(self, session_name, *_args, **_kwargs):
            self.path = Path(str(session_name) + ".session")
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.touch()
            self.session = ReauthenticationTests.FakeSession(self.path)
            self.connected = False
            self.authorized = False
            self.logged_out = False
            ReauthenticationTests.FakeAuthClient.last_instance = self

        async def connect(self):
            self.connected = True

        def is_connected(self):
            return self.connected

        async def is_user_authorized(self):
            return self.authorized

        async def send_code_request(self, _phone):
            return types.SimpleNamespace(phone_code_hash="fake-hash")

        async def sign_in(self, phone=None, code=None, phone_code_hash=None, password=None):
            if password is not None:
                if password != self.expected_password:
                    raise ValueError("bad password")
                self.authorized = True
                return
            if self.require_password:
                raise ReauthenticationTests.FakePasswordNeeded()
            if code != self.expected_code or phone_code_hash != "fake-hash":
                raise ValueError("bad code")
            self.authorized = True

        async def get_me(self):
            return types.SimpleNamespace(id=self.account_id)

        async def log_out(self):
            self.logged_out = True
            self.authorized = False
            self.connected = False
            self.path.unlink(missing_ok=True)
            return True

        async def disconnect(self):
            if self.authorized:
                self.session.save()
            self.connected = False

    def setUp(self):
        self.temp = TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.source = self.root / "old.session"
        connection = sqlite3.connect(self.source)
        try:
            connection.execute("CREATE TABLE sessions (dc_id INTEGER, auth_key BLOB)")
            connection.execute("INSERT INTO sessions VALUES (?, ?)", (2, b"old-auth-key"))
            connection.commit()
        finally:
            connection.close()

        self.fake_telethon = types.ModuleType("telethon")
        self.fake_telethon.TelegramClient = self.FakeAuthClient
        self.fake_errors = types.ModuleType("telethon.errors")
        self.fake_errors.SessionPasswordNeededError = self.FakePasswordNeeded
        self.modules_patch = patch.dict(sys.modules, {
            "telethon": self.fake_telethon,
            "telethon.errors": self.fake_errors,
        })
        self.modules_patch.start()
        self.source_patch = patch(
            "app.inspect_session",
            new=unittest.mock.AsyncMock(return_value={
                "status": "Активна",
                "account_id": str(self.FakeAuthClient.account_id),
            }),
        )
        self.source_patch.start()

    def tearDown(self):
        self.source_patch.stop()
        self.modules_patch.stop()
        self.temp.cleanup()
        self.FakeAuthClient.require_password = False
        self.FakeAuthClient.account_id = 123456789

    def test_new_session_is_written_separately_and_old_file_is_untouched(self):
        before = hashlib.sha256(self.source.read_bytes()).hexdigest()
        output = self.root / "new_sessions"
        result = asyncio.run(app.create_new_session(
            self.source, output, 123, "a" * 32, "+79990000000", None,
            lambda _prompt, _secret: "12345",
        ))
        after = hashlib.sha256(self.source.read_bytes()).hexdigest()
        new_file = Path(result["path"])
        self.assertEqual(result["account_id"], str(self.FakeAuthClient.account_id))
        self.assertTrue(new_file.is_file())
        self.assertTrue(app.sqlite_integrity_ok(new_file))
        self.assertEqual(before, after)
        self.assertFalse(self.FakeAuthClient.last_instance.logged_out)

    def test_new_session_supports_manual_2fa_prompt(self):
        self.FakeAuthClient.require_password = True
        prompts = []

        def callback(prompt, secret):
            prompts.append((prompt, secret))
            return "secret-2fa" if secret else "12345"

        result = asyncio.run(app.create_new_session(
            self.source, self.root / "new_sessions", 123, "a" * 32,
            "+79990000000", None, callback,
        ))
        self.assertTrue(Path(result["path"]).is_file())
        self.assertEqual(len(prompts), 2)
        self.assertTrue(prompts[1][1])

    def test_new_session_prevents_second_pending_login_for_same_account(self):
        output = self.root / "new_sessions"
        output.mkdir()
        (output / f"account_{self.FakeAuthClient.account_id}_older.session").write_bytes(b"pending")
        with self.assertRaises(FileExistsError):
            asyncio.run(app.create_new_session(
                self.source, output, 123, "a" * 32,
                "+79990000000", None, lambda _prompt, _secret: "12345",
            ))

    def test_new_session_for_wrong_account_is_logged_out_and_removed(self):
        self.FakeAuthClient.account_id = 987654321
        with self.assertRaises(app.AccountMismatchError):
            asyncio.run(app.create_new_session(
                self.source, self.root / "new_sessions", 123, "a" * 32,
                "+79990000000", None, lambda _prompt, _secret: "12345",
            ))
        self.assertTrue(self.FakeAuthClient.last_instance.logged_out)
        self.assertFalse(list((self.root / "new_sessions").glob("*.session")))


class RotationWorkflowTests(unittest.TestCase):
    order = []
    clients = []
    reset_result = True

    class FakeSession:
        def __init__(self, path: Path):
            self.path = path

        def save(self):
            con = sqlite3.connect(self.path)
            try:
                con.execute("CREATE TABLE IF NOT EXISTS sessions (dc_id INTEGER, auth_key BLOB)")
                con.execute("DELETE FROM sessions")
                con.execute("INSERT INTO sessions VALUES (?, ?)", (2, b"new-rotated-auth-key"))
                con.commit()
            finally:
                con.close()

    class SentCodeTypeApp:
        pass

    class FakeRotateClient:
        account_id = 123456789
        old_created = datetime.fromtimestamp(1_000_000, tz=timezone.utc)
        provide_app_code = True
        require_password = False
        new_account_id_override = None

        def __init__(self, session_name, *_args, **_kwargs):
            self.base = Path(str(session_name))
            self.path = Path(str(session_name) + ".session")
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.is_old = "old_current" in self.base.name
            self.authorized = self.is_old
            self.connected = False
            self.logged_out = False
            self.session = RotationWorkflowTests.FakeSession(self.path)
            RotationWorkflowTests.clients.append(self)

        async def connect(self):
            self.connected = True

        def is_connected(self):
            return self.connected

        async def is_user_authorized(self):
            return self.authorized

        async def get_me(self):
            account_id = self.account_id
            if not self.is_old and self.new_account_id_override is not None:
                account_id = self.new_account_id_override
            return types.SimpleNamespace(id=account_id, phone="79990000000")

        async def __call__(self, request):
            request_name = type(request).__name__
            if request_name == "ResetAuthorizationsRequest":
                RotationWorkflowTests.order.append("reset")
                return RotationWorkflowTests.reset_result
            if request_name == "GetAuthorizationsRequest":
                created = self.old_created if self.is_old else datetime.now(timezone.utc)
                current = types.SimpleNamespace(current=True, date_created=created, hash=777, unconfirmed=False)
                authorizations = [current]
                if self.is_old and ("sign_in" in RotationWorkflowTests.order or "sign_in_2fa" in RotationWorkflowTests.order):
                    authorizations.append(types.SimpleNamespace(
                        current=False, date_created=datetime.now(timezone.utc),
                        hash=888, unconfirmed=True,
                    ))
                return types.SimpleNamespace(authorizations=authorizations)
            if request_name == "ChangeAuthorizationSettingsRequest":
                self.confirmed_hash = request.hash
                self.confirmed_value = request.confirmed
                RotationWorkflowTests.order.append("confirm")
                return True
            raise AssertionError(f"Unexpected Telethon request: {request_name}")

        async def send_code_request(self, phone):
            RotationWorkflowTests.order.append("send_code")
            self.phone = phone
            return types.SimpleNamespace(phone_code_hash="fake-hash", type=RotationWorkflowTests.SentCodeTypeApp())

        async def sign_in(self, phone=None, code=None, phone_code_hash=None, password=None):
            if password is not None:
                RotationWorkflowTests.order.append("sign_in_2fa")
                if password != "fake-2fa":
                    raise ValueError("invalid 2FA password")
                self.authorized = True
                return
            if self.require_password:
                from telethon.errors import SessionPasswordNeededError
                raise SessionPasswordNeededError("2FA required")
            if code != "12345" or phone_code_hash != "fake-hash":
                raise ValueError("invalid test code")
            RotationWorkflowTests.order.append("sign_in")
            self.authorized = True
            return types.SimpleNamespace(id=self.account_id)

        async def iter_messages(self, entity, limit=20):
            self.assert_service_peer = entity == 777000
            if not RotationWorkflowTests.FakeRotateClient.provide_app_code:
                return
            message = types.SimpleNamespace(
                id=1, sender_id=777000, date=datetime.now(timezone.utc),
                message="Telegram login code: 12345",
            )
            yield message

        async def log_out(self):
            if self.is_old:
                if "sign_in" not in RotationWorkflowTests.order and "sign_in_2fa" not in RotationWorkflowTests.order:
                    raise AssertionError("Old session was logged out before new login")
                RotationWorkflowTests.order.append("old_logout")
            else:
                RotationWorkflowTests.order.append("new_logout")
            self.logged_out = True
            self.authorized = False
            self.connected = False
            self.path.unlink(missing_ok=True)
            return True

        async def disconnect(self):
            if self.authorized and not self.is_old:
                self.session.save()
            self.connected = False

    FakeGetAuthorizationsRequest = type("GetAuthorizationsRequest", (), {})
    FakeResetAuthorizationsRequest = type("ResetAuthorizationsRequest", (), {})
    FakeChangeAuthorizationSettingsRequest = type(
        "ChangeAuthorizationSettingsRequest", (),
        {"__init__": lambda self, hash, confirmed: (setattr(self, "hash", hash), setattr(self, "confirmed", confirmed)) and None},
    )

    def setUp(self):
        self.temp = TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.source = self.root / "old.session"
        con = sqlite3.connect(self.source)
        try:
            con.execute("CREATE TABLE sessions (dc_id INTEGER, auth_key BLOB)")
            con.execute("INSERT INTO sessions VALUES (?, ?)", (2, b"old-renat-auth-key"))
            con.commit()
        finally:
            con.close()
        self.order.clear()
        self.clients.clear()
        type(self).reset_result = True
        self.FakeRotateClient.provide_app_code = True
        self.FakeRotateClient.require_password = False
        self.FakeRotateClient.new_account_id_override = None
        self.fake_telethon = types.ModuleType("telethon")
        self.fake_telethon.TelegramClient = self.FakeRotateClient
        self.fake_telethon.functions = types.SimpleNamespace(
            account=types.SimpleNamespace(
                GetAuthorizationsRequest=self.FakeGetAuthorizationsRequest,
                ChangeAuthorizationSettingsRequest=self.FakeChangeAuthorizationSettingsRequest,
            ),
            auth=types.SimpleNamespace(ResetAuthorizationsRequest=self.FakeResetAuthorizationsRequest),
        )
        self.fake_errors = types.ModuleType("telethon.errors")
        self.fake_errors.SessionPasswordNeededError = type("SessionPasswordNeededError", (Exception,), {})
        self.modules_patch = patch.dict(sys.modules, {
            "telethon": self.fake_telethon,
            "telethon.errors": self.fake_errors,
        })
        self.modules_patch.start()
        self.inspect_patch = patch(
            "app.inspect_session",
            new=unittest.mock.AsyncMock(return_value={
                "status": "Активна", "account_id": str(self.FakeRotateClient.account_id),
                "created_unix": 1_000_000, "phone": "79990000000",
            }),
        )
        self.inspect_patch.start()

    def tearDown(self):
        self.inspect_patch.stop()
        self.modules_patch.stop()
        self.temp.cleanup()

    def test_rotation_executes_reset_then_new_auth_then_old_logout(self):
        result = asyncio.run(app.rotate_existing_session(
            self.source, self.root / "backups", self.root / "new_sessions",
            123, "a" * 32, "+79990000000", None,
            lambda _prompt, _secret: "12345",
            code_wait_seconds=1,
        ))
        self.assertEqual(self.order, ["reset", "send_code", "sign_in", "confirm", "old_logout"])
        old_client = next(client for client in self.clients if client.is_old)
        self.assertEqual(old_client.confirmed_hash, 888)
        self.assertTrue(old_client.confirmed_value)
        self.assertEqual(result["account_id"], str(self.FakeRotateClient.account_id))
        self.assertEqual(result["status"], "Сессия успешно заменена")
        self.assertTrue(self.source.is_file())
        self.assertTrue(app.sqlite_integrity_ok(self.source))
        self.assertTrue(Path(result["backup"]).is_file())
        self.assertFalse(list((self.root / "new_sessions").glob("*.session")))
        current = sqlite3.connect(self.source)
        try:
            self.assertEqual(current.execute("SELECT auth_key FROM sessions").fetchone()[0], b"new-rotated-auth-key")
        finally:
            current.close()
        old_client = next(client for client in self.clients if client.is_old)
        self.assertTrue(old_client.assert_service_peer)

    def test_rotation_refuses_before_server_reset_when_session_is_too_fresh(self):
        self.inspect_patch.stop()
        self.inspect_patch = patch(
            "app.inspect_session",
            new=unittest.mock.AsyncMock(return_value={
                "status": "Активна", "account_id": str(self.FakeRotateClient.account_id),
                "created_unix": int(time.time()) - 3600,
            }),
        )
        self.inspect_patch.start()
        with patch.dict(sys.modules, {"telethon": self.fake_telethon, "telethon.errors": self.fake_errors}):
            with self.assertRaises(app.AuthorizationTooFreshError):
                asyncio.run(app.rotate_existing_session(
                    self.source, self.root / "backups", self.root / "new_sessions",
                    123, "a" * 32, "+79990000000", None,
                    lambda _prompt, _secret: "12345",
                ))
        self.assertEqual(self.order, [])
        self.assertEqual(len(self.clients), 0)

    def test_new_login_cancelled_after_reset_keeps_old_renat_session(self):
        self.FakeRotateClient.provide_app_code = False
        with self.assertRaises(app.UserCancelledOperation):
            asyncio.run(app.rotate_existing_session(
                self.source, self.root / "backups", self.root / "new_sessions",
                123, "a" * 32, "+79990000000", None,
                lambda _prompt, _secret: "",
                code_wait_seconds=1,
            ))
        old_client = next(client for client in self.clients if client.is_old)
        self.assertIn("reset", self.order)
        self.assertNotIn("old_logout", self.order)
        self.assertFalse(old_client.logged_out)
        self.assertTrue(self.source.is_file())



    def test_reset_refused_by_telegram_does_not_start_new_login(self):
        type(self).reset_result = False
        before = hashlib.sha256(self.source.read_bytes()).hexdigest()
        with self.assertRaisesRegex(RuntimeError, "не подтвердил сброс"):
            asyncio.run(app.rotate_existing_session(
                self.source, self.root / "backups", self.root / "new_sessions",
                123, "a" * 32, "+79990000000", None,
                lambda _prompt, _secret: "12345",
            ))
        self.assertEqual(self.order, ["reset"])
        self.assertEqual(before, hashlib.sha256(self.source.read_bytes()).hexdigest())
        self.assertFalse(list((self.root / "new_sessions").glob("*.session")))
        old_client = next(client for client in self.clients if client.is_old)
        self.assertFalse(old_client.logged_out)

    def test_rotation_manual_code_fallback_works_when_no_app_code_is_delivered(self):
        self.FakeRotateClient.provide_app_code = False
        prompts = []
        def callback(prompt, secret):
            prompts.append((prompt, secret))
            return "12345"
        result = asyncio.run(app.rotate_existing_session(
            self.source, self.root / "backups", self.root / "new_sessions",
            123, "a" * 32, "+79990000000", None,
            callback, code_wait_seconds=1,
        ))
        self.assertEqual(result["status"], "Сессия успешно заменена")
        self.assertEqual(len(prompts), 1)
        self.assertFalse(prompts[0][1])
        self.assertEqual(self.order, ["reset", "send_code", "sign_in", "confirm", "old_logout"])

    def test_rotation_supports_manual_two_factor_password(self):
        self.FakeRotateClient.require_password = True
        prompts = []
        def callback(prompt, secret):
            prompts.append((prompt, secret))
            return "fake-2fa" if secret else "12345"
        result = asyncio.run(app.rotate_existing_session(
            self.source, self.root / "backups", self.root / "new_sessions",
            123, "a" * 32, "+79990000000", None,
            callback, code_wait_seconds=1,
        ))
        self.assertEqual(result["status"], "Сессия успешно заменена")
        # Telegram selected in-app delivery, so the one-time code was read
        # from 777000; only the 2FA password was requested from the user.
        self.assertEqual([secret for _prompt, secret in prompts], [True])
        self.assertEqual(self.order, ["reset", "send_code", "sign_in_2fa", "confirm", "old_logout"])

    def test_wrong_account_after_reset_is_logged_out_without_replacing_old_file(self):
        before = hashlib.sha256(self.source.read_bytes()).hexdigest()
        self.FakeRotateClient.new_account_id_override = 987654321
        with self.assertRaises(app.AccountMismatchError):
            asyncio.run(app.rotate_existing_session(
                self.source, self.root / "backups", self.root / "new_sessions",
                123, "a" * 32, "+79990000000", None,
                lambda _prompt, _secret: "12345", code_wait_seconds=1,
            ))
        self.assertNotIn("old_logout", self.order)
        self.assertEqual(before, hashlib.sha256(self.source.read_bytes()).hexdigest())
        self.assertFalse(list((self.root / "new_sessions").glob("*.session")))
        new_client = next(client for client in self.clients if not client.is_old)
        self.assertTrue(new_client.logged_out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
