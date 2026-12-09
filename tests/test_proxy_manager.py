import socket
import threading
import unittest
import tempfile
from contextlib import closing
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from proxy_manager import create_proxy_profile, profile_to_telethon_proxy, resolve_proxy_profile_id, test_proxy_connection


def _recv_exact(sock, size):
    data = b""
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise ConnectionError("unexpected close")
        data += part
    return data


class ProxyProfileTests(unittest.TestCase):
    def test_create_and_convert_socks5_profile(self):
        profile = create_proxy_profile("Home", "SOCKS5", "127.0.0.1", "1080", "alice", "secret")
        config = profile_to_telethon_proxy(profile)
        self.assertEqual(config["proxy_type"], "socks5")
        self.assertEqual(config["addr"], "127.0.0.1")
        self.assertEqual(config["port"], 1080)
        self.assertEqual(config["username"], "alice")
        self.assertEqual(config["password"], "secret")

    def test_profile_requires_valid_port_and_auth_pair(self):
        with self.assertRaises(ValueError):
            create_proxy_profile("bad", "SOCKS5", "127.0.0.1", "70000")
        with self.assertRaises(ValueError):
            create_proxy_profile("bad", "HTTP CONNECT", "proxy.test", "443", "user", "")
        with self.assertRaises(ValueError):
            create_proxy_profile("bad", "HTTP CONNECT", "proxy.test/path", "443")

    def test_empty_profile_means_direct_connection(self):
        self.assertIsNone(profile_to_telethon_proxy(None))

    def test_assignment_overrides_default_proxy_profile(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            session = Path(temp_dir) / "one.session"
            assignments = {str(session.resolve()): "profile-specific"}
            self.assertEqual(resolve_proxy_profile_id(session, assignments, "default"), "profile-specific")
            self.assertEqual(resolve_proxy_profile_id(Path(temp_dir) / "two.session", assignments, "default"), "default")
            self.assertEqual(resolve_proxy_profile_id(Path(temp_dir) / "two.session", assignments, ""), "")


class ProxyConnectivityTests(unittest.TestCase):
    def _run_local_proxy(self, handler):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        host, port = listener.getsockname()
        error = []

        def run():
            try:
                conn, _ = listener.accept()
                with conn:
                    conn.settimeout(2)
                    handler(conn)
            except Exception as exc:
                error.append(exc)
            finally:
                listener.close()

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        return host, port, thread, error

    def test_socks5_no_auth_tunnel(self):
        def handler(conn):
            greeting = _recv_exact(conn, 3)
            self.assertEqual(greeting, b"\x05\x01\x00")
            conn.sendall(b"\x05\x00")
            head = _recv_exact(conn, 4)
            self.assertEqual(head[:3], b"\x05\x01\x00")
            if head[3] == 3:
                length = _recv_exact(conn, 1)[0]
                _recv_exact(conn, length + 2)
            elif head[3] == 1:
                _recv_exact(conn, 6)
            conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50")

        host, port, thread, errors = self._run_local_proxy(handler)
        result = test_proxy_connection({"proxy_type": "socks5", "addr": host, "port": port}, target_host="example.com")
        thread.join(timeout=2)
        self.assertTrue(result["ok"])
        self.assertGreaterEqual(result["latency_ms"], 0)
        self.assertFalse(errors)

    def test_socks5_username_password_authentication(self):
        captured = {}

        def handler(conn):
            greeting = _recv_exact(conn, 4)
            self.assertEqual(greeting, b"\x05\x02\x00\x02")
            conn.sendall(b"\x05\x02")
            auth_header = _recv_exact(conn, 2)
            username = _recv_exact(conn, auth_header[1])
            password_len = _recv_exact(conn, 1)[0]
            password = _recv_exact(conn, password_len)
            captured["auth"] = (username.decode(), password.decode())
            conn.sendall(b"\x01\x00")
            head = _recv_exact(conn, 4)
            if head[3] == 3:
                length = _recv_exact(conn, 1)[0]
                _recv_exact(conn, length + 2)
            elif head[3] == 1:
                _recv_exact(conn, 6)
            conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50")

        host, port, thread, errors = self._run_local_proxy(handler)
        result = test_proxy_connection({
            "proxy_type": "socks5", "addr": host, "port": port,
            "username": "renat-user", "password": "local-secret",
        })
        thread.join(timeout=2)
        self.assertTrue(result["ok"])
        self.assertEqual(captured["auth"], ("renat-user", "local-secret"))
        self.assertFalse(errors)

    def test_http_connect_tunnel(self):
        captured = {}

        def handler(conn):
            request = b""
            while b"\r\n\r\n" not in request and len(request) < 8192:
                request += conn.recv(1024)
            captured["request"] = request.decode("ascii", errors="replace")
            conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")

        host, port, thread, errors = self._run_local_proxy(handler)
        result = test_proxy_connection({"proxy_type": "http", "addr": host, "port": port}, target_host="api.telegram.org")
        thread.join(timeout=2)
        self.assertTrue(result["ok"])
        self.assertIn("CONNECT api.telegram.org:443", captured["request"])
        self.assertFalse(errors)

    def test_http_connect_auth_header_sent_without_exposing_credentials_in_result(self):
        captured = {}

        def handler(conn):
            request = b""
            while b"\r\n\r\n" not in request and len(request) < 8192:
                request += conn.recv(1024)
            captured["request"] = request.decode("ascii", errors="replace")
            conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")

        host, port, thread, errors = self._run_local_proxy(handler)
        result = test_proxy_connection({
            "proxy_type": "http", "addr": host, "port": port,
            "username": "test-user", "password": "never-log-this",
        })
        thread.join(timeout=2)
        self.assertTrue(result["ok"])
        self.assertIn("Proxy-Authorization: Basic", captured["request"])
        self.assertNotIn("never-log-this", repr(result))
        self.assertFalse(errors)

    def test_http_proxy_auth_rejection_is_reported(self):
        def handler(conn):
            while b"\r\n\r\n" not in (request := conn.recv(4096)):
                pass
            conn.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")

        host, port, thread, _errors = self._run_local_proxy(handler)
        with self.assertRaisesRegex(ConnectionError, "отклонил авторизацию"):
            test_proxy_connection({"proxy_type": "http", "addr": host, "port": port})
        thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
