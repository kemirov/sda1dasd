from __future__ import annotations

import base64
import re
import socket
import time
import uuid
from pathlib import Path
from typing import Any


PROFILE_TYPES = ("SOCKS5", "HTTP CONNECT")
_SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9._:%-]+$")


def create_proxy_profile(
    name: str,
    proxy_type: str,
    host: str,
    port_text: str | int,
    username: str = "",
    password: str = "",
    profile_id: str | None = None,
) -> dict[str, Any]:
    """Validate fields and return an in-memory profile (password is not logged)."""
    clean_name = str(name).strip()
    clean_type = str(proxy_type).strip().upper()
    clean_host = str(host).strip().strip("[]")
    clean_username = str(username).strip()
    clean_password = str(password)

    if not clean_name:
        raise ValueError("Укажи название прокси-профиля.")
    if len(clean_name) > 60:
        raise ValueError("Название профиля должно быть не длиннее 60 символов.")
    if clean_type not in PROFILE_TYPES:
        raise ValueError("Тип прокси должен быть SOCKS5 или HTTP CONNECT.")
    if not clean_host or not _SAFE_HOST_RE.fullmatch(clean_host):
        raise ValueError("Укажи корректный адрес прокси без схемы http:// или socks5://.")
    try:
        port = int(str(port_text).strip())
    except (TypeError, ValueError):
        raise ValueError("Порт должен быть числом от 1 до 65535.") from None
    if not 1 <= port <= 65535:
        raise ValueError("Порт должен быть числом от 1 до 65535.")
    if bool(clean_username) != bool(clean_password):
        raise ValueError("Для прокси с авторизацией заполни и логин, и пароль.")
    if len(clean_username.encode("utf-8")) > 255 or len(clean_password.encode("utf-8")) > 255:
        raise ValueError("Логин и пароль SOCKS5 должны занимать не более 255 байт каждый.")

    return {
        "id": profile_id or uuid.uuid4().hex,
        "name": clean_name,
        "proxy_type": clean_type,
        "host": clean_host,
        "port": port,
        "username": clean_username,
        "password": clean_password,
    }


def profile_to_telethon_proxy(profile: dict[str, Any] | None) -> dict[str, Any] | None:
    if not profile:
        return None
    proxy_type = str(profile.get("proxy_type", "")).upper()
    if proxy_type not in PROFILE_TYPES:
        raise ValueError("В профиле указан неизвестный тип прокси.")
    try:
        port = int(profile.get("port"))
    except (TypeError, ValueError):
        raise ValueError("В профиле указан некорректный порт.") from None
    if not 1 <= port <= 65535:
        raise ValueError("В профиле указан некорректный порт.")
    host = str(profile.get("host", "")).strip()
    if not host:
        raise ValueError("В профиле не указан адрес прокси.")

    result: dict[str, Any] = {
        "proxy_type": "socks5" if proxy_type == "SOCKS5" else "http",
        "addr": host,
        "port": port,
        "rdns": True,
    }
    username = str(profile.get("username", "")).strip()
    password = str(profile.get("password", ""))
    if bool(username) != bool(password):
        raise ValueError("В профиле должны быть заполнены и логин, и пароль прокси.")
    if username:
        result["username"] = username
        result["password"] = password
    return result


def resolve_proxy_profile_id(
    session_path: str | Path,
    assignments: dict[str, str],
    default_profile_id: str = "",
) -> str:
    """Resolve one stable proxy profile for a session path; no dynamic failover."""
    key = str(Path(session_path).expanduser().resolve())
    return str(assignments.get(key) or default_profile_id or "")


def profile_label(profile: dict[str, Any] | None) -> str:
    if not profile:
        return "Без прокси"
    return f"{profile.get('name', 'Прокси')} · {profile.get('host', '')}:{profile.get('port', '')}"


def _recv_exact(sock: socket.socket, length: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < length:
        chunk = sock.recv(length - len(chunks))
        if not chunk:
            raise ConnectionError("Прокси закрыл соединение во время проверки.")
        chunks.extend(chunk)
    return bytes(chunks)


def _test_socks5(sock: socket.socket, config: dict[str, Any], target_host: str, target_port: int) -> None:
    username = str(config.get("username", "") or "")
    password = str(config.get("password", "") or "")
    methods = b"\x00\x02" if username else b"\x00"
    sock.sendall(b"\x05" + bytes([len(methods)]) + methods)
    version, method = _recv_exact(sock, 2)
    if version != 5 or method == 0xFF:
        raise ConnectionError("SOCKS5 не принял доступные методы авторизации.")
    if method == 0x02:
        if not username:
            raise ConnectionError("SOCKS5 требует логин и пароль, но они не заданы.")
        user_bytes = username.encode("utf-8")
        pass_bytes = password.encode("utf-8")
        sock.sendall(b"\x01" + bytes([len(user_bytes)]) + user_bytes + bytes([len(pass_bytes)]) + pass_bytes)
        auth_version, auth_status = _recv_exact(sock, 2)
        if auth_version != 1 or auth_status != 0:
            raise ConnectionError("SOCKS5 отклонил логин или пароль.")
    elif method != 0x00:
        raise ConnectionError("SOCKS5 выбрал неподдерживаемый метод авторизации.")

    domain = target_host.encode("idna")
    if len(domain) > 255:
        raise ValueError("Слишком длинное имя целевого узла.")
    request = b"\x05\x01\x00\x03" + bytes([len(domain)]) + domain + int(target_port).to_bytes(2, "big")
    sock.sendall(request)
    version, reply, _reserved, address_type = _recv_exact(sock, 4)
    if version != 5 or reply != 0:
        reasons = {
            1: "ошибка сервера прокси", 2: "доступ запрещён", 3: "сеть недоступна",
            4: "узел недоступен", 5: "соединение отклонено", 6: "истёк TTL",
            7: "команда не поддерживается", 8: "тип адреса не поддерживается",
        }
        raise ConnectionError("SOCKS5 не создал туннель: " + reasons.get(reply, f"код {reply}"))
    if address_type == 1:
        _recv_exact(sock, 4 + 2)
    elif address_type == 3:
        address_length = _recv_exact(sock, 1)[0]
        _recv_exact(sock, address_length + 2)
    elif address_type == 4:
        _recv_exact(sock, 16 + 2)
    else:
        raise ConnectionError("SOCKS5 вернул неизвестный формат адреса.")


def _test_http_connect(sock: socket.socket, config: dict[str, Any], target_host: str, target_port: int) -> None:
    authority = f"{target_host}:{target_port}"
    headers = [f"CONNECT {authority} HTTP/1.1", f"Host: {authority}", "Proxy-Connection: Keep-Alive"]
    username = str(config.get("username", "") or "")
    password = str(config.get("password", "") or "")
    if username:
        token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
        headers.append("Proxy-Authorization: Basic " + token)
    request = ("\r\n".join(headers) + "\r\n\r\n").encode("ascii")
    sock.sendall(request)
    response = bytearray()
    while b"\r\n\r\n" not in response and len(response) < 16_384:
        part = sock.recv(2048)
        if not part:
            break
        response.extend(part)
    if b"\r\n\r\n" not in response:
        raise ConnectionError("HTTP-прокси не вернул полный заголовок CONNECT.")
    status_line = bytes(response).split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
    match = re.match(r"^HTTP/\d(?:\.\d)?\s+(\d{3})", status_line)
    if not match:
        raise ConnectionError("HTTP-прокси вернул некорректный ответ CONNECT.")
    status_code = int(match.group(1))
    if status_code != 200:
        if status_code in (401, 407):
            raise ConnectionError("HTTP-прокси требует или отклонил авторизацию.")
        raise ConnectionError(f"HTTP CONNECT не создан: код {status_code}.")


def test_proxy_connection(
    config: dict[str, Any],
    target_host: str = "api.telegram.org",
    target_port: int = 443,
    timeout: float = 8.0,
) -> dict[str, Any]:
    """Test a single configured proxy tunnel; this does not rotate proxies."""
    started = time.perf_counter()
    proxy_host = str(config.get("addr", "")).strip()
    try:
        proxy_port = int(config.get("port"))
    except (TypeError, ValueError):
        raise ValueError("Некорректный порт прокси.") from None
    if not proxy_host or not 1 <= proxy_port <= 65535:
        raise ValueError("Некорректный адрес или порт прокси.")
    try:
        with socket.create_connection((proxy_host, proxy_port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            if config.get("proxy_type") == "socks5":
                _test_socks5(sock, config, target_host, target_port)
            elif config.get("proxy_type") == "http":
                _test_http_connect(sock, config, target_host, target_port)
            else:
                raise ValueError("Неизвестный тип прокси.")
    except (socket.timeout, TimeoutError) as exc:
        raise ConnectionError("Время проверки прокси истекло.") from exc
    except ConnectionError:
        raise
    except OSError as exc:
        # Do not expose credentials or full proxy URLs in error messages.
        raise ConnectionError(f"Не удалось подключиться к прокси ({type(exc).__name__}).") from exc
    elapsed_ms = int((time.perf_counter() - started) * 1000)
    return {"ok": True, "latency_ms": elapsed_ms, "target": f"{target_host}:{target_port}"}
