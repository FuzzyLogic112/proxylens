"""Injectable system adapter interface and Windows implementation."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Sequence
import ctypes
from dataclasses import dataclass
import locale
import os
import re
import socket
import subprocess
import sys
from typing import Any

try:
    import winreg
except ImportError:  # pragma: no cover - non-Windows fallback
    winreg = None  # type: ignore[assignment]

_WININET_KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
_WININET_CONN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings\Connections"
_USER_ENV_KEY = r"Environment"
_SYSTEM_ENV_KEY = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"

_ALLOWED_WININET_KEYS: frozenset[str] = frozenset(
    {
        "ProxyEnable",
        "ProxyServer",
        "ProxyOverride",
        "AutoConfigURL",
        "DefaultConnectionSettings",
    }
)

_INTERNET_OPTION_REFRESH = 37
_INTERNET_OPTION_SETTINGS_CHANGED = 39
_HWND_BROADCAST = 0xFFFF
_WM_SETTINGCHANGE = 0x001A
_SMTO_ABORTIFHUNG = 0x0002


@dataclass
class CommandResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


class SystemAdapter(ABC):
    """Abstraction over OS process execution, registry, environment, files, and DNS."""

    @abstractmethod
    def platform_name(self) -> str: ...

    @abstractmethod
    def run_command(self, args: Sequence[str], timeout: float = 3.0) -> CommandResult: ...

    @abstractmethod
    def read_wininet_settings(self) -> dict[str, Any]: ...

    @abstractmethod
    def write_wininet_settings(self, values: dict[str, Any]) -> None: ...

    @abstractmethod
    def read_env_vars(self) -> dict[str, dict[str, str]]: ...

    @abstractmethod
    def write_user_env_var(self, name: str, value: str | None) -> None: ...

    @abstractmethod
    def read_file_text(self, path: str) -> str | None: ...

    @abstractmethod
    def broadcast_proxy_refresh(self) -> None: ...

    @abstractmethod
    def resolve_host(self, hostname: str) -> list[str]: ...

    @abstractmethod
    def hostname(self) -> str: ...


class WindowsSystemAdapter(SystemAdapter):
    """Windows implementation backed by ``subprocess``, ``winreg``, ``ctypes``, and ``socket``."""

    @staticmethod
    def decode_bytes(data: bytes) -> str:
        """Decode Windows command or file output cleanly across UTF-8 and CP936/locale encodings."""
        if not data:
            return ""
        try:
            return data.decode("utf-8-sig")
        except UnicodeDecodeError:
            pass

        preferred = locale.getpreferredencoding(False) or "cp936"
        try:
            local_text = data.decode(preferred)
        except (UnicodeDecodeError, LookupError):
            return data.decode("cp936", errors="replace")

        # Single-byte code pages (notably cp1252 and cp437) can silently
        # accept GBK. Preserve successful multibyte decoding and isolated
        # accents such as the é in "réseau" when looking for Chinese output.
        if len(local_text) == len(data) and re.search(rb"[\x80-\xff]{2}", data):
            try:
                chinese = data.decode("cp936")
            except UnicodeDecodeError:
                return local_text
            if re.search(r"[\u4e00-\u9fff]", chinese):
                return chinese
        return local_text

    def platform_name(self) -> str:
        return sys.platform

    def run_command(self, args: Sequence[str], timeout: float = 3.0) -> CommandResult:
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
        try:
            proc = subprocess.run(
                list(args),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=timeout,
                shell=False,
                creationflags=creationflags,
            )
            return CommandResult(
                returncode=proc.returncode,
                stdout=self.decode_bytes(proc.stdout or b""),
                stderr=self.decode_bytes(proc.stderr or b""),
                timed_out=False,
            )
        except subprocess.TimeoutExpired as exc:
            out_bytes = exc.stdout if isinstance(exc.stdout, bytes) else (exc.stdout or "").encode("utf-8", errors="replace")
            err_bytes = exc.stderr if isinstance(exc.stderr, bytes) else (exc.stderr or "").encode("utf-8", errors="replace")
            return CommandResult(
                returncode=-1,
                stdout=self.decode_bytes(out_bytes),
                stderr=self.decode_bytes(err_bytes),
                timed_out=True,
            )
        except OSError as exc:
            return CommandResult(
                returncode=-1,
                stdout="",
                stderr=str(exc),
                timed_out=False,
            )

    def _read_reg_value(self, root: Any, subkey: str, name: str) -> Any:
        if winreg is None:
            return None
        try:
            with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as key:
                value, _ = winreg.QueryValueEx(key, name)
                return value
        except OSError:
            return None

    def read_wininet_settings(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "ProxyEnable": None,
            "ProxyServer": None,
            "ProxyOverride": None,
            "AutoConfigURL": None,
            "DefaultConnectionSettings": None,
        }
        if winreg is None:
            return result

        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _WININET_KEY, 0, winreg.KEY_READ) as key:
                for name in ("ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL"):
                    try:
                        value, _ = winreg.QueryValueEx(key, name)
                        result[name] = value
                    except FileNotFoundError:
                        result[name] = None
        except OSError:
            pass

        conn_val = self._read_reg_value(
            winreg.HKEY_CURRENT_USER,
            _WININET_CONN_KEY,
            "DefaultConnectionSettings",
        )
        result["DefaultConnectionSettings"] = bytes(conn_val) if isinstance(conn_val, (bytes, bytearray)) else None
        return result

    def write_wininet_settings(self, values: dict[str, Any]) -> None:
        if winreg is None:
            raise NotImplementedError("WinINet registry writes are only supported on Windows")

        unknown = set(values) - _ALLOWED_WININET_KEYS
        if unknown:
            raise ValueError(f"Unsupported WinINet registry keys: {sorted(unknown)}")

        main_keys = {k: v for k, v in values.items() if k != "DefaultConnectionSettings"}
        if main_keys:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _WININET_KEY, 0, winreg.KEY_SET_VALUE) as key:
                for name, value in main_keys.items():
                    if name == "ProxyEnable":
                        if value is None:
                            self._delete_value_if_exists(key, name)
                        else:
                            winreg.SetValueEx(key, name, 0, winreg.REG_DWORD, int(value))
                    elif name == "AutoConfigURL":
                        if value is None or value == "":
                            self._delete_value_if_exists(key, name)
                        else:
                            winreg.SetValueEx(key, name, 0, winreg.REG_SZ, str(value))
                    else:
                        if value is None:
                            self._delete_value_if_exists(key, name)
                        else:
                            winreg.SetValueEx(key, name, 0, winreg.REG_SZ, str(value))

        if "DefaultConnectionSettings" in values:
            blob = values["DefaultConnectionSettings"]
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                _WININET_CONN_KEY,
                0,
                winreg.KEY_SET_VALUE,
            ) as key:
                if blob is None:
                    self._delete_value_if_exists(key, "DefaultConnectionSettings")
                elif isinstance(blob, (bytes, bytearray)):
                    winreg.SetValueEx(
                        key,
                        "DefaultConnectionSettings",
                        0,
                        winreg.REG_BINARY,
                        bytes(blob),
                    )
                else:
                    raise TypeError("DefaultConnectionSettings must be bytes, bytearray, or None")

    @staticmethod
    def _delete_value_if_exists(key: Any, name: str) -> None:
        if winreg is None:
            return
        try:
            winreg.DeleteValue(key, name)
        except FileNotFoundError:
            pass

    @staticmethod
    def _read_reg_env_dict(root: Any, subkey: str) -> dict[str, str]:
        if winreg is None:
            return {}
        out: dict[str, str] = {}
        try:
            with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as key:
                index = 0
                while True:
                    try:
                        name, value, _ = winreg.EnumValue(key, index)
                    except OSError:
                        break
                    if isinstance(value, str):
                        out[name] = value
                    index += 1
        except OSError:
            return {}
        return out

    def read_env_vars(self) -> dict[str, dict[str, str]]:
        user_vars: dict[str, str] = {}
        system_vars: dict[str, str] = {}
        if winreg is not None:
            user_vars = self._read_reg_env_dict(winreg.HKEY_CURRENT_USER, _USER_ENV_KEY)
            system_vars = self._read_reg_env_dict(winreg.HKEY_LOCAL_MACHINE, _SYSTEM_ENV_KEY)
        return {
            "process": dict(os.environ),
            "user": user_vars,
            "system": system_vars,
        }

    def write_user_env_var(self, name: str, value: str | None) -> None:
        if winreg is None:
            raise NotImplementedError("User environment writes are only supported on Windows")
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _USER_ENV_KEY, 0, winreg.KEY_SET_VALUE) as key:
            if value is None:
                self._delete_value_if_exists(key, name)
            else:
                winreg.SetValueEx(key, name, 0, winreg.REG_SZ, str(value))

    def read_file_text(self, path: str) -> str | None:
        try:
            with open(path, "rb") as fh:
                return self.decode_bytes(fh.read())
        except OSError:
            return None

    def broadcast_proxy_refresh(self) -> None:
        if sys.platform != "win32" or not hasattr(ctypes, "windll"):
            return
        from ctypes import wintypes

        wininet = ctypes.windll.wininet
        wininet.InternetSetOptionW.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.LPVOID,
            wintypes.DWORD,
        ]
        wininet.InternetSetOptionW.restype = wintypes.BOOL
        wininet.InternetSetOptionW(0, _INTERNET_OPTION_SETTINGS_CHANGED, 0, 0)
        wininet.InternetSetOptionW(0, _INTERNET_OPTION_REFRESH, 0, 0)

        user32 = ctypes.windll.user32
        user32.SendMessageTimeoutW.argtypes = [
            wintypes.HWND,
            wintypes.UINT,
            wintypes.WPARAM,
            wintypes.LPCWSTR,
            wintypes.UINT,
            wintypes.UINT,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        user32.SendMessageTimeoutW.restype = wintypes.LPARAM
        result = ctypes.c_size_t(0)
        user32.SendMessageTimeoutW(
            _HWND_BROADCAST,
            _WM_SETTINGCHANGE,
            0,
            "Environment",
            _SMTO_ABORTIFHUNG,
            1000,
            ctypes.byref(result),
        )

    def resolve_host(self, hostname: str) -> list[str]:
        infos = socket.getaddrinfo(hostname, None)
        ips = [info[4][0] for info in infos if info[4]]
        return list(dict.fromkeys(ips))

    def hostname(self) -> str:
        return socket.gethostname()
