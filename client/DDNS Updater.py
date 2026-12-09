#!/usr/bin/env python3
import configparser
import ipaddress
import json
import os
import ssl
import sys
import threading
import time
import tkinter as tk
from tkinter import ttk
import urllib.error
import urllib.parse
import urllib.request

try:
    import pystray
    from PIL import Image as PilImage
    HAS_TRAY = True
except ImportError:
    pystray = None
    PilImage = None
    HAS_TRAY = False

DEFAULT_MAX_UPDATERS = 5
MIN_UPDATERS = 1
MAX_UPDATERS_LIMIT = 50
INTERVAL_SECONDS = 3600  # 1 hour

DEFAULT_WIN_W = 520
DEFAULT_WIN_H = 660
CF_ORANGE = "#f6821f"
CF_ORANGE_DARK = "#d96b0f"
SWITCH_OFF_BG = "#475569"

TTL_OPTIONS: list[tuple[str, int]] = [
    ("Auto", 1),
    ("1 min", 60),
    ("2 min", 120),
    ("5 min", 300),
    ("10 min", 600),
    ("15 min", 900),
    ("30 min", 1800),
    ("1 hr", 3600),
    ("2 hr", 7200),
    ("5 hr", 18000),
    ("12 hr", 43200),
    ("1 day", 86400),
]
TTL_LABELS = [label for label, _ in TTL_OPTIONS]
TTL_LABEL_TO_SECONDS = dict(TTL_OPTIONS)
TTL_SECONDS_TO_LABEL = {seconds: label for label, seconds in TTL_OPTIONS}

IP4_ECHO_URLS = [
    "https://api4.ipify.org?format=json",
    "https://ipv4.icanhazip.com",
]

IP6_ECHO_URLS = [
    "https://api6.ipify.org?format=json",
    "https://ipv6.icanhazip.com",
]


def get_app_dir() -> str:
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def get_resource_path(filename: str) -> str:
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        bundled_path = os.path.join(sys._MEIPASS, filename)
        if os.path.exists(bundled_path):
            return bundled_path
    local_path = os.path.join(get_app_dir(), filename)
    if os.path.exists(local_path):
        return local_path
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), filename)


SCRIPT_DIR = get_app_dir()
INI_PATH = os.path.join(SCRIPT_DIR, "parameters.ini")
ICON_PATH = get_resource_path("app.ico")


def sanitize_max_updaters(raw_value: object) -> int:
    try:
        parsed = int(str(raw_value).strip())
    except (ValueError, TypeError):
        return DEFAULT_MAX_UPDATERS
    return max(MIN_UPDATERS, min(MAX_UPDATERS_LIMIT, parsed))


def validate_ipv4(ip_str: str) -> str:
    addr = ipaddress.ip_address(ip_str.strip())
    if addr.version != 4:
        raise ValueError(f"Invalid IPv4 address: {ip_str.strip()}")
    return str(addr)


def validate_ipv6(ip_str: str) -> str:
    addr = ipaddress.ip_address(ip_str.strip().strip("[]"))
    if addr.version != 6:
        raise ValueError(f"Invalid IPv6 address: {ip_str.strip()}")
    return str(addr)


def timestamp() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


def format_remaining(seconds: int) -> str:
    seconds = max(0, int(seconds))
    hours = seconds // 3600
    minutes = (seconds % 3600) // 60
    return f"{seconds:,}s ({hours} Hour {minutes} Minutes)"


def format_record_ttl(ttl_seconds: int | float | str | None) -> str:
    if ttl_seconds is None or ttl_seconds == "":
        return "-"
    if isinstance(ttl_seconds, str):
        cleaned = ttl_seconds.strip()
        if not cleaned:
            return "-"
        if cleaned.lower() == "auto":
            return "Auto"
        if cleaned in TTL_LABEL_TO_SECONDS:
            return cleaned
    try:
        num = float(ttl_seconds)
    except (ValueError, TypeError):
        return "-"
    if num <= 0:
        return "-"
    secs = int(num)
    if secs == 1:
        return "Auto"
    if secs in TTL_SECONDS_TO_LABEL:
        return TTL_SECONDS_TO_LABEL[secs]
    return f"{secs}s"


def format_proxy_status(proxied_flag: bool | None) -> str:
    if isinstance(proxied_flag, bool):
        return "Proxied" if proxied_flag else "DNS Only"
    return "Unknown"


def normalize_worker_url(worker_input: str) -> str:
    cleaned = worker_input.strip().rstrip("/")
    if not cleaned:
        return ""
    if not cleaned.startswith(("https://", "http://")):
        cleaned = f"https://{cleaned}"
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme != "https" or not parsed.netloc:
        return ""
    return urllib.parse.urlunparse((parsed.scheme, parsed.netloc, parsed.path.rstrip("/"), "", "", ""))


def get_ssl_context() -> ssl.SSLContext:
    try:
        import certifi
        ctx = ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


SSL_CONTEXT = get_ssl_context()


def _normalize_ttl_label(raw: object) -> str:
    label = str(raw).strip()
    return label if label in TTL_LABEL_TO_SECONDS else ""


def _is_entry_editable(widget: tk.Misc) -> bool:
    try:
        states = widget.state()
    except tk.TclError:
        return False
    return "disabled" not in states and "readonly" not in states


def _has_entry_selection(widget: tk.Entry) -> bool:
    try:
        return bool(widget.selection_present())
    except tk.TclError:
        return False


def _clipboard_has_text(widget: tk.Misc) -> bool:
    try:
        return bool(widget.clipboard_get())
    except tk.TclError:
        return False


def _entry_cut(widget: tk.Entry) -> None:
    if not _is_entry_editable(widget) or not _has_entry_selection(widget):
        return
    widget.event_generate("<<Cut>>")


def _entry_copy(widget: tk.Entry) -> None:
    if not _has_entry_selection(widget):
        return
    widget.event_generate("<<Copy>>")


def _entry_paste(widget: tk.Entry) -> None:
    if not _is_entry_editable(widget) or not _clipboard_has_text(widget):
        return
    widget.event_generate("<<Paste>>")


def _entry_delete(widget: tk.Entry) -> None:
    if not _is_entry_editable(widget):
        return
    if _has_entry_selection(widget):
        widget.delete(tk.SEL_FIRST, tk.SEL_LAST)
    else:
        try:
            widget.delete(tk.INSERT)
        except tk.TclError:
            pass


def _entry_select_all(widget: tk.Entry) -> None:
    widget.select_range(0, tk.END)
    widget.icursor(tk.END)


def attach_edit_context_menu(widget: tk.Entry) -> None:
    menu = tk.Menu(widget, tearoff=0)
    menu.add_command(label="Cut", command=lambda w=widget: _entry_cut(w))
    menu.add_command(label="Copy", command=lambda w=widget: _entry_copy(w))
    menu.add_command(label="Paste", command=lambda w=widget: _entry_paste(w))
    menu.add_command(label="Delete", command=lambda w=widget: _entry_delete(w))
    menu.add_separator()
    menu.add_command(label="Select All", command=lambda w=widget: _entry_select_all(w))

    def show_menu(event: tk.Event) -> str:
        widget.focus_set()
        editable = _is_entry_editable(widget)
        has_sel = _has_entry_selection(widget)
        has_clip = _clipboard_has_text(widget)
        has_text = bool(widget.get())

        menu.entryconfigure("Cut", state=(tk.NORMAL if (editable and has_sel) else tk.DISABLED))
        menu.entryconfigure("Copy", state=(tk.NORMAL if has_sel else tk.DISABLED))
        menu.entryconfigure("Paste", state=(tk.NORMAL if (editable and has_clip) else tk.DISABLED))
        menu.entryconfigure("Delete", state=(tk.NORMAL if (editable and (has_sel or has_text)) else tk.DISABLED))
        menu.entryconfigure("Select All", state=(tk.NORMAL if has_text else tk.DISABLED))

        menu.tk_popup(event.x_root, event.y_root)
        return "break"

    widget.bind("<Button-3>", show_menu, add="+")
    widget.bind("<Button-2>", show_menu, add="+")


class ProxySwitchWidget(tk.Frame):
    """Toggle switch that turns Cloudflare orange (#f6821f) when Proxied is enabled."""

    def __init__(self, parent: tk.Misc, variable: tk.BooleanVar, command=None) -> None:
        super().__init__(parent)
        self.variable = variable
        self.command = command
        self._disabled = False

        self.label_var = tk.StringVar()
        self.label = tk.Label(self, textvariable=self.label_var, font=("TkDefaultFont", 9, "bold"))
        self.label.pack(side=tk.LEFT, padx=(0, 5))

        self.canvas = tk.Canvas(
            self,
            width=38,
            height=20,
            highlightthickness=0,
            bd=0,
            cursor="hand2",
        )
        self.canvas.pack(side=tk.LEFT)
        self.canvas.bind("<Button-1>", self._on_click)

        self._trace_id = self.variable.trace_add("write", lambda *_: self._redraw())
        self._redraw()

    def _on_click(self, _event=None) -> None:
        if self._disabled:
            return
        next_val = not bool(self.variable.get())
        self.variable.set(next_val)
        self._redraw()
        if callable(self.command):
            self.command()

    def set_enabled(self, enabled: bool) -> None:
        self._disabled = not bool(enabled)
        self.canvas.configure(cursor=("hand2" if enabled else "arrow"))

    def _redraw(self) -> None:
        is_proxied = bool(self.variable.get())
        self.label_var.set("Proxied" if is_proxied else "DNS Only")
        self.label.configure(fg=(CF_ORANGE if is_proxied else "#64748b"))

        track_color = CF_ORANGE if is_proxied else SWITCH_OFF_BG
        self.canvas.delete("all")
        r = 9
        x0, y0, x1, y1 = 1, 1, 37, 19
        self.canvas.create_oval(x0, y0, x0 + 2 * r, y1, fill=track_color, outline=track_color)
        self.canvas.create_oval(x1 - 2 * r, y0, x1, y1, fill=track_color, outline=track_color)
        self.canvas.create_rectangle(x0 + r, y0, x1 - r, y1, fill=track_color, outline=track_color)

        knob_x = (x1 - r - 6) if is_proxied else (x0 + r - 6)
        self.canvas.create_oval(knob_x, 3, knob_x + 14, 17, fill="#ffffff", outline="#ffffff")


def load_all_parameters() -> tuple[int, list[dict]]:
    config = configparser.ConfigParser()
    ini_exists = os.path.exists(INI_PATH)
    if ini_exists:
        config.read(INI_PATH, encoding="utf-8")

    max_updaters = DEFAULT_MAX_UPDATERS
    if "settings" in config:
        max_updaters = sanitize_max_updaters(config["settings"].get("max_updaters", DEFAULT_MAX_UPDATERS))

    slots: list[dict] = []
    for idx in range(1, max_updaters + 1):
        section_name = f"updater_{idx}"
        if section_name in config:
            sec = config[section_name]
            enabled = sec.getboolean("enabled", fallback=(idx == 1 and not ini_exists))
            ipv6_val = sec.get("ipv6", "").strip()
            enable_ipv6 = sec.getboolean("enable_ipv6", fallback=bool(ipv6_val))
            slots.append({
                "enabled": enabled,
                "hostname": sec.get("hostname", "").strip(),
                "worker": sec.get("worker", "").strip(),
                "secret": sec.get("secret", "").strip(),
                "ip": sec.get("ip", "").strip(),
                "enable_ipv6": enable_ipv6,
                "ipv6": ipv6_val,
                "ttl": _normalize_ttl_label(sec.get("ttl", "")),
                "proxied": sec.getboolean("proxied", fallback=False),
            })
        else:
            slots.append({
                "enabled": idx == 1 and not ini_exists,
                "hostname": "",
                "worker": "",
                "secret": "",
                "ip": "",
                "enable_ipv6": False,
                "ipv6": "",
                "ttl": "",
                "proxied": False,
            })
    return max_updaters, slots


def write_all_parameters(max_updaters: int, slots_data: list[dict]) -> None:
    os.makedirs(SCRIPT_DIR, exist_ok=True)
    clean_max = sanitize_max_updaters(max_updaters)
    config = configparser.ConfigParser()
    config["settings"] = {"max_updaters": str(clean_max)}
    for idx in range(1, clean_max + 1):
        item = slots_data[idx - 1] if idx - 1 < len(slots_data) else {}
        ipv6_enabled = bool(item.get("enable_ipv6", False))
        config[f"updater_{idx}"] = {
            "enabled": "true" if item.get("enabled") else "false",
            "hostname": str(item.get("hostname", "")).strip(),
            "worker": str(item.get("worker", "")).strip(),
            "secret": str(item.get("secret", "")).strip(),
            "ip": str(item.get("ip", "")).strip(),
            "enable_ipv6": "true" if ipv6_enabled else "false",
            "ipv6": str(item.get("ipv6", "")).strip() if ipv6_enabled else "",
            "ttl": _normalize_ttl_label(item.get("ttl", "")),
            "proxied": "true" if item.get("proxied") else "false",
        }

    tmp_path = f"{INI_PATH}.tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        config.write(f)
    try:
        os.chmod(tmp_path, 0o600)
    except OSError:
        pass
    os.replace(tmp_path, INI_PATH)
    try:
        os.chmod(INI_PATH, 0o600)
    except OSError:
        pass


def get_external_ipv4() -> str:
    last_err = None
    for url in IP4_ECHO_URLS:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "ddns-multi-gui/1.0"})
            with urllib.request.urlopen(req, timeout=10, context=SSL_CONTEXT) as resp:
                raw = resp.read().decode("utf-8").strip()
                ip_str = (json.loads(raw).get("ip") or "").strip() if raw.startswith("{") else raw
                return validate_ipv4(ip_str)
        except (urllib.error.URLError, TimeoutError, ValueError, json.JSONDecodeError) as exc:
            last_err = exc
    raise RuntimeError(f"Unable to get external IPv4: {last_err}")


def get_external_ipv6() -> str | None:
    for url in IP6_ECHO_URLS:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "ddns-multi-gui/1.0"})
            with urllib.request.urlopen(req, timeout=6, context=SSL_CONTEXT) as resp:
                raw = resp.read().decode("utf-8").strip()
                ip_str = (json.loads(raw).get("ip") or "").strip() if raw.startswith("{") else raw
                return validate_ipv6(ip_str)
        except (urllib.error.URLError, TimeoutError, ValueError, json.JSONDecodeError):
            continue
    return None


def _parse_worker_error(raw_body: str, status_code: int, fallback_reason: str) -> str:
    try:
        data = json.loads(raw_body)
        if isinstance(data, dict):
            msg = str(data.get("error") or "").strip()
            code = str(data.get("error_code") or "").strip()
            if msg:
                return msg
            if code:
                return code
    except (json.JSONDecodeError, TypeError, ValueError):
        pass

    return f"Request failed with status {status_code}"


def call_ddns_worker(
    worker_input: str,
    secret: str,
    action: str,
    hostname: str,
    target_ip: str = "",
    enable_ipv6: bool = False,
    target_ipv6: str = "",
    ttl_label: str = "",
    proxied: bool = False,
) -> dict:
    worker_url = normalize_worker_url(worker_input)
    if not worker_url.startswith("https://"):
        raise ValueError("Worker domain / URL must use a valid https:// URL")
    if not secret:
        raise RuntimeError("Invalid DDNS secret")

    clean_ip = validate_ipv4(target_ip) if target_ip.strip() else ""
    clean_ipv6 = validate_ipv6(target_ipv6) if (enable_ipv6 and target_ipv6.strip()) else ""
    selected_label = ttl_label.strip()
    clean_hostname = hostname.strip().lower().rstrip(".")

    body_dict: dict[str, object] = {
        "action": action,
        "hostname": clean_hostname,
        "ip": clean_ip,
        "enable_ipv6": bool(enable_ipv6),
        "ipv6": clean_ipv6,
        "proxied": bool(proxied),
    }

    if action != "check":
        if selected_label not in TTL_LABEL_TO_SECONDS:
            raise ValueError("Select a TTL value from the dropdown first.")
        body_dict["ttl"] = TTL_LABEL_TO_SECONDS[selected_label]
        body_dict["ttl_label"] = selected_label

    payload = json.dumps(body_dict).encode("utf-8")
    req = urllib.request.Request(
        worker_url,
        data=payload,
        method="POST",
        headers={
            "Authorization": f"Bearer {secret}",
            "Content-Type": "application/json",
            "User-Agent": "ddns-multi-gui/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=15, context=SSL_CONTEXT) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            if isinstance(data, dict) and data.get("ok") is False:
                raise RuntimeError(_parse_worker_error(json.dumps(data), resp.status, "Error"))
            return data
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(_parse_worker_error(body, exc.code, exc.reason)) from exc


def _run_on_main(app: "HorizontalDdnsGuiApp", func) -> None:
    if threading.current_thread() is threading.main_thread():
        func()
    else:
        app.root.after(0, func)


class UpdaterColumnUI:
    def __init__(self, parent: ttk.Frame, index: int, initial: dict, app: "HorizontalDdnsGuiApp") -> None:
        self.index = index
        self.app = app

        self.enabled_var = tk.BooleanVar(value=initial["enabled"])
        self.hostname_var = tk.StringVar(value=initial["hostname"])
        self.worker_var = tk.StringVar(value=initial["worker"])
        self.secret_var = tk.StringVar(value=initial["secret"])
        self.ip_var = tk.StringVar(value=initial.get("ip", ""))
        self.enable_ipv6_var = tk.BooleanVar(value=bool(initial.get("enable_ipv6", False)))
        self.ipv6_var = tk.StringVar(value=initial.get("ipv6", ""))
        self.ttl_var = tk.StringVar(value=initial.get("ttl", ""))
        self.proxied_var = tk.BooleanVar(value=bool(initial.get("proxied", False)))
        self.show_secret_var = tk.BooleanVar(value=False)

        self.counter_active = False
        self.next_check_at: float | None = None
        self.busy = False

        self.counter_var = tk.StringVar(value="Counter: Idle (no update yet)")
        self.status_var = tk.StringVar(
            value=(
                f"[{timestamp()}] Ready\n"
                "Record Type         : -\n"
                "Proxy Status        : -\n"
                "Configured DNS IP   : -\n"
                "Current External IP : -\n"
                "Record TTL          : -"
            )
        )

        self.card = ttk.LabelFrame(parent, text=f"Updater {self.index}", padding=8)
        self.card.columnconfigure(0, weight=1)

        ttk.Label(self.card, text="Hostname:").grid(row=0, column=0, sticky=tk.W, pady=(1, 1))
        self.hostname_entry = ttk.Entry(self.card, textvariable=self.hostname_var, width=28)
        self.hostname_entry.grid(row=1, column=0, sticky=tk.EW, pady=(0, 4))
        attach_edit_context_menu(self.hostname_entry)

        ttk.Label(self.card, text="Worker Domain / URL:").grid(row=2, column=0, sticky=tk.W, pady=(1, 1))
        self.worker_entry = ttk.Entry(self.card, textvariable=self.worker_var, width=28)
        self.worker_entry.grid(row=3, column=0, sticky=tk.EW, pady=(0, 4))
        attach_edit_context_menu(self.worker_entry)

        secret_hdr = ttk.Frame(self.card)
        secret_hdr.grid(row=4, column=0, sticky=tk.EW, pady=(1, 1))
        ttk.Label(secret_hdr, text="DDNS Secret:").pack(side=tk.LEFT)
        ttk.Checkbutton(
            secret_hdr,
            text="Show",
            variable=self.show_secret_var,
            command=self._toggle_secret,
        ).pack(side=tk.RIGHT)

        self.secret_entry = ttk.Entry(self.card, textvariable=self.secret_var, show="*", width=28)
        self.secret_entry.grid(row=5, column=0, sticky=tk.EW, pady=(0, 4))
        attach_edit_context_menu(self.secret_entry)

        ip4_hdr = ttk.Frame(self.card)
        ip4_hdr.grid(row=6, column=0, sticky=tk.EW, pady=(1, 1))
        ttk.Label(ip4_hdr, text="IPv4 (A Record):").pack(side=tk.LEFT)
        ttk.Checkbutton(
            ip4_hdr,
            text="Enable IPv6 (AAAA)",
            variable=self.enable_ipv6_var,
            command=self._toggle_ipv6,
        ).pack(side=tk.RIGHT)

        self.ip_entry = ttk.Entry(self.card, textvariable=self.ip_var, width=28)
        self.ip_entry.grid(row=7, column=0, sticky=tk.EW, pady=(0, 4))
        attach_edit_context_menu(self.ip_entry)

        self.ipv6_label = ttk.Label(self.card, text="IPv6 (AAAA Record):")
        self.ipv6_label.grid(row=8, column=0, sticky=tk.W, pady=(1, 1))

        self.ipv6_entry = ttk.Entry(self.card, textvariable=self.ipv6_var, width=28)
        self.ipv6_entry.grid(row=9, column=0, sticky=tk.EW, pady=(0, 4))
        attach_edit_context_menu(self.ipv6_entry)

        ttl_proxy_row = ttk.Frame(self.card)
        ttl_proxy_row.grid(row=10, column=0, sticky=tk.EW, pady=(0, 6))
        ttl_proxy_row.columnconfigure(1, weight=1)
        ttk.Label(ttl_proxy_row, text="TTL:").grid(row=0, column=0, sticky=tk.W, padx=(0, 6))
        self.ttl_combo = ttk.Combobox(
            ttl_proxy_row,
            textvariable=self.ttl_var,
            values=TTL_LABELS,
            state="readonly",
            width=10,
        )
        self.ttl_combo.grid(row=0, column=1, sticky=tk.EW, padx=(0, 6))

        self.proxy_switch = ProxySwitchWidget(ttl_proxy_row, variable=self.proxied_var)
        self.proxy_switch.grid(row=0, column=2, sticky=tk.E)

        btn_row = ttk.Frame(self.card)
        btn_row.grid(row=11, column=0, sticky=tk.EW, pady=(0, 6))
        for col in range(3):
            btn_row.columnconfigure(col, weight=1)

        self.update_btn = ttk.Button(
            btn_row,
            text="Update",
            command=lambda: self.app.trigger_updater(self.index, "update"),
        )
        self.update_btn.grid(row=0, column=0, sticky=tk.EW, padx=(0, 2))

        self.force_btn = ttk.Button(
            btn_row,
            text="Force Update",
            command=lambda: self.app.trigger_updater(self.index, "force_update"),
        )
        self.force_btn.grid(row=0, column=1, sticky=tk.EW, padx=2)

        self.check_btn = ttk.Button(
            btn_row,
            text="Check",
            command=lambda: self.app.trigger_updater(self.index, "check"),
        )
        self.check_btn.grid(row=0, column=2, sticky=tk.EW, padx=(2, 0))

        self.create_btn = ttk.Button(
            self.card,
            text="Create Hostname",
            command=lambda: self.app.trigger_updater(self.index, "create"),
        )
        self.create_btn.grid(row=12, column=0, sticky=tk.EW, pady=(0, 6))

        ttk.Label(
            self.card,
            textvariable=self.counter_var,
            font=("TkDefaultFont", 9, "bold"),
        ).grid(row=13, column=0, sticky=tk.W, pady=(2, 4))

        ttk.Separator(self.card, orient=tk.HORIZONTAL).grid(row=14, column=0, sticky=tk.EW, pady=(2, 5))

        self.status_label = ttk.Label(
            self.card,
            textvariable=self.status_var,
            justify=tk.LEFT,
            anchor=tk.NW,
            wraplength=245,
        )
        self.status_label.grid(row=15, column=0, sticky=tk.W)

        self._apply_ipv6_visibility(resize=False)
        self.apply_visibility()

    def _toggle_secret(self) -> None:
        self.secret_entry.configure(show="" if self.show_secret_var.get() else "*")

    def _apply_ipv6_visibility(self, resize: bool = True) -> None:
        if self.enable_ipv6_var.get():
            self.ipv6_label.grid()
            self.ipv6_entry.grid()
        else:
            self.ipv6_label.grid_remove()
            self.ipv6_entry.grid_remove()
        if resize:
            self.app.auto_resize_horizontal()

    def _toggle_ipv6(self) -> None:
        self._apply_ipv6_visibility(resize=True)

    def apply_visibility(self) -> None:
        if self.enabled_var.get():
            if not self.card.winfo_manager():
                self.card.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 6))
        else:
            if self.card.winfo_manager():
                self.card.pack_forget()
            self.stop_counter("Counter: Idle (disabled)")

    def start_or_reset_counter(self) -> None:
        self.counter_active = True
        self.next_check_at = time.monotonic() + INTERVAL_SECONDS
        self.counter_var.set(f"Next check in: {format_remaining(INTERVAL_SECONDS)}")

    def stop_counter(self, label: str = "Counter: Idle (no update yet)") -> None:
        self.counter_active = False
        self.next_check_at = None
        self.counter_var.set(label)

    def set_buttons_enabled(self, enabled: bool) -> None:
        state = tk.NORMAL if enabled else tk.DISABLED
        self.update_btn.configure(state=state)
        self.force_btn.configure(state=state)
        self.check_btn.configure(state=state)
        self.create_btn.configure(state=state)
        self.ip_entry.configure(state=state)
        self.ipv6_entry.configure(state=state)
        self.proxy_switch.set_enabled(enabled)
        self.ttl_combo.configure(state="readonly" if enabled else tk.DISABLED)

    def sync_controls_from_result(self, result: dict) -> None:
        def apply() -> None:
            if self.app.closing or not isinstance(result, dict):
                return
            proxied_val = result.get("proxied")
            if isinstance(proxied_val, bool):
                self.proxied_var.set(proxied_val)

            raw_ttl = result.get("ttl")
            ttl_label = ""
            if raw_ttl is not None and raw_ttl != "":
                try:
                    ttl_num = int(float(raw_ttl))
                    if ttl_num in TTL_SECONDS_TO_LABEL:
                        ttl_label = TTL_SECONDS_TO_LABEL[ttl_num]
                except (ValueError, TypeError):
                    pass
            if not ttl_label and bool(self.proxied_var.get()):
                ttl_label = "Auto"
            if ttl_label:
                self.ttl_var.set(ttl_label)

        _run_on_main(self.app, apply)

    def set_ip_field(self, ip_value: str) -> None:
        def apply() -> None:
            if not self.app.closing and ip_value:
                self.ip_var.set(ip_value)

        _run_on_main(self.app, apply)

    def set_ipv6_field(self, ipv6_value: str) -> None:
        def apply() -> None:
            if not self.app.closing and self.enable_ipv6_var.get() and ipv6_value:
                self.ipv6_var.set(ipv6_value)

        _run_on_main(self.app, apply)

    def set_ip_field_if_empty(self, ip_value: str) -> None:
        def apply() -> None:
            if not self.app.closing and not self.ip_var.get().strip():
                self.ip_var.set(ip_value)

        _run_on_main(self.app, apply)

    def set_ipv6_field_if_empty(self, ipv6_value: str) -> None:
        def apply() -> None:
            if (
                not self.app.closing
                and self.enable_ipv6_var.get()
                and not self.ipv6_var.get().strip()
                and ipv6_value
            ):
                self.ipv6_var.set(ipv6_value)

        _run_on_main(self.app, apply)

    def set_status(self, text: str) -> None:
        def apply() -> None:
            if not self.app.closing:
                self.status_var.set(text)

        _run_on_main(self.app, apply)

    def to_dict(self) -> dict:
        ipv6_enabled = bool(self.enable_ipv6_var.get())
        return {
            "enabled": bool(self.enabled_var.get()),
            "hostname": self.hostname_var.get().strip(),
            "worker": normalize_worker_url(self.worker_var.get()),
            "secret": self.secret_var.get().strip(),
            "ip": self.ip_var.get().strip(),
            "enable_ipv6": ipv6_enabled,
            "ipv6": self.ipv6_var.get().strip() if ipv6_enabled else "",
            "ttl": _normalize_ttl_label(self.ttl_var.get()),
            "proxied": bool(self.proxied_var.get()),
        }


class HorizontalDdnsGuiApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("DDNS Updater")
        self.root.geometry(f"{DEFAULT_WIN_W}x{DEFAULT_WIN_H}")
        self.root.minsize(DEFAULT_WIN_W, DEFAULT_WIN_H)

        if os.path.exists(ICON_PATH):
            try:
                self.root.iconbitmap(ICON_PATH)
            except tk.TclError:
                pass

        self.closing = False
        self.tray_icon = None
        self.slots: list[UpdaterColumnUI] = []

        self.max_updaters, initial_data = load_all_parameters()
        self._build_ui(initial_data)

        if not os.path.exists(INI_PATH):
            try:
                write_all_parameters(self.max_updaters, [s.to_dict() for s in self.slots])
            except OSError as exc:
                self.shared_info_var.set(f"INI error: {exc.strerror or exc}")

        for slot in self.slots:
            if slot.enabled_var.get() and slot.hostname_var.get().strip():
                self.trigger_updater(slot.index, "check")

        self.root.after(50, self.auto_resize_horizontal)
        self._tick()

    def _load_tray_image(self):
        if PilImage is None:
            return None
        if os.path.exists(ICON_PATH):
            try:
                return PilImage.open(ICON_PATH).convert("RGBA")
            except OSError:
                pass
        return PilImage.new("RGBA", (64, 64), (37, 99, 235, 255))

    def minimize_to_tray(self) -> None:
        if self.closing or not HAS_TRAY:
            return
        self.root.withdraw()
        if self.tray_icon is None:
            image = self._load_tray_image()
            menu = pystray.Menu(
                pystray.MenuItem("Restore", self._tray_restore, default=True),
                pystray.MenuItem("Exit", self._tray_exit),
            )
            self.tray_icon = pystray.Icon("DDNS Updater", image, "DDNS Updater", menu)
            threading.Thread(target=self.tray_icon.run, daemon=True).start()

    def _tray_restore(self, _icon=None, _item=None) -> None:
        def apply() -> None:
            if self.closing:
                return
            self.root.deiconify()
            self.root.state("normal")
            self.root.lift()
            self.root.focus_force()

        self.root.after(0, apply)

    def _tray_exit(self, _icon=None, _item=None) -> None:
        self.root.after(0, self.on_exit)

    def _build_ui(self, initial_data: list[dict]) -> None:
        outer = ttk.Frame(self.root, padding=8)
        outer.pack(fill=tk.BOTH, expand=True)

        top_hdr = ttk.Frame(outer)
        top_hdr.pack(fill=tk.X, pady=(0, 6))

        toggles_bar = ttk.LabelFrame(
            top_hdr,
            text=f"Enabled Updaters (Max: {self.max_updaters})",
            padding=6,
        )
        toggles_bar.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        tray_btn = ttk.Button(
            top_hdr,
            text="To Tray",
            command=self.minimize_to_tray,
            state=(tk.NORMAL if HAS_TRAY else tk.DISABLED),
        )
        tray_btn.pack(side=tk.RIGHT, padx=(6, 0))

        self.columns_row = ttk.Frame(outer)
        self.columns_row.pack(fill=tk.BOTH, expand=True)

        for idx in range(1, self.max_updaters + 1):
            slot = UpdaterColumnUI(self.columns_row, idx, initial_data[idx - 1], self)
            ttk.Checkbutton(
                toggles_bar,
                text=f"Updater {idx}",
                variable=slot.enabled_var,
                command=lambda s=slot: self._on_toggle_slot(s),
            ).pack(side=tk.LEFT, padx=(0, 6))
            self.slots.append(slot)

        self.shared_info_var = tk.StringVar(
            value=f"INI: {os.path.basename(INI_PATH)} (max={self.max_updaters})"
        )
        bottom_bar = ttk.Frame(outer)
        bottom_bar.pack(fill=tk.X, pady=(6, 0))

        ttk.Button(bottom_bar, text="Save Parameters", command=self.on_save_parameters).pack(side=tk.LEFT)
        ttk.Label(bottom_bar, textvariable=self.shared_info_var).pack(side=tk.LEFT, padx=(8, 0))

        exit_btn = tk.Button(
            bottom_bar,
            text="Exit",
            bg="#b91c1c",
            fg="#ffffff",
            activebackground="#991b1b",
            activeforeground="#ffffff",
            relief=tk.FLAT,
            padx=12,
            pady=3,
            command=self.on_exit,
        )
        exit_btn.pack(side=tk.RIGHT)

    def _on_toggle_slot(self, slot: UpdaterColumnUI) -> None:
        slot.apply_visibility()
        self.auto_resize_horizontal()
        if slot.enabled_var.get() and slot.hostname_var.get().strip():
            self.trigger_updater(slot.index, "check")

    def auto_resize_horizontal(self) -> None:
        if self.closing:
            return
        self.root.update_idletasks()
        enabled_count = sum(1 for s in self.slots if s.enabled_var.get())
        if enabled_count <= 1:
            target_width = DEFAULT_WIN_W
        else:
            col_width = 285
            screen_w = self.root.winfo_screenwidth()
            max_w = max(DEFAULT_WIN_W, screen_w - 40)
            target_width = max(DEFAULT_WIN_W, min(max_w, enabled_count * col_width + 24))
        target_height = max(DEFAULT_WIN_H, self.root.winfo_reqheight() + 12)
        self.root.geometry(f"{target_width}x{target_height}")

    def on_save_parameters(self) -> None:
        serialized = [s.to_dict() for s in self.slots]
        for slot_ui, data in zip(self.slots, serialized):
            slot_ui.worker_var.set(data["worker"])
            slot_ui.ttl_var.set(data["ttl"])
            if not data["enable_ipv6"]:
                slot_ui.ipv6_var.set("")
        try:
            write_all_parameters(self.max_updaters, serialized)
            self.shared_info_var.set(f"Saved at {time.strftime('%H:%M:%S')}")
        except OSError as exc:
            self.shared_info_var.set(f"Save failed: {exc.strerror or exc}")

    def trigger_updater(self, slot_index: int, action_mode: str) -> None:
        slot = self.slots[slot_index - 1]
        if not slot.enabled_var.get():
            return
        if slot.busy:
            slot.set_status(f"[{timestamp()}] Busy: Operation in progress...")
            return

        hostname = slot.hostname_var.get().strip()
        worker = slot.worker_var.get().strip()
        secret = slot.secret_var.get().strip()
        custom_ip_input = slot.ip_var.get().strip()
        ipv6_enabled = bool(slot.enable_ipv6_var.get())
        custom_ipv6_input = slot.ipv6_var.get().strip() if ipv6_enabled else ""
        ttl_label = slot.ttl_var.get().strip()
        proxied_flag = bool(slot.proxied_var.get())

        if not hostname:
            slot.set_status(f"[{timestamp()}] Error\nHostname is empty.")
            return

        slot.busy = True
        slot.set_buttons_enabled(False)
        slot.set_status(f"[{timestamp()}] Working on {hostname}...")

        def job() -> None:
            start_counter = False
            try:
                if action_mode == "check":
                    result = call_ddns_worker(
                        worker,
                        secret,
                        "check",
                        hostname,
                        custom_ip_input,
                        ipv6_enabled,
                        custom_ipv6_input,
                        ttl_label,
                        proxied_flag,
                    )
                    external_ip = str(result.get("external_ip") or "").strip()
                    external_ipv6 = str(result.get("external_ipv6") or "").strip()
                    configured_ip = str(result.get("configured_ip") or "").strip() or "None"
                    configured_ipv6 = str(result.get("configured_ipv6") or "").strip() or "None"
                    record_type = str(result.get("record_type") or ("A" if not ipv6_enabled else "-"))
                    proxy_status = str(result.get("proxy_status") or "-")
                    ttl_display = format_record_ttl(result.get("ttl"))
                    is_match = bool(result.get("match"))

                    if external_ip and external_ip != "-":
                        slot.set_ip_field(external_ip)
                    if ipv6_enabled and external_ipv6 and external_ipv6 != "-":
                        slot.set_ipv6_field(external_ipv6)

                    slot.sync_controls_from_result(result)

                    found_in_zone = result.get("found_in_zone")
                    scope_note = ""
                    if found_in_zone is False and (configured_ip != "None" or (ipv6_enabled and configured_ipv6 != "None")):
                        scope_note = " (not managed by this Worker's zone)"
                    elif found_in_zone is False and configured_ip == "None" and (not ipv6_enabled or configured_ipv6 == "None"):
                        scope_note = " (not found anywhere)"

                    comparison = "Match" if is_match else "Mismatch"
                    if ipv6_enabled:
                        slot.set_status(
                            f"[{timestamp()}] Check Complete ({hostname})\n"
                            f"Record Type         : {record_type}\n"
                            f"Proxy Status        : {proxy_status}\n"
                            f"Configured IPv4     : {configured_ip}{scope_note}\n"
                            f"Configured IPv6     : {configured_ipv6}\n"
                            f"External IPv4 / v6  : {external_ip or '-'} / {external_ipv6 or 'None'}\n"
                            f"Record TTL          : {ttl_display}\n"
                            f"Result              : {comparison} (no update)"
                        )
                    else:
                        slot.set_status(
                            f"[{timestamp()}] Check Complete ({hostname})\n"
                            f"Record Type         : {record_type}\n"
                            f"Proxy Status        : {proxy_status}\n"
                            f"Configured DNS IP   : {configured_ip}{scope_note}\n"
                            f"Current External IP : {external_ip or '-'}\n"
                            f"Record TTL          : {ttl_display}\n"
                            f"Result              : {comparison} (no update)"
                        )
                    return

                desired_ip = validate_ipv4(custom_ip_input) if custom_ip_input else get_external_ipv4()
                desired_ipv6 = ""
                if ipv6_enabled:
                    desired_ipv6 = validate_ipv6(custom_ipv6_input) if custom_ipv6_input else (get_external_ipv6() or "")

                if not custom_ip_input:
                    slot.set_ip_field_if_empty(desired_ip)
                if ipv6_enabled and not custom_ipv6_input and desired_ipv6:
                    slot.set_ipv6_field_if_empty(desired_ipv6)

                result = call_ddns_worker(
                    worker,
                    secret,
                    action_mode,
                    hostname,
                    desired_ip,
                    ipv6_enabled,
                    desired_ipv6,
                    ttl_label,
                    proxied_flag,
                )
                slot.sync_controls_from_result(result)

                updated_ip = str(result.get("ip") or desired_ip or "").strip() or "None"
                updated_ipv6 = (str(result.get("ipv6") or desired_ipv6 or "").strip() or "None") if ipv6_enabled else "Disabled"
                previous_ip = str(result.get("previous_ip") or "").strip() or "None"
                previous_ipv6 = (str(result.get("previous_ipv6") or "").strip() or "None") if ipv6_enabled else "Disabled"
                did_update = bool(result.get("updated"))
                did_create = bool(result.get("created"))
                ttl_display = format_record_ttl(result.get("ttl"))
                returned_type = str(result.get("record_type") or result.get("type") or ("A + AAAA" if ipv6_enabled else "A"))
                returned_proxied = result.get("proxied") if isinstance(result.get("proxied"), bool) else None
                displayed_proxy = str(
                    result.get("proxy_status")
                    or format_proxy_status(returned_proxied)
                )

                if action_mode == "create":
                    if did_create:
                        start_counter = True
                    if ipv6_enabled:
                        slot.set_status(
                            f"[{timestamp()}] Create Hostname ({hostname})\n"
                            f"Record Type            : {returned_type}\n"
                            f"Proxy Status           : {displayed_proxy}\n"
                            f"Created IPv4           : {updated_ip}\n"
                            f"Created IPv6           : {updated_ipv6}\n"
                            f"Record TTL             : {ttl_display}\n"
                            f"Status                 : {'Created on Cloudflare' if did_create else 'Not created'}"
                        )
                    else:
                        slot.set_status(
                            f"[{timestamp()}] Create Hostname ({hostname})\n"
                            f"Record Type            : {returned_type}\n"
                            f"Proxy Status           : {displayed_proxy}\n"
                            f"Created IP             : {updated_ip}\n"
                            f"Record TTL             : {ttl_display}\n" +
                            f"Status                 : {'Created on Cloudflare' if did_create else 'Not created'}"
                        )
                    return

                mode_label = "Force Update" if action_mode == "force_update" else "IP Update"
                if action_mode == "force_update" or did_update:
                    start_counter = True

                if ipv6_enabled:
                    slot.set_status(
                        f"[{timestamp()}] {mode_label} ({hostname})\n"
                        f"Record Type            : {returned_type}\n"
                        f"Proxy Status           : {displayed_proxy}\n"
                        f"Previous IPv4 / v6     : {previous_ip} / {previous_ipv6}\n"
                        f"New IPv4 / v6          : {updated_ip} / {updated_ipv6}\n"
                        f"Record TTL             : {ttl_display}\n"
                        f"Status                 : {'Updated on Cloudflare' if did_update else 'No update needed'}"
                    )
                else:
                    slot.set_status(
                        f"[{timestamp()}] {mode_label} ({hostname})\n"
                        f"Record Type            : {returned_type}\n"
                        f"Proxy Status           : {displayed_proxy}\n"
                        f"Previous Configured IP : {previous_ip}\n"
                        f"New updated IP is      : {updated_ip}\n"
                        f"Record TTL             : {ttl_display}\n"
                        f"Status                 : {'Updated on Cloudflare' if did_update else 'No update needed'}"
                    )
            except Exception as exc:
                slot.set_status(f"[{timestamp()}] Error ({hostname})\nDetails : {exc}")
            finally:
                def finish() -> None:
                    slot.busy = False
                    if not self.closing:
                        slot.set_buttons_enabled(True)
                        if start_counter:
                            slot.start_or_reset_counter()

                self.root.after(0, finish)

        threading.Thread(target=job, daemon=True).start()

    def _tick(self) -> None:
        if self.closing:
            return
        now = time.monotonic()
        for slot in self.slots:
            if not slot.enabled_var.get() or not slot.counter_active or slot.next_check_at is None:
                continue
            remaining = int(slot.next_check_at - now + 0.999)
            if remaining <= 0:
                slot.stop_counter("Counter: Idle (checking now)")
                if slot.hostname_var.get().strip():
                    self.trigger_updater(slot.index, "update")
            else:
                slot.counter_var.set(f"Next check in: {format_remaining(remaining)}")

        self.root.after(250, self._tick)

    def on_exit(self) -> None:
        self.closing = True
        if self.tray_icon is not None:
            try:
                self.tray_icon.stop()
            except Exception:
                pass
            self.tray_icon = None
        self.root.destroy()


def main() -> None:
    root = tk.Tk()
    app = HorizontalDdnsGuiApp(root)
    root.protocol("WM_DELETE_WINDOW", app.on_exit)
    root.mainloop()


if __name__ == "__main__":
    main()