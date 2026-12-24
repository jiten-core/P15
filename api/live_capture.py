"""Real-time passive metadata streamer via tshark (strictly OUTSIDE diodeguard/).

Zero outbound sockets, zero packet injection, zero payload bytes, zero decryption.
Auto-detects the currently UP network adapter (Wi-Fi, Ethernet, USB tethering/RNDIS)
so the React SOC Monitor graph moves LIVE with actual network traffic in real time.
"""

from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
from pathlib import Path
import shutil
import subprocess
import threading
import time
from typing import Any

from diodeguard.alerts import JSONLAlertSink
from diodeguard.pipeline import PipelineConfig, StreamPipeline


_TSHARK_CACHE: tuple[float, str | None] | None = None
_TSHARK_CACHE_TTL_S = 30.0


_COMMON_WS_DIRS = (
    Path(r"C:\Program Files\Wireshark"),
    Path(r"C:\Program Files (x86)\Wireshark"),
    Path(r"D:\Wireshark"),
    Path(r"D:\Program Files\Wireshark"),
    Path(r"E:\Wireshark"),
    Path(r"E:\Program Files\Wireshark"),
)


def _find_ws_binary(name: str) -> str | None:
    import os

    exe = f"{name}.exe" if os.name == "nt" else name
    found = shutil.which(name) or shutil.which(exe)
    if found:
        return found
    ws_env = os.environ.get("WIRESHARK_DIR")
    dirs = ([Path(ws_env)] if ws_env else []) + list(_COMMON_WS_DIRS)
    for directory in dirs:
        candidate = directory / exe
        if candidate.is_file():
            return str(candidate)
    return None


def find_tshark(*, refresh: bool = False) -> str | None:
    """Locate tshark without repeating PATH filesystem probes on every API tick."""
    global _TSHARK_CACHE
    now = time.monotonic()
    # Never cache None for the full TTL so newly installed Wireshark is picked up right away.
    if (
        not refresh
        and _TSHARK_CACHE is not None
        and _TSHARK_CACHE[1] is not None
        and (now - _TSHARK_CACHE[0]) < _TSHARK_CACHE_TTL_S
    ):
        return _TSHARK_CACHE[1]
    found = _find_ws_binary("tshark")
    _TSHARK_CACHE = (now, found)
    return found


def _get_up_adapter_names() -> list[str]:
    """Ask Windows PowerShell which adapters are currently Status=Up."""
    try:
        proc = subprocess.run(
            [
                "powershell", "-NoProfile", "-Command",
                "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Select-Object -ExpandProperty Name",
            ],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    except Exception:
        return []


def find_dumpcap() -> str | None:
    return _find_ws_binary("dumpcap")


def detect_live_interface(tshark_bin: str) -> tuple[str, str] | None:
    """Return (interface_index, friendly_name) for the active UP network adapter."""
    # Prefer dumpcap -D (returns in ~0.1s vs tshark -D which loads full dissectors).
    list_bin = find_dumpcap() or tshark_bin
    try:
        proc = subprocess.run([list_bin, "-D"], capture_output=True, text=True, timeout=15, check=False)
        listing = proc.stdout + proc.stderr
    except Exception:
        return None
    entries: list[tuple[str, str, str]] = []
    for line in listing.splitlines():
        line = line.strip()
        if not line or not line[0].isdigit() or "." not in line:
            continue
        idx, rest = line.split(".", 1)
        idx = idx.strip()
        low = rest.lower()
        if "loopback" in low or "local area connection*" in low:
            continue
        friendly = rest
        if "(" in rest and rest.endswith(")"):
            friendly = rest.rsplit("(", 1)[1][:-1].strip()
        entries.append((idx, friendly, low))

    if not entries:
        return None

    up_names = [n.lower() for n in _get_up_adapter_names()]
    for up in up_names:
        for idx, friendly, _low in entries:
            if friendly.lower() == up:
                return idx, friendly
    for up in up_names:
        for idx, friendly, low in entries:
            if up in low:
                return idx, friendly
    # Fallback: prefer Wi-Fi or Ethernet
    for idx, friendly, low in entries:
        if "wi-fi" in low or "ethernet" in low:
            return idx, friendly
    return entries[0][0], entries[0][1]


def _iso_from_epoch(ep: float) -> str:
    return datetime.fromtimestamp(ep, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


DNS_TYPE_NAMES = {
    "1": "A", "2": "NS", "5": "CNAME", "6": "SOA", "12": "PTR",
    "15": "MX", "16": "TXT", "28": "AAAA", "33": "SRV", "65": "HTTPS", "255": "ANY",
}


class LiveCaptureStream:
    """Background daemon reading live packet metadata from tshark into StreamPipeline."""

    def __init__(self, *, max_history: int = 2000, window_seconds: int = 45, alert_log_path: Path | None = None) -> None:
        self.lock = threading.RLock()
        self.max_history = max_history
        self.window_seconds = window_seconds
        self.alert_log_path = alert_log_path or (Path(__file__).resolve().parents[1] / "var" / "state" / "alerts_live.jsonl")
        self._alert_sink: JSONLAlertSink | None = None
        self.tshark_bin = find_tshark()
        self.interface_id: str | None = None
        self.interface_name: str = ""
        self.running = False
        self.error: str | None = None
        self._proc: subprocess.Popen[str] | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._reset_state()

    def _reset_state(self, *, detection_profile: str = "balanced_live") -> None:
        self.pipeline = StreamPipeline(
            config=PipelineConfig(
                source_id="live-network",
                suppression_seconds=60.0,
                detection_profile=detection_profile,
            )
        )
        self.history: deque[dict[str, Any]] = deque(maxlen=self.max_history)
        self.alerts: deque[dict[str, Any]] = deque(maxlen=300)
        self.rate_buckets: dict[int, dict[str, float]] = {}
        self.total_packets = 0
        self.total_bytes = 0.0
        self.started_at = time.time()
        self.last_packet_at: float | None = None
        self.flow_seq = 0

    def set_profile(self, profile: str) -> None:
        with self.lock:
            self.pipeline.config.detection_profile = profile
            self.pipeline.config.sensitivity_profile = profile
            self.alerts.clear()

    def start(self) -> bool:
        with self.lock:
            if self.running:
                return True
            if not self.tshark_bin:
                self.tshark_bin = find_tshark(refresh=True)
            if not self.tshark_bin:
                self.error = "tshark not found (install Wireshark + Npcap)"
                return False
            picked = detect_live_interface(self.tshark_bin)
            if not picked:
                self.error = "no active network interface detected (ensure Npcap is installed and enabled)"
                return False
            self.interface_id, self.interface_name = picked
            self.error = None
            self._stop.clear()
            self._reset_state()
            self.running = True
            self._thread = threading.Thread(target=self._run_loop, name="dg-live-tshark", daemon=True)
            self._thread.start()
            return True

    def stop(self) -> None:
        self._stop.set()
        with self.lock:
            self.running = False
            proc = self._proc
            self._proc = None
            sink = self._alert_sink
            self._alert_sink = None
        if sink is not None:
            try:
                sink.close()
            except Exception:
                pass
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except Exception:
                proc.kill()

    def reset(self) -> None:
        with self.lock:
            self._reset_state()

    def _run_loop(self) -> None:
        cmd = [
            self.tshark_bin or "tshark",
            "-l", "-n",
            "-i", self.interface_id or "1",
            "-T", "fields",
            "-E", "separator=\t",
            "-e", "frame.time_epoch",
            "-e", "ip.src",
            "-e", "ip.dst",
            "-e", "ipv6.src",
            "-e", "ipv6.dst",
            "-e", "tcp.srcport",
            "-e", "tcp.dstport",
            "-e", "udp.srcport",
            "-e", "udp.dstport",
            "-e", "frame.len",
            "-e", "_ws.col.Protocol",
            "-e", "tcp.flags.syn",
            "-e", "tcp.flags.ack",
            "-e", "tcp.flags.fin",
            "-e", "tcp.flags.reset",
            "-e", "tcp.flags.push",
            "-e", "dns.qry.name",
            "-e", "dns.qry.type",
            "-e", "tls.handshake.extensions_server_name",
        ]
        max_restarts = 5
        restarts = 0
        last_pruned_sec = 0
        while not self._stop.is_set():
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    bufsize=1,
                )
                with self.lock:
                    self._proc = proc
                    self.error = None
            except Exception as exc:
                with self.lock:
                    self.error = str(exc)
                    self.running = False
                return

            assert proc.stdout is not None
            for line in proc.stdout:
                if self._stop.is_set():
                    break
                line = line.rstrip("\r\n")
                if not line:
                    continue
                parts = line.split("\t")
                if len(parts) < 11:
                    continue
                try:
                    ep = float(parts[0])
                except ValueError:
                    ep = time.time()
                src_ip = (parts[1] or parts[3] or "").split(",")[0].strip()
                dst_ip = (parts[2] or parts[4] or "").split(",")[0].strip()
                if not src_ip or not dst_ip:
                    continue
                sport_s = (parts[5] or parts[7] or "").split(",")[0].strip()
                dport_s = (parts[6] or parts[8] or "").split(",")[0].strip()
                try:
                    frame_len = float((parts[9] or "0").split(",")[0])
                except ValueError:
                    frame_len = 0.0
                proto = (parts[10] or "IP").strip().upper()
                def _flag_on(idx: int) -> bool:
                    return len(parts) > idx and parts[idx].strip() in ("1", "True", "true")

                syn_flag = _flag_on(11)
                ack_flag = _flag_on(12)
                fin_flag = _flag_on(13)
                rst_flag = _flag_on(14)
                psh_flag = _flag_on(15)
                flag_list = [
                    name for name, on in (
                        ("SYN", syn_flag), ("ACK", ack_flag), ("FIN", fin_flag),
                        ("RST", rst_flag), ("PSH", psh_flag),
                    ) if on
                ]
                tcp_flags_str = ",".join(flag_list) if flag_list else None
                dns_q = parts[16].split(",")[0].strip() if len(parts) > 16 and parts[16].strip() else None
                dns_t_raw = parts[17].split(",")[0].strip() if len(parts) > 17 and parts[17].strip() else None
                dns_t = DNS_TYPE_NAMES.get(dns_t_raw, dns_t_raw) if dns_t_raw else None
                tls_sni = parts[18].split(",")[0].strip() if len(parts) > 18 and parts[18].strip() else None

                ev_type = "dns" if dns_q else ("quic" if "QUIC" in proto else "flow")
                norm_proto = "TCP" if parts[5] or parts[6] else ("UDP" if parts[7] or parts[8] else proto[:6])
                alerts_to_persist: list[dict[str, Any]] = []
                with self.lock:
                    self.flow_seq += 1
                    ev: dict[str, Any] = {
                        "timestamp": _iso_from_epoch(ep),
                        "flow_id": f"live-{self.flow_seq:06d}",
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "src_port": int(sport_s) if sport_s.isdigit() else None,
                        "dst_port": int(dport_s) if dport_s.isdigit() else None,
                        "protocol": norm_proto,
                        "packets": 1,
                        "bytes_out": frame_len,
                        # One-way observed packet metadata: inbound counter unknown (None) so
                        # out/in ratio detectors don't emit false exfiltration alerts on normal HTTPS.
                        "bytes_in": None,
                        "syn": syn_flag and not ack_flag,
                        "tcp_flags": tcp_flags_str,
                        "event_type": ev_type,
                        "query_name": dns_q,
                        "record_type": dns_t,
                        "tls_sni": tls_sni,
                        "tls_version": "QUIC" if "QUIC" in proto else ("TLS" if ("TLS" in proto or tls_sni) else None),
                        "direction": "observed",
                    }
                    emitted = self.pipeline.process_safe(ev)
                    ev["alerts"] = len(emitted)
                    ev["epoch"] = ep
                    self.history.append(ev)
                    for a in emitted:
                        # Keep 5-tuple / DNS / TLS metadata on the alert itself so
                        # evidence drill-down stays correct after the bounded packet
                        # history deque rolls over. Metadata only, no payload.
                        for meta_key in (
                            "src_port", "dst_port", "protocol", "query_name",
                            "record_type", "tls_sni", "tls_version",
                        ):
                            if a.get(meta_key) is None and ev.get(meta_key) is not None:
                                a[meta_key] = ev[meta_key]
                        self.alerts.append(a)
                        alerts_to_persist.append(a)

                    now_f = time.time()
                    sec = int(now_f)
                    bkt = self.rate_buckets.get(sec)
                    if bkt is None:
                        self.rate_buckets[sec] = {"packets": 1.0, "bytes": frame_len}
                    else:
                        bkt["packets"] += 1.0
                        bkt["bytes"] += frame_len
                    self.total_packets += 1
                    self.total_bytes += frame_len
                    self.last_packet_at = now_f

                    # Prune old seconds once per second (never per-packet).
                    if sec != last_pruned_sec:
                        last_pruned_sec = sec
                        cutoff = sec - (self.window_seconds + 5)
                        for k in [k for k in self.rate_buckets if k < cutoff]:
                            del self.rate_buckets[k]

                # Write SHA-256 chained alert JSONL OUTSIDE self.lock so disk I/O
                # never stalls the packet capture loop or API reads.
                if alerts_to_persist:
                    try:
                        if self._alert_sink is None:
                            self._alert_sink = JSONLAlertSink(self.alert_log_path, append=True, hash_chain=True)
                        for a in alerts_to_persist:
                            self._alert_sink.write(a)
                    except Exception:
                        pass

            rc = proc.poll()
            if self._stop.is_set():
                break
            if restarts < max_restarts:
                restarts += 1
                with self.lock:
                    self.error = f"tshark restarted ({restarts}/{max_restarts}) after exit code {rc}"
                time.sleep(2.0)
                continue
            with self.lock:
                self.error = f"tshark exited unexpectedly (code {rc})"
                self.running = False
            return

        with self.lock:
            self.running = False

    def rolling_rate_series(self) -> list[dict[str, Any]]:
        """Return a continuous 1s-resolution array across the last window_seconds
        so the Monitor graph smoothly scrolls LIVE every tick even on quiet links."""
        now_sec = int(time.time())
        with self.lock:
            out: list[dict[str, Any]] = []
            for s in range(now_sec - self.window_seconds + 1, now_sec + 1):
                bkt = self.rate_buckets.get(s)
                pkts = bkt["packets"] if bkt else 0.0
                out.append({
                    "timestamp": _iso_from_epoch(float(s)),
                    "epoch": float(s),
                    "events_per_second": pkts,
                    "bytes_per_second": bkt["bytes"] if bkt else 0.0,
                })
            return out

    def current_pps_and_mbps(self) -> tuple[float, float]:
        now_sec = int(time.time())
        with self.lock:
            recent = [self.rate_buckets.get(s) for s in range(now_sec - 2, now_sec + 1)]
            pkts = sum(b["packets"] for b in recent if b) / 3.0
            bts = sum(b["bytes"] for b in recent if b) / 3.0
            return round(pkts, 1), round((bts * 8.0) / 1_000_000.0, 3)
