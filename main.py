#!/usr/bin/env python3
import argparse
import base64
import os
import re
import shutil
import socket
import ssl
import statistics
import struct
import sys
import time
import uuid as uuidlib
from concurrent.futures import ThreadPoolExecutor, as_completed
from concurrent.futures import TimeoutError as FuturesTimeout
from urllib.parse import urlparse

VERSION = "6.0"
HERE = os.path.dirname(os.path.abspath(__file__))
STALL_S = 1.0

DEFAULTS = {
    "UUID": "9b6567da-c8c1-4ec5-8a8b-bb02b4980b1b",
    "SNI": "a36.nullzen-cyberx.online",
    "HOST": "a36.nullzen-cyberx.online",
    "WS_PATH": "/socket.io/websocket",
    "PORT": "443",
    "IPS": "65.8.170.13 143.204.191.33 65.8.172.24 13.226.48.242 108.157.94.139 13.249.18.24 13.35.99.105 108.156.118.188 13.33.37.26 65.9.164.194 54.192.128.185 13.224.45.83 54.239.158.133 13.33.77.232 13.227.247.89 52.84.156.169 216.137.59.178 13.224.127.120 13.224.167.240 108.138.78.71 54.230.145.123 108.159.19.211 13.226.80.173 13.227.74.197 52.84.7.247 108.138.8.185 143.204.192.29 13.227.247.94 13.35.221.31 13.32.36.252 134.224.121.173 52.222.148.54 108.156.100.178 13.35.245.135 52.85.4.111 108.138.9.236 52.85.58.126 52.85.36.165 65.8.171.190 108.138.233.210 13.32.191.165 65.9.59.212 108.138.230.176 52.85.25.22 108.139.85.74 99.86.117.210 13.33.163.223 65.8.57.144 108.156.216.172 108.138.112.1",
    "URL": "https://speed.cloudflare.com/__down?bytes=5000000",
    "TIME": "20",
    "TIMEOUT": "15",
    "ROUNDS": "2",
    "THREADS": "20",
}


class Log:
    def __init__(self):
        self.tty = sys.stdout.isatty()
        self.color = self.tty and "NO_COLOR" not in os.environ

    def c(self, code, text):
        return f"\033[{code}m{text}\033[0m" if self.color else text

    def green(self, t):
        return self.c("32", t)

    def red(self, t):
        return self.c("31", t)

    def dim(self, t):
        return self.c("2", t)

    def bold(self, t):
        return self.c("1", t)

    def status(self, text):
        if self.tty:
            print("\r\033[K" + text, end="", flush=True)

    def line(self, text=""):
        if self.tty:
            print("\r\033[K", end="")
        print(text, flush=True)


log = Log()


def describe(err):
    if isinstance(err, socket.timeout):
        return "таймаут"
    if isinstance(err, ConnectionRefusedError):
        return "соединение отклонено"
    if isinstance(err, ConnectionResetError):
        return "соединение сброшено"
    if isinstance(err, ssl.SSLCertVerificationError):
        return f"сертификат: {err.verify_message}"
    if isinstance(err, ssl.SSLError):
        return f"TLS: {err.reason or err}"
    if isinstance(err, socket.gaierror):
        return "DNS: имя не найдено"
    return str(err).strip() or type(err).__name__


def read_env(path):
    data = {}
    with open(path, encoding="utf-8") as f:
        for num, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("export "):
                line = line[7:]
            if "=" not in line:
                raise ValueError(f"{path}, строка {num}: нет знака '='")
            key, value = line.split("=", 1)
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            data[key.strip().upper()] = value
    return data


def split_ips(text):
    return [x for x in re.split(r"[,\s]+", text or "") if x]


class WS:

    def __init__(self, sock, leftover=b""):
        self.s = sock
        self.rb = bytearray(leftover)
        self.hdr_left = False
        self.hbuf = bytearray()

    def _need(self, n):
        while len(self.rb) < n:
            chunk = self.s.recv(65536)
            if not chunk:
                raise ConnectionError("сервер закрыл соединение")
            self.rb += chunk

    def send(self, payload, opcode=0x2):
        n = len(payload)
        hdr = bytearray([0x80 | opcode])
        if n < 126:
            hdr.append(0x80 | n)
        elif n < 65536:
            hdr.append(0x80 | 126)
            hdr += struct.pack(">H", n)
        else:
            hdr.append(0x80 | 127)
            hdr += struct.pack(">Q", n)
        mask = os.urandom(4)
        hdr += mask
        key = (mask * (n // 4 + 1))[:n]
        masked = (int.from_bytes(payload, "big") ^ int.from_bytes(key, "big")).to_bytes(n, "big") \
            if n else b""
        self.s.sendall(bytes(hdr) + masked)

    def _frame(self):
        self._need(2)
        opcode = self.rb[0] & 0x0F
        ln = self.rb[1] & 0x7F
        off = 2
        if ln == 126:
            self._need(4)
            ln = struct.unpack(">H", bytes(self.rb[2:4]))[0]
            off = 4
        elif ln == 127:
            self._need(10)
            ln = struct.unpack(">Q", bytes(self.rb[2:10]))[0]
            off = 10
        self._need(off + ln)
        payload = bytes(self.rb[off:off + ln])
        del self.rb[:off + ln]
        return opcode, payload

    def recv(self):
        while True:
            opcode, payload = self._frame()
            if opcode == 0x8:
                raise ConnectionError("сервер закрыл WebSocket")
            if opcode == 0x9:
                self.send(payload, 0xA)
                continue
            if not payload:
                continue
            if self.hdr_left:

                self.hbuf += payload
                if len(self.hbuf) < 2 or len(self.hbuf) < 2 + self.hbuf[1]:
                    continue
                payload = bytes(self.hbuf[2 + self.hbuf[1]:])
                self.hbuf = bytearray()
                self.hdr_left = False
                if not payload:
                    continue
            return payload


def open_tunnel(cfg, ip, dest_host, dest_port):
    t0 = time.monotonic()
    raw = socket.create_connection((ip, cfg["PORT"]), timeout=cfg["TIMEOUT"])
    try:
        tls = ssl.create_default_context().wrap_socket(raw, server_hostname=cfg["SNI"])
    except Exception:
        raw.close()
        raise
    key = base64.b64encode(os.urandom(16)).decode()
    tls.sendall((f"GET {cfg['WS_PATH']} HTTP/1.1\r\n"
                 f"Host: {cfg['HOST']}\r\n"
                 "User-Agent: Mozilla/5.0\r\n"
                 "Upgrade: websocket\r\n"
                 "Connection: Upgrade\r\n"
                 f"Sec-WebSocket-Key: {key}\r\n"
                 "Sec-WebSocket-Version: 13\r\n\r\n").encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = tls.recv(4096)
        if not chunk:
            tls.close()
            raise ConnectionError("обрыв при подключении WebSocket")
        buf += chunk
    head, _, rest = buf.partition(b"\r\n\r\n")
    status = head.split(b"\r\n", 1)[0].decode(errors="replace")
    if " 101 " not in status:
        tls.close()
        code = status.split(" ")[1] if " " in status else status
        raise ConnectionError(f"HTTP {code}, WebSocket не принят")
    latency = (time.monotonic() - t0) * 1000

    ws = WS(tls, rest)
    host = dest_host.encode()
    ws.send(b"\x00" + cfg["UUID_BYTES"] + b"\x00"
            + b"\x01" + struct.pack(">H", dest_port)
            + b"\x02" + bytes([len(host)]) + host)
    ws.hdr_left = True
    return ws, latency


class TunnelTLS:

    def __init__(self, ws, sni):
        self.ws = ws
        self.inc = ssl.MemoryBIO()
        self.out = ssl.MemoryBIO()
        self.tls = ssl.create_default_context().wrap_bio(self.inc, self.out, server_hostname=sni)
        while True:
            try:
                self.tls.do_handshake()
                break
            except ssl.SSLWantReadError:
                self._flush()
                self.inc.write(self.ws.recv())
        self._flush()

    def _flush(self):
        data = self.out.read()
        if data:
            self.ws.send(data)

    def sendall(self, data):
        self.tls.write(data)
        self._flush()

    def recv(self, n=65536):
        while True:
            try:
                data = self.tls.read(n)
                self._flush()
                return data
            except ssl.SSLWantReadError:
                self._flush()
                try:
                    self.inc.write(self.ws.recv())
                except ConnectionError:
                    return b""
            except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
                return b""

    def close(self):
        try:
            self.ws.s.close()
        except OSError:
            pass


def check_ip(cfg, ip):
    try:
        ws, _ = open_tunnel(cfg, ip, "example.com", 80)
        ws.s.close()
        return ip, ""
    except Exception as e:
        return ip, describe(e)


def download(cfg, ip, progress=None):
    res = {"ok": False, "mbps": 0.0, "ttfb": 0.0, "stalls": 0, "mb": 0.0,
           "drop": False, "error": ""}
    dest = urlparse(cfg["URL"])
    dhost, dport = dest.hostname, dest.port or 443
    path = (dest.path or "/") + (f"?{dest.query}" if dest.query else "")
    t0 = time.monotonic()
    tun = None
    total, expected = 0, None
    try:
        ws, _ = open_tunnel(cfg, ip, dhost, dport)
        tun = TunnelTLS(ws, dhost)
        tun.sendall((f"GET {path} HTTP/1.1\r\nHost: {dhost}\r\n"
                     "User-Agent: vpn-pick\r\nConnection: close\r\n\r\n").encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = tun.recv()
            if not chunk:
                raise ConnectionError("нет ответа")
            buf += chunk
        head, _, body = buf.partition(b"\r\n\r\n")
        lines = head.decode(errors="replace").split("\r\n")
        if " 200 " not in lines[0] + " ":
            raise ConnectionError(lines[0])
        for line in lines[1:]:
            if line.lower().startswith("content-length:"):
                expected = int(line.split(":", 1)[1])

        total = len(body)
        start = last = shown = time.monotonic()
        if total:
            res["ttfb"] = (start - t0) * 1000
        while time.monotonic() - start < cfg["TIME"]:
            if expected is not None and total >= expected:
                break
            chunk = tun.recv()
            now = time.monotonic()
            if not chunk:
                res["drop"] = expected is None or total < expected
                break
            if not res["ttfb"]:
                res["ttfb"] = (now - t0) * 1000
            if now - last > STALL_S:
                res["stalls"] += 1
            last = now
            total += len(chunk)
            if progress and now - shown > 0.2:
                shown = now
                progress(total / 1e6, total * 8 / max(now - start, 0.001) / 1e6)
        res["mb"] = total / 1e6
        res["mbps"] = total * 8 / max(time.monotonic() - start, 0.001) / 1e6
        if res["drop"]:
            res["error"] = "обрыв"
        res["ok"] = total > 0 and not res["drop"]
    except socket.timeout:
        res["mb"] = total / 1e6
        res["drop"] = total > 0
        res["error"] = "завис" if total else "таймаут"
    except Exception as e:
        res["mb"] = total / 1e6
        res["drop"] = total > 0
        res["error"] = "обрыв" if total else describe(e)
    finally:
        if tun:
            tun.close()
    return res


def summarize(ip, tries):
    got = [t for t in tries if t["mb"] > 0]
    ttfb = [t["ttfb"] for t in tries if t["ttfb"]]
    return {
        "ip": ip,
        "tries": len(tries),
        "good": sum(1 for t in tries if t["ok"]),
        "mbps": statistics.median(t["mbps"] for t in got) if got else 0.0,
        "ttfb": statistics.median(ttfb) if ttfb else 0.0,
        "stalls": sum(t["stalls"] for t in tries),
        "drops": sum(1 for t in tries if t["drop"]),
        "error": next((t["error"] for t in reversed(tries) if t["error"]), ""),
    }


def note(s):
    out = [f"{s['ttfb']:.0f} мс"]
    out.append(log.c("33", f"зав {s['stalls']}") if s["stalls"] else f"зав {s['stalls']}")
    drop = f"обр {s['drops']}/{s['tries']}"
    out.append(log.red(drop) if s["drops"] else drop)
    return log.dim(" · ").join(log.dim(x) if "\033" not in x else x for x in out)


def plural(n, one, few, many):
    if n % 10 == 1 and n % 100 != 11:
        return one
    if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14:
        return few
    return many


def logo(cfg, n):
    if log.tty:
        print("\033[2J\033[H", end="", flush=True)
    cols = min(shutil.get_terminal_size((40, 20)).columns, 40)
    text = "".join(log.c("1;31", ch) if ch in "LB" else log.bold(ch) for ch in "LIBERUM")
    r = cfg["ROUNDS"]
    parts = [(str(n), "IP"), (str(r), plural(r, "проход", "прохода", "проходов")),
             (str(cfg["TIME"]), "сек")]
    sep = "   "
    plain = sep.join(f"{a} {b}" for a, b in parts)
    info = log.dim(sep).join(log.bold(a) + " " + log.dim(b) for a, b in parts)
    center = lambda t: " " * max(0, (cols - len(t)) // 2)
    log.line()
    log.line(center("LIBERUM") + text)
    node = f"{cfg['SNI']}:{cfg['PORT']}"
    node_plain = "узел  " + node
    log.line()
    log.line(center(node_plain) + log.dim("узел  ") + log.c("36", node))
    log.line(center(plain) + info)
    log.line()


def show_result(cfg, n, dead, history, interrupted, w):
    rows = [summarize(ip, t) for ip, t in history.items() if t]
    works = sorted((r for r in rows if r["mbps"] > 0),
                   key=lambda r: (-(r["good"] / r["tries"]), -r["mbps"], r["stalls"]))
    fails = [r for r in rows if r["mbps"] == 0]

    if log.tty:
        logo(cfg, n)
    else:
        log.line()
    for i, r in enumerate(works, 1):
        head = f" {i:<2} {r['ip']:<{w}} {r['mbps']:6.2f} Мбит/с"
        log.line(log.green(head) if i == 1 and not r["drops"] else head)
        log.line("    " + note(r))
    for r in fails:
        log.line(log.red(" ✗  ") + f"{r['ip']:<{w}} " + log.red(r["error"]))
    for ip, err in dead:
        log.line(log.red(" ✗  ") + f"{ip:<{w}} " + log.red(err))
    if interrupted:
        log.line()
        log.line(log.c("33", f" остановлено · проверено {len(rows)} из {n}"))


def load_config(args):
    env_path = args.env or os.path.join(HERE, ".env")
    cfg = dict(DEFAULTS)
    if os.path.exists(env_path):
        cfg.update(read_env(env_path))
    elif args.env:
        raise ValueError(f"файл не найден: {env_path}")

    overrides = {"UUID": args.uuid, "SNI": args.sni, "HOST": args.host,
                 "WS_PATH": args.path, "PORT": args.port, "URL": args.url,
                 "TIME": args.time, "TIMEOUT": args.timeout, "ROUNDS": args.rounds,
                 "THREADS": args.threads}
    for k, v in overrides.items():
        if v is not None:
            cfg[k] = str(v)
    if args.ips:
        cfg["IPS"] = " ".join(args.ips)
    if args.ips_file:
        with open(args.ips_file, encoding="utf-8") as f:
            cfg["IPS"] = " ".join(line.split("#", 1)[0] for line in f)
    if not cfg["HOST"]:
        cfg["HOST"] = cfg["SNI"]

    errors = []
    try:
        cfg["UUID_BYTES"] = uuidlib.UUID(cfg["UUID"]).bytes
    except ValueError:
        errors.append("UUID пустой или неверный")
    if not cfg["SNI"]:
        errors.append("SNI не указан")
    ips = list(dict.fromkeys(split_ips(cfg["IPS"])))
    if not ips:
        errors.append("IPS пустой")
    for key in ("PORT", "TIME", "TIMEOUT", "ROUNDS", "THREADS"):
        try:
            cfg[key] = max(1, int(cfg[key]))
        except ValueError:
            errors.append(f"{key} должен быть числом")
    if not cfg["WS_PATH"].startswith("/"):
        cfg["WS_PATH"] = "/" + cfg["WS_PATH"]
    if urlparse(cfg["URL"]).scheme != "https":
        errors.append("URL должен начинаться с https://")
    if errors:
        hint = "" if os.path.exists(env_path) else \
            f"\nФайл {env_path} не найден. Создай его: cp .env.example .env"
        raise ValueError("; ".join(errors) + hint)
    return cfg, ips


def parse_args():
    p = argparse.ArgumentParser(
        prog="vpn_pick",
        description="Проверка VLESS-узлов (WebSocket + TLS) скачиванием файла.",
        epilog="Без флагов настройки берутся из .env рядом со скриптом.")
    p.add_argument("--env", metavar="FILE", help="файл настроек вместо .env")
    p.add_argument("--ips", nargs="+", metavar="IP", help="IP-адреса")
    p.add_argument("--ips-file", metavar="FILE", help="файл с IP, по одному в строке")
    p.add_argument("--uuid")
    p.add_argument("--sni")
    p.add_argument("--host")
    p.add_argument("--path", help="путь WebSocket")
    p.add_argument("--port", type=int)
    p.add_argument("--url", help="файл для скачивания, https")
    p.add_argument("--time", type=int, help="секунд на одно скачивание")
    p.add_argument("--timeout", type=int, help="таймаут, секунд")
    p.add_argument("--rounds", type=int, help="сколько раз качать через каждый IP")
    p.add_argument("--threads", type=int, help="сколько IP проверять на доступность сразу")
    p.add_argument("--version", action="version", version=f"vpn_pick {VERSION}")
    return p.parse_args()


def main():
    args = parse_args()
    try:
        cfg, ips = load_config(args)
    except (ValueError, OSError) as e:
        log.line(log.red(f"Ошибка настроек: {e}"))
        sys.exit(2)

    n = len(ips)
    w = max([15] + [len(ip) for ip in ips])
    rounds = cfg["ROUNDS"]
    dead, history, alive = [], {}, []
    interrupted = False

    logo(cfg, n)
    try:
        pool = ThreadPoolExecutor(max_workers=min(cfg["THREADS"], n))
        futures = [pool.submit(check_ip, cfg, ip) for ip in ips]
        log.status(log.dim(f" доступность 0/{n}"))
        for k, fut in enumerate(as_completed(futures), 1):
            ip, err = fut.result()
            (dead.append((ip, err)) if err else alive.append(ip))
            log.status(log.dim(f" доступность {k}/{n}"))
        pool.shutdown(wait=False)
        alive.sort(key=ips.index)
        dead.sort(key=lambda d: ips.index(d[0]))
        log.line(log.dim(" доступны ") + f"{len(alive)} из {n}")
        log.line()

        spin = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
        worker = ThreadPoolExecutor(max_workers=1)
        tick = 0
        for ip in alive:
            for rnd in range(1, rounds + 1):
                state = {"mbps": None}
                job = worker.submit(download, cfg, ip,
                                    lambda mb, mbps, st=state: st.update(mbps=mbps))
                while True:
                    speed = f"{state['mbps']:6.2f}" if state["mbps"] is not None else " " * 6
                    log.status(f" {log.c('36', spin[tick % len(spin)])} {ip:<{w}} {speed} "
                               + log.dim(f"{rnd}/{rounds}"))
                    tick += 1
                    try:
                        history.setdefault(ip, []).append(job.result(timeout=0.1))
                        break
                    except FuturesTimeout:
                        continue
            s_ = summarize(ip, history[ip])
            if s_["mbps"] == 0:
                mark, tail = log.red("✗"), log.red(s_["error"])
            elif s_["drops"]:
                mark, tail = log.red("!"), log.red(f"обр {s_['drops']}/{s_['tries']}")
            elif s_["stalls"]:
                mark, tail = log.c("33", "!"), log.c("33", f"зав {s_['stalls']}")
            else:
                mark, tail = log.green("✓"), ""
            speed = f"{s_['mbps']:6.2f}" if s_["mbps"] else ""
            log.line(f" {mark} {ip:<{w}} {speed} {tail}".rstrip())
    except KeyboardInterrupt:
        interrupted = True

    try:
        show_result(cfg, n, dead, history, interrupted, w)
    except KeyboardInterrupt:
        pass
    sys.stdout.flush()
    ok = any(r["ok"] for t in history.values() for r in t)
    os._exit(130 if interrupted else (0 if ok else 1))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print()
        os._exit(130)
