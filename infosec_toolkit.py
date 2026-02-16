"""Учебный набор простых скриптов по ИБ.

Что умеет:
1) hash-file      — считает SHA256 файла и сверяет с ожидаемым хэшем.
2) scan-ioc       — ищет в текстовом файле простые IoC (IP, домены, URL, hash-подобные строки).
3) log-summary    — делает мини-сводку по nginx/Apache access-логам.

Примеры:
    python3 infosec_toolkit.py hash-file ./sample.bin
    python3 infosec_toolkit.py hash-file ./sample.bin --expected <sha256>
    python3 infosec_toolkit.py scan-ioc ./notes.txt
    python3 infosec_toolkit.py log-summary ./access.log --top 5
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import re
from collections import Counter
from pathlib import Path
from urllib.parse import urlparse

CHUNK_SIZE = 1024 * 1024  # 1MB

# Упрощенные шаблоны для учебных задач.
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b")
URL_RE = re.compile(r"\bhttps?://[^\s'\"]+")
HEX32_64_RE = re.compile(r"\b[a-fA-F0-9]{32,64}\b")

# Базовый паттерн Combined Log Format: ... "METHOD PATH HTTP/..." STATUS BYTES
LOG_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[[^\]]+\] "(?P<method>\S+) (?P<path>[^\s"]+) [^"]+" (?P<status>\d{3}) (?P<size>\S+)'
)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def cmd_hash_file(path: Path, expected: str | None) -> int:
    if not path.exists() or not path.is_file():
        print(f"[!] Файл не найден: {path}")
        return 1

    value = sha256_file(path)
    print(f"SHA256: {value}")

    if expected:
        ok = value.lower() == expected.lower()
        print("[+] Хэш совпадает" if ok else "[-] Хэш НЕ совпадает")
        return 0 if ok else 2
    return 0


def valid_ipv4(candidate: str) -> bool:
    try:
        ipaddress.IPv4Address(candidate)
        return True
    except ValueError:
        return False


def extract_iocs(text: str) -> dict[str, set[str]]:
    ips = {ip for ip in IP_RE.findall(text) if valid_ipv4(ip)}
    urls = set(URL_RE.findall(text))

    # Чтобы не дублировать домены из URL, собираем отдельно и потом вычитаем.
    url_domains = set()
    for u in urls:
        host = urlparse(u).hostname
        if host:
            url_domains.add(host.lower())

    domains = {d.lower() for d in DOMAIN_RE.findall(text)}
    domains -= url_domains

    hashes = {h.lower() for h in HEX32_64_RE.findall(text)}

    return {
        "ips": ips,
        "domains": domains,
        "urls": urls,
        "hashes": hashes,
    }


def cmd_scan_ioc(path: Path) -> int:
    if not path.exists() or not path.is_file():
        print(f"[!] Файл не найден: {path}")
        return 1

    text = path.read_text(encoding="utf-8", errors="ignore")
    iocs = extract_iocs(text)

    print("=== IOC report ===")
    for key in ("ips", "domains", "urls", "hashes"):
        values = sorted(iocs[key])
        print(f"\n{key} ({len(values)}):")
        for v in values:
            print(f"  - {v}")
    return 0


def parse_access_line(line: str) -> tuple[str, str, str] | None:
    m = LOG_RE.match(line)
    if not m:
        return None
    ip = m.group("ip")
    path = m.group("path")
    status = m.group("status")
    return ip, path, status


def cmd_log_summary(path: Path, top: int) -> int:
    if not path.exists() or not path.is_file():
        print(f"[!] Файл не найден: {path}")
        return 1

    ip_counter: Counter[str] = Counter()
    path_counter: Counter[str] = Counter()
    status_counter: Counter[str] = Counter()
    total = 0
    parsed = 0

    with path.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            total += 1
            data = parse_access_line(line.rstrip("\n"))
            if not data:
                continue
            parsed += 1
            ip, req_path, status = data
            ip_counter[ip] += 1
            path_counter[req_path] += 1
            status_counter[status] += 1

    print("=== Log summary ===")
    print(f"Total lines:   {total}")
    print(f"Parsed lines:  {parsed}")
    print(f"Skipped lines: {total - parsed}")

    print("\nTop IP:")
    for ip, count in ip_counter.most_common(top):
        print(f"  - {ip}: {count}")

    print("\nTop paths:")
    for p, count in path_counter.most_common(top):
        print(f"  - {p}: {count}")

    print("\nStatus codes:")
    for s, count in status_counter.most_common():
        print(f"  - {s}: {count}")

    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Учебные mini-скрипты по информационной безопасности")
    sub = parser.add_subparsers(dest="command", required=True)

    p_hash = sub.add_parser("hash-file", help="Посчитать SHA256 файла")
    p_hash.add_argument("path", type=Path, help="Путь к файлу")
    p_hash.add_argument("--expected", help="Ожидаемый SHA256 для проверки")

    p_ioc = sub.add_parser("scan-ioc", help="Поиск IoC в текстовом файле")
    p_ioc.add_argument("path", type=Path, help="Путь к txt/log файлу")

    p_log = sub.add_parser("log-summary", help="Мини-анализ access-лога")
    p_log.add_argument("path", type=Path, help="Путь к access.log")
    p_log.add_argument("--top", type=int, default=10, help="Сколько top-значений выводить")

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "hash-file":
        return cmd_hash_file(args.path, args.expected)
    if args.command == "scan-ioc":
        return cmd_scan_ioc(args.path)
    if args.command == "log-summary":
        return cmd_log_summary(args.path, args.top)

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
