#!/usr/bin/env python3
"""Manage independent Reverse VLESS + REALITY tunnels on Ubuntu."""
import base64
import hashlib
import ipaddress
import json
import os
import platform
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import uuid
import zipfile
from pathlib import Path

ROOT = Path("/var/lib/reverse-reality")
UNITS = Path("/etc/systemd/system")
MANAGED = ROOT / "bin" / "xray"
DEFAULT_SNI = "www.digikala.com"
LEGACY_SNI = "play.google.com"
LOCAL = "127.0.0.1"
NAME = re.compile(r"(portal|bridge)-[0-9a-f]{12}")

def run(*args, capture=False, check=True):
    return subprocess.run(args, check=check, text=True, capture_output=capture,
                          env={**os.environ, "LC_ALL": "C"})

def choose(title, options):
    print("\n" + title)
    for i, option in enumerate(options, 1):
        print(f"{i}. {option}")
    while True:
        value = input("> ").strip()
        if value.isascii() and value.isdigit() and 1 <= int(value) <= len(options):
            return int(value)
        print("Enter an option number.")

def install_xray():
    for path in (shutil.which("xray"), "/usr/local/bin/xray", "/root/.local/bin/xray", MANAGED):
        if path and Path(path).is_file() and os.access(path, os.X_OK):
            return str(path)
    arch = {"x86_64": "64", "aarch64": "arm64-v8a"}.get(platform.machine())
    if not arch:
        raise ValueError("Unsupported architecture")
    filename = f"Xray-linux-{arch}.zip"
    print("Downloading Xray from the official GitHub release...", flush=True)
    url = "https://api.github.com/repos/XTLS/Xray-core/releases/latest"
    with urllib.request.urlopen(url, timeout=30) as reply:
        release = json.load(reply)
    asset = next((item for item in release["assets"] if item["name"] == filename), None)
    if not asset or not re.fullmatch(r"sha256:[0-9a-f]{64}", asset.get("digest") or ""):
        raise ValueError("Official release SHA-256 unavailable. Install Xray manually and retry.")
    with urllib.request.urlopen(asset["browser_download_url"], timeout=90) as reply, tempfile.TemporaryFile() as archive:
        shutil.copyfileobj(reply, archive)
        archive.seek(0)
        digest = hashlib.sha256()
        for block in iter(lambda: archive.read(1024 * 1024), b""):
            digest.update(block)
        if "sha256:" + digest.hexdigest() != asset["digest"]:
            raise ValueError("Xray archive SHA-256 mismatch")
        archive.seek(0)
        MANAGED.parent.mkdir(exist_ok=True)
        with zipfile.ZipFile(archive) as package, package.open("xray") as source:
            with tempfile.NamedTemporaryFile(dir=MANAGED.parent, delete=False) as binary:
                try:
                    shutil.copyfileobj(source, binary)
                    binary.flush()
                    os.fchmod(binary.fileno(), 0o755)
                    os.replace(binary.name, MANAGED)
                finally:
                    Path(binary.name).unlink(missing_ok=True)
    return str(MANAGED)

def key(xray, label, *args):
    output = run(xray, "x25519", *args, capture=True).stdout
    match = re.search(rf"(?im)^(?:{label})[^:\n]*:[ \t]*([A-Za-z0-9_-]{{43}})[ \t]*$", output)
    if not match:
        raise ValueError("Unexpected Xray x25519 output")
    return match[1]

def stream(**reality):
    return dict(network="tcp", security="reality", realitySettings=reality)

def rule(source, destination):
    return dict(type="field", inboundTag=[source], outboundTag=destination)

def portal_config(data, private):
    tag = data["tag"]
    sni = data.get("sni", LEGACY_SNI)
    customer_tags = [f"tcp-{port}" for port in data["ports"]]
    portal = dict(tag="portal", listen="0.0.0.0", port=data["rport"], protocol="vless",
        settings=dict(decryption="none", clients=[
            dict(id=data["id"], email=tag, reverse=dict(tag=tag))]),
        streamSettings=stream(target=sni+":443", serverNames=[sni],
                              privateKey=private, shortIds=[data["sid"]]))
    doors = [dict(tag=door, listen="0.0.0.0", port=port, protocol="dokodemo-door",
                  settings=dict(address=LOCAL, port=port, network="tcp"))
             for port, door in zip(data["ports"], customer_tags)]
    return dict(inbounds=[portal]+doors, outbounds=[dict(protocol="blackhole", tag="deny")],
                routing=dict(rules=[rule(door, tag) for door in customer_tags]))

def bridge_config(data):
    tag = data["tag"]
    sni = data.get("sni", LEGACY_SNI)
    bridge = dict(tag="bridge", protocol="vless",
        settings=dict(address=data["host"], port=data["rport"], id=data["id"],
                      encryption="none", reverse=dict(tag=tag)),
        streamSettings=stream(serverName=sni, fingerprint="chrome", password=data["pbk"],
                              shortId=data["sid"]))
    direct, rules = [], []
    for port in data["ports"]:
        outbound_tag = f"customer-{port}"
        allow = dict(action="allow", network="tcp", ip=[LOCAL+"/32"], port=str(port))
        direct.append(dict(tag=outbound_tag, protocol="freedom", settings=dict(
            redirect=f"{LOCAL}:{port}", finalRules=[allow, dict(action="block")])))
        rules.append(dict(rule(tag, outbound_tag), network="tcp", port=str(port)))
    deny = dict(tag="deny", protocol="blackhole")
    return dict(outbounds=[bridge, *direct, deny],
                routing=dict(rules=[*rules, rule(tag, "deny")]))

def encode(data):
    return "RR1." + base64.urlsafe_b64encode(json.dumps(data, separators=(",", ":")).encode()).decode()

def decode(code):
    if not code.startswith("RR1.") or len(code) > 16000:
        raise ValueError("Paste a real RR1 code from Iran.")
    data = json.loads(base64.b64decode(code[4:], altchars=b"-_", validate=True))
    if not isinstance(data, dict):
        raise ValueError("Invalid tunnel code.")
    host = ipaddress.IPv4Address(data["host"])
    if host.is_unspecified or host.is_multicast or host.is_loopback:
        raise ValueError("Invalid Portal destination.")
    uuid.UUID(data["id"])
    if (not re.fullmatch(r"portal-[0-9a-f]{12}", data["tag"])
        or not re.fullmatch(r"[A-Za-z0-9_-]{43}", data["pbk"])
        or not re.fullmatch(r"[0-9a-f]{16}", data["sid"])
        or type(data["rport"]) is not int or not 10000 <= data["rport"] <= 60999):
        raise ValueError("Invalid Portal identity.")
    sni = data.setdefault("sni", LEGACY_SNI)
    if sni not in (DEFAULT_SNI, LEGACY_SNI):
        raise ValueError("Unsupported REALITY SNI.")
    validate_ports(data["ports"])
    if data["rport"] in data["ports"]:
        raise ValueError("REALITY and customer ports must be different.")
    return data

def validate_ports(ports):
    if (not isinstance(ports, list) or not 1 <= len(ports) <= 64
        or any(type(p) is not int or not 1 <= p <= 65535 for p in ports)
        or len(ports) != len(set(ports))):
        raise ValueError("Enter 1 to 64 distinct TCP ports from 1 through 65535.")

def listening_ports():
    result = run("ss", "-H", "-lnt", capture=True)
    return {int(line.split()[3].rsplit(":", 1)[-1]) for line in result.stdout.splitlines()}

def metadata():
    return [json.loads(path.read_text()) for path in sorted(ROOT.glob("*/meta.json"))
            if NAME.fullmatch(path.parent.name)]

def unit(name):
    if not NAME.fullmatch(name):
        raise ValueError("Invalid tunnel name")
    return f"reverse-reality-{name}.service"

def numbered_ufw():
    return run("ufw", "status", "numbered", capture=True).stdout

def firewall_add(name, ports):
    if not shutil.which("ufw") or not numbered_ufw().startswith("Status: active"):
        print("UFW is inactive or absent. If you have an external firewall, allow TCP:", *ports)
        return
    for port in ports:
        if re.search(rf"(?m)^\[\s*\d+\]\s+{port}/tcp\s+(?:\(v6\)\s+)?ALLOW IN\s+Anywhere", numbered_ufw()):
            print(f"Existing UFW allowance found for TCP {port}.")
            continue
        run("ufw", "allow", f"{port}/tcp", "comment", "reverse-reality-"+name)

def firewall_remove(name):
    if not shutil.which("ufw"):
        return
    # Active UFW lists comments and rule indices. Delete from highest index down.
    marker = re.escape("reverse-reality-"+name)
    rows = numbered_ufw()
    if not rows.startswith("Status: active"):
        rows = run("ufw", "show", "added", capture=True).stdout
        if re.search(rf"\b{marker}\b", rows):
            raise ValueError("UFW is inactive with saved managed rules. Reactivate it before cleanup.")
        return
    indexes = re.findall(rf"(?m)^\[\s*(\d+)\].*#\s*{marker}\s*$", rows)
    for index in sorted(map(int, indexes), reverse=True):
        run("ufw", "--force", "delete", str(index))

def active(name):
    return run("systemctl", "is-active", unit(name), capture=True, check=False).stdout.strip()

def remove(item):
    name = item["name"]
    folder = ROOT / name
    service = UNITS / unit(name)
    if service.exists():
        run("systemctl", "stop", unit(name))
        run("systemctl", "disable", unit(name))
    if item["role"] == "Iran":
        firewall_remove(name)
    service.unlink(missing_ok=True)
    run("systemctl", "daemon-reload")
    for filename in ("config.json", "meta.json"):
        (folder / filename).unlink(missing_ok=True)
    folder.rmdir()
    print("Removed", name)

def create(item, config, xray):
    name = item["name"]
    service = UNITS / unit(name)
    folder = ROOT / name
    if service.exists():
        raise ValueError("Service name already exists.")
    folder.mkdir()
    path = folder / "config.json"
    try:
        (folder / "meta.json").write_text(json.dumps(item))
        path.write_text(json.dumps(config, indent=2))
        run(xray, "run", "-test", "-config", str(path))
        service.write_text(
            "[Unit]\nDescription=Reverse REALITY tunnel\n"
            "After=network-online.target\nWants=network-online.target\n"
            "[Service]\nType=exec\n"
            f'ExecStart="{xray.replace("%", "%%")}" run -config "{path}"\n'
            "Restart=on-failure\nRestartSec=3\n"
            "NoNewPrivileges=true\n"
            "[Install]\nWantedBy=multi-user.target\n"
        )
        service.chmod(0o644)
        run("systemctl", "daemon-reload")
        run("systemctl", "enable", "--now", unit(name))
        if active(name) != "active":
            raise ValueError(f"Xray service failed. Inspect journalctl -u {unit(name)}.")
        if item["role"] == "Iran":
            firewall_add(name, [item["rport"], *item["ports"]])
    except (Exception, KeyboardInterrupt):
        try:
            remove(item)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            print("Cleanup incomplete:", error, file=sys.stderr)
        raise
    print("Started", unit(name))

def iran():
    host = str(ipaddress.IPv4Address(input("Public IPv4 of this Iran server: ").strip()))
    ports = [int(value.strip()) for value in input("Customer TCP ports (e.g. 6001,6002): ").split(",")]
    validate_ports(ports)
    occupied = listening_ports()
    for item in metadata():
        if item["role"] == "Iran":
            occupied.update([item["rport"], *item["ports"]])
    if occupied.intersection(ports):
        raise ValueError(f"Ports already in use: {sorted(occupied.intersection(ports))}")
    available = [p for p in range(10000, 61000) if p not in occupied and p not in ports]
    if not available:
        raise ValueError("No free five-digit REALITY port.")
    name = "portal-"+secrets.token_hex(6)
    xray = install_xray()
    private = key(xray, "Private")
    data = dict(tag=name, host=host, rport=secrets.choice(available), id=str(uuid.uuid4()),
                ports=ports, pbk=key(xray, "Password|Public", "-i", private),
                sid=secrets.token_hex(8), sni=DEFAULT_SNI)
    create(dict(name=name, role="Iran", **data), portal_config(data, private), xray)
    print("REALITY SNI:", data["sni"])
    print("Paste this code on Kharej:\n"+encode(data))

def kharej():
    data = decode(input("Iran RR1 code: ").strip())
    if any(item["role"] == "Kharej" and item["host"] == data["host"]
           and item["rport"] == data["rport"] for item in metadata()):
        raise ValueError("Bridge already exists for this Portal. Remove it first to replace it.")
    name = "bridge-"+secrets.token_hex(6)
    missing = set(data["ports"]) - listening_ports()
    if missing:
        print("No local TCP listener detected on:", *sorted(missing))
    create(dict(name=name, role="Kharej", **data), bridge_config(data), install_xray())
    for port in data["ports"]:
        print(f'{data["host"]}:{port} -> {LOCAL}:{port}')
    print("Logs: journalctl -fu", unit(name))

def status(items):
    if not items:
        print("No managed tunnels.")
    for i, item in enumerate(items, 1):
        print(f'{i}. {item["name"]} | {item["role"]} | {active(item["name"])}'
              f' | REALITY {item["host"]}:{item["rport"]} | TCP {item["ports"]}')

def main():
    if os.geteuid() != 0:
        sys.exit("Run this script with sudo.")
    if not (shutil.which("systemctl") and shutil.which("ss") and Path("/run/systemd/system").is_dir()):
        sys.exit("Ubuntu with systemd and iproute2 is required.")
    os.umask(0o077)
    ROOT.mkdir(mode=0o700, exist_ok=True)
    import fcntl
    with (ROOT / ".lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            sys.exit("Another Reverse REALITY manager session is open.")
        menu()

def menu():
    while True:
        try:
            action = choose("Reverse REALITY Tunnel Manager", [
                "Run tunnel", "Remove existing tunnel", "Tunnel status", "Complete removal", "Exit"])
            if action == 5:
                return
            if action == 1:
                role = choose("Server role", ["Iran", "Kharej", "Back"])
                if role == 1:
                    iran()
                elif role == 2:
                    kharej()
            else:
                items = metadata()
                status(items)
                if action == 2 and items:
                    selection = choose("Remove which tunnel?", [item["name"] for item in items]+["Cancel"])
                    if selection <= len(items):
                        remove(items[selection-1])
                elif action == 4 and choose("Confirm", ["Remove all managed tunnels", "Cancel"]) == 1:
                    for item in items:
                        remove(item)
                    MANAGED.unlink(missing_ok=True)
                    if MANAGED.parent.is_dir():
                        MANAGED.parent.rmdir()
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
            print("Error:", error, file=sys.stderr)

if __name__ == "__main__":
    try:
        main()
    except (EOFError, KeyboardInterrupt):
        print()

