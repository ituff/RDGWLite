#!/usr/bin/env python3
"""Deploy a fresh RDGWLite instance on a Linux Docker host."""

import argparse
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time


SOURCE = Path(__file__).resolve().parent.parent
ADMIN = [] if os.geteuid() == 0 else ["sudo", "-n"]
COMPOSE_ENV = {k: v for k, v in os.environ.items() if not k.startswith(("RDGWLITE_", "COMPOSE_"))}


def run(*command, capture=False, timeout=30):
    return subprocess.run(command, check=True, text=True, capture_output=capture,
                          timeout=timeout, env=COMPOSE_ENV).stdout


def fields(value, path, required, optional=()):
    if not isinstance(value, dict) or not set(required) <= value.keys() <= set(required) | set(optional):
        raise ValueError(f"Invalid fields in {path}. See scripts/deploy.example.json.")


def validated(value, pattern, label):
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        raise ValueError(f"Invalid {label}")
    return value


def dns_name(value, label, require_fqdn=False):
    name = validated(value, r"[a-zA-Z0-9.-]{1,253}", label).lower().removesuffix(".")
    parts = name.split(".")
    if (require_fqdn and len(parts) < 2) or all(part.isdigit() for part in parts):
        raise ValueError(f"Expected a DNS name for {label}")
    for part in parts:
        validated(part, r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
    return name


def network_port(value):
    if type(value) is not int or not 1 <= value <= 65535:
        raise ValueError("Ports must be integers from 1 to 65535")
    return value


def ip(value):
    if not isinstance(value, str) or "%" in value:
        raise ValueError("Expected an IPv4 or IPv6 address without a scope")
    address = ipaddress.ip_address(value)
    return getattr(address, "ipv4_mapped", None) or address


def host_port(host, port):
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def configuration(raw):
    fields(raw, "deployment", ("gateway", "account", "target", "certificate"), ("bind_ip", "https_port", "udp_port"))
    account = validated(raw["account"], r"[a-z][a-z0-9._-]{0,31}", "gateway account name")
    target = raw["target"]
    fields(target, "target", ("id", "name", "host", "port"), ("client_port", "networks"))
    target_id = validated(target["id"], r"[a-z][a-z0-9._-]{0,31}", "target ID")
    target_port = network_port(target["port"])
    host = target["host"]
    prefixes = target.get("networks", [])
    if not isinstance(prefixes, list) or len(prefixes) > 32 or any(not isinstance(p, str) for p in prefixes):
        raise ValueError("target.networks must be a list of at most 32 CIDRs")
    networks = [ipaddress.ip_network(p, strict=False) for p in prefixes]
    if any(network.prefixlen == 0 or getattr(network.network_address, "ipv4_mapped", None) for network in networks):
        raise ValueError("Use bounded, native IPv4 or IPv6 target networks")
    try:
        address = ip(host)
    except ValueError:
        host = dns_name(host, "target host")
        if not networks:
            raise ValueError("DNS targets require allowed CIDRs in target.networks")
    else:
        host = str(address)
        if not networks:
            networks = [ipaddress.ip_network(address)]

    cert = raw["certificate"]
    if isinstance(cert, dict) and cert.get("mode") == "files":
        fields(cert, "file certificate", ("mode", "fullchain", "private_key"), ("ca",))
        for name in cert.keys() - {"mode"}:
            path = cert[name]
            if not isinstance(path, str) or not Path(path).is_absolute() or any(c in path for c in "\r\n\0"):
                raise ValueError(f"certificate.{name} must be an absolute PEM path on the server")
    elif isinstance(cert, dict) and cert.get("mode") == "http-01":
        fields(cert, "HTTP-01 certificate", ("mode", "email", "accept_terms"))
        validated(cert["email"], r"[A-Za-z0-9_.+%-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", "ACME contact email")
        if cert["accept_terms"] is not True:
            raise ValueError("HTTP-01 requires the customer's acceptance of the CA terms")
    else:
        raise ValueError("Use certificate mode files or http-01")

    bind = str(ip(raw.get("bind_ip", "127.0.0.1")))
    port = network_port(raw.get("https_port", 443))
    if cert["mode"] == "http-01" and (ip(bind).is_loopback or port == 80):
        raise ValueError("HTTP-01 needs a reachable bind address and a separate gateway port")
    config = {"gateway": dns_name(raw["gateway"], "gateway domain", require_fqdn=True),
              "bind_ip": bind, "https_port": port, "certificate": cert, "account": account,
              "target": {"id": target_id, "name": dns_name(target["name"], "target alias"),
                         "address": host_port(host, target_port), "port": network_port(target.get("client_port", target_port)),
                         "networks": ",".join(str(network) for network in networks)}}
    if "udp_port" in raw:
        config["udp_port"] = network_port(raw["udp_port"])
    return config


def same_or_write(path, content):
    if path.is_symlink():
        raise ValueError(f"Refusing a symlink at {path}")
    try:
        with path.open("xb") as stream:
            stream.write(content)
    except FileExistsError:
        if path.read_bytes() != content:
            raise ValueError(f"Existing {path} differs. Use a new instance directory or a planned migration.") from None


def check_docker_host():
    endpoint = os.getenv("DOCKER_HOST") or run(
        "docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}", capture=True).strip()
    options = json.loads(run("docker", "info", "--format", "{{json .SecurityOptions}}", capture=True)) or []
    if not endpoint.startswith("unix://") or "name=rootless" in options:
        raise ValueError("Use the local rootful Linux Docker Engine for these host bind mounts")


def exists_as_admin(path):
    return subprocess.run([*ADMIN, "test", "-e", path], timeout=10, env=COMPOSE_ENV).returncode == 0


class Deployment:
    def __init__(self, root, config, image):
        self.root, self.config, self.image = root, config, image
        project = "rdgwlite-" + hashlib.sha256(os.fsencode(root)).hexdigest()[:12]
        self.compose = ["docker", "compose", "--project-directory", root, "--project-name", project,
                        "--env-file", root / ".env", "-f", root / "compose.yaml"]
        if config["certificate"]["mode"] == "http-01":
            self.compose += ["-f", root / "compose.acme.yaml"]
        if "udp_port" in config:
            self.compose += ["-f", root / "compose.udp.yaml"]

    def gateway(self, *args, interactive=False, capture=False):
        options = [] if interactive else ["-T"]
        return run(*self.compose, "exec", *options, "gateway", "rdgwlite", *args,
                   capture=capture, timeout=None if interactive else 45)

    def prepare(self, build):
        cert = self.config["certificate"]
        if ADMIN:
            run(*ADMIN, "true")
        for child in ("state", "secrets", "certs"):
            path = self.root / child
            if path.is_symlink():
                raise ValueError(f"Refusing a symlink at {path}")
            run(*ADMIN, "install", "-d", "-m", "0700", "-o", "1001", "-g", "1001", "--", path)

        address = self.config["bind_ip"]
        env = {"RDGWLITE_GATEWAY": self.config["gateway"], "RDGWLITE_IMAGE": self.image,
               "RDGWLITE_BIND_IP": f"[{address}]" if ":" in address else address,
               "RDGWLITE_HTTPS_PORT": self.config["https_port"], "RDGWLITE_REQUIRE_CBT": "true"}
        compose_files = ["compose.yaml"]
        if "udp_port" in self.config:
            compose_files.append("compose.udp.yaml")
            env["RDGWLITE_UDP_PORT"] = self.config["udp_port"]
        if cert["mode"] == "http-01":
            compose_files.append("compose.acme.yaml")
            env.update(RDGWLITE_ACME_DIRECTORY="production", RDGWLITE_ACME_ACCEPT_TERMS="true",
                       RDGWLITE_ACME_EMAIL=cert["email"])
        else:
            if "ca" in cert:
                env["RDGWLITE_CA_FILE"] = "/certs/ca.pem"
            for key, filename, mode in (("fullchain", "fullchain.pem", "0644"),
                                        ("private_key", "privkey.pem", "0600"), ("ca", "ca.pem", "0644")):
                destination = self.root / "certs" / filename
                if key in cert and not exists_as_admin(destination):
                    run(*ADMIN, "install", "-o", "1001", "-g", "1001", "-m", mode, "--", cert[key], destination)
        for name in compose_files:
            same_or_write(self.root / name, (SOURCE / name).read_bytes())
        same_or_write(self.root / ".env", "".join(f"{k}={v}\n" for k, v in env.items()).encode())
        run(*self.compose, "config", "--quiet")
        if build:
            run("docker", "build", "--tag", self.image, "--", SOURCE, timeout=1200)
        else:
            run("docker", "image", "inspect", self.image, capture=True)
        secrets = self.root / "secrets"
        if not exists_as_admin(secrets / "credential.key"):
            run("docker", "run", "--rm", "--network", "none", "--pull", "never", "--volume", f"{secrets}:/secrets",
                self.image, "keygen", "/secrets/credential.key")
        run(*self.compose, "up", "-d", "--no-build", "--pull", "never", "--no-recreate", "gateway", timeout=90)
        deadline = time.monotonic() + 180
        while True:
            try:
                self.gateway("health", capture=True)
                break
            except subprocess.CalledProcessError:
                if time.monotonic() >= deadline:
                    run(*self.compose, "logs", "--tail", "30", "gateway")
                    raise RuntimeError("Gateway is not ready. Check its certificate and the published ports.") from None
                time.sleep(2)
        target = self.config["target"]
        existing = next((t for t in json.loads(self.gateway("target", "list", capture=True)) if t["id"] == target["id"]), None)
        if existing is None:
            self.gateway("target", "add", target["id"], "--name", target["name"], "--port", str(target["port"]),
                         "--address", target["address"], "--networks", target["networks"])
        elif any(existing.get(k) != v for k, v in target.items()):
            raise ValueError("The target ID already has different settings")
        self.gateway("doctor", "--probe")

    def account(self, create):
        name = self.config["account"]
        users = json.loads(self.gateway("user", "list", capture=True))
        existing = next((user for user in users if user["username"] == name), None)
        if existing is None and create:
            if not (sys.stdin.isatty() and sys.stdout.isatty()):
                raise ValueError("Run --step account in a user-controlled terminal (SSH with -t)")
            print(f"Set the password for {name} (8–32 UTF-16 code units). Entry is hidden.", flush=True)
            self.gateway("user", "add", name, interactive=True)
        elif existing is None:
            raise ValueError("The gateway account is missing. Complete --step account first.")
        elif existing["enabled"] != 1 or existing.get("locked_until"):
            raise ValueError("The gateway account is disabled or locked. Check user list.")

    def finish(self):
        self.account(create=False)
        target = self.config["target"]["id"]
        account = self.config["account"]
        grants = json.loads(self.gateway("access", "list", capture=True))
        if {"kind": "user", "name": account, "target": target} not in grants:
            self.gateway("access", "grant", "--user", account, "--target", target)
        profile = self.root / f"{target}.rdp"
        authority = self.config["gateway"]
        if self.config["https_port"] != 443:
            authority += f":{self.config['https_port']}"
        self.gateway("doctor", "--probe")
        data = self.gateway("rdp", "export", target, capture=True).replace("\n", "\r\n").encode()
        same_or_write(profile, data)
        print(f"Gateway: {authority}\nRDP profile: {profile}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--instance", type=Path, required=True, help="New or previously managed instance directory")
    parser.add_argument("--config", type=Path, required=True, help="JSON with deployment settings (no secrets)")
    parser.add_argument("--step", choices=("prepare", "account", "finish", "all"), default="all")
    parser.add_argument("--image", help="Use an image already loaded on this host instead of building from the checkout")
    args = parser.parse_args()
    if not sys.platform.startswith("linux"):
        parser.error("Run this installer on the Linux gateway host")
    if args.step == "all" and not (sys.stdin.isatty() and sys.stdout.isatty()):
        parser.error("Use --step prepare, then account in a user terminal, then finish")
    config = configuration(json.loads(args.config.read_text(encoding="utf-8")))
    root = args.instance.expanduser().resolve()
    if any(c in str(root) for c in ":,\r\n") or root == SOURCE or SOURCE in root.parents:
        parser.error("Choose a separate instance directory without ':', ',' or line breaks")
    if args.image:
        image = validated(args.image, r"[a-z0-9][A-Za-z0-9./:_@-]*", "local image name")
    else:
        revision = run("git", "-C", SOURCE, "rev-parse", "--short=12", "HEAD", capture=True).strip()
        image = "rdgwlite:git-" + validated(revision, r"[0-9a-f]{12,40}", "checkout revision")
    os.umask(0o077)
    check_docker_host()
    marker = root / ".rdgwlite-deploy.json"
    if args.step in ("prepare", "all"):
        root.mkdir(parents=True, exist_ok=True)
    elif not marker.is_file():
        raise ValueError("Complete --step prepare first")
    with (root / ".deploy.lock").open("a") as latch:
        fcntl.flock(latch, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if not marker.exists() and any(p != Path(latch.name) for p in root.iterdir()):
            raise ValueError("Choose an empty instance directory for a new installation")
        same_or_write(marker, json.dumps({"config": config, "image": image}, sort_keys=True).encode() + b"\n")
        deployment = Deployment(root, config, image)
        if args.step in ("prepare", "all"):
            deployment.prepare(build=not args.image)
        if args.step in ("account", "all"):
            deployment.account(create=True)
        if args.step in ("finish", "all"):
            deployment.finish()


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        detail = getattr(exc, "stderr", "") or str(exc)
        sys.exit(f"RDGWLite deployment: {detail.strip()}")
