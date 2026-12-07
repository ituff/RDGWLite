#!/usr/bin/env python3
"""Run isolated Docker acceptance checks using prebuilt Linux amd64 binaries."""

import argparse
import json
import os
from pathlib import Path
import pty
import secrets
import select
import shutil
import socket
import ssl
import subprocess
import time

HERE = Path(__file__).resolve().parent.parent
PROJECT = "rdgwlite-rc-lab"
ECHO = PROJECT + "-echo"
IMAGE = "rdgwlite:0.1.0-rc.1"
HOST = "rdgw.test.example"
APP = "/usr/local/bin/rdgwlite"


def cmd(*args, cwd=None, env=None, capture=False, timeout=30):
    return subprocess.run(
        args, cwd=cwd, env=env, check=True, text=True,
        stdin=subprocess.DEVNULL, capture_output=capture, timeout=timeout,
    ).stdout


def until(check, timeout=25):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = check()
        if result:
            return result
        time.sleep(0.2)
    raise RuntimeError("timed out waiting for lab fixture")


def enter_password(base, user, password):
    master, slave = pty.openpty()
    proc = subprocess.Popen(
        [*base, "exec", "gateway", APP, "user", "add", user],
        stdin=slave, stdout=slave, stderr=slave,
    )
    os.close(slave)
    try:
        buffer = b""
        for prompt in (b"Password: ", b"Confirm password: "):
            deadline = time.monotonic() + 12
            while prompt not in buffer:
                if time.monotonic() >= deadline or proc.poll() is not None:
                    raise RuntimeError("test account password prompt was unavailable")
                if select.select([master], [], [], 0.2)[0]:
                    buffer += os.read(master, 4096)
            buffer = buffer.split(prompt, 1)[1]
            os.write(master, password.encode("ascii") + b"\n")
        if proc.wait(12) != 0:
            raise RuntimeError("the CLI could not create the test account")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        os.close(master)


def issue(directory, sandbox, label):
    cert = directory / (label + ".pem")
    key = directory / (label + ".key")
    csr = sandbox / "gateway.csr"
    extensions = sandbox / "extensions.conf"
    extensions.write_text(f"subjectAltName=DNS:{HOST}\nextendedKeyUsage=serverAuth\n")
    cmd("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={HOST}",
        "-keyout", str(key), "-out", str(csr), capture=True)
    cmd("openssl", "x509", "-req", "-in", str(csr), "-CA", str(directory / "ca.pem"),
        "-CAkey", str(sandbox / "ca.key"), "-set_serial", str(secrets.randbits(120) + 1),
        "-days", "3", "-extfile", str(extensions), "-out", str(cert), capture=True)
    cmd("sudo", "-n", "chown", "1001:1001", str(cert), str(key))
    cmd("sudo", "-n", "chmod", "600", str(key))
    return cert, key


def client_environment(root):
    return {
        **os.environ,
        "RDGWLITE_TEST_ENDPOINT": "127.0.0.1:24443",
        "RDGWLITE_TEST_CA": str(root / "certs/ca.pem"),
        "RDGWLITE_TEST_PASSWORD_FILE": str(root / "test-password"),
    }


def run_benchmark(root, binary, duration):
    base = ("docker", "compose", "--project-directory", str(root), "-p", PROJECT)
    container = cmd(*base, "ps", "-q", "gateway", capture=True).strip()
    args = client_environment(root)
    args["RDGWLITE_TEST_DURATION"] = duration
    pid = int(cmd("docker", "inspect", "--format", "{{.State.Pid}}", container, capture=True).strip())
    cgroup = (Path("/proc") / str(pid) / "cgroup").read_text().split("0::", 1)[1].strip()
    path = Path("/sys/fs/cgroup") / cgroup.lstrip("/")
    peak = 0
    samples = 0

    def metrics():
        memory = int((path / "memory.current").read_text())
        cpu = dict(line.split() for line in (path / "cpu.stat").read_text().splitlines())
        events = dict(line.split() for line in (path / "memory.events").read_text().splitlines())
        return memory, int(cpu["usage_usec"]), int(events["oom_kill"])

    initial, start_cpu, start_oom = metrics()
    start = time.monotonic()
    bench = subprocess.Popen(
        [binary, "-test.v", "-test.run=^TestDeployedLoad$", "-test.timeout=0"], env=args,
    )
    try:
        while bench.poll() is None:
            memory, _, _ = metrics()
            peak = max(peak, memory)
            samples += 1
            time.sleep(1)
        _, end_cpu, end_oom = metrics()
        cpu = (end_cpu - start_cpu) / ((time.monotonic() - start) * 10000)
        print(f"cgroup_v2_memory_initial_bytes={initial} peak_sample_bytes={peak} "
              f"memory_samples={samples} cpu_average_pct_of_one_core={cpu:.2f} "
              f"oom_kill_delta={end_oom - start_oom}", flush=True)
        if bench.returncode or end_oom != start_oom or initial > 64 << 20 or peak > 192 << 20:
            raise RuntimeError("load test failed or a resource budget was exceeded")
    finally:
        if bench.poll() is None:
            bench.terminate()
            bench.wait(10)


def deployment(root, binary):
    root.mkdir(mode=0o700)
    for folder in ("state", "secrets", "certs"):
        (root / folder).mkdir(mode=0o755)
        (root / folder).chmod(0o755)
    for name in ("compose.yaml", "compose.acme.yaml"):
        shutil.copyfile(HERE / name, root / name)
    (root / ".env").write_text(
        f"RDGWLITE_GATEWAY={HOST}\nRDGWLITE_BIND_IP=127.0.0.1\n"
        "RDGWLITE_HTTPS_PORT=24443\nRDGWLITE_CA_FILE=/certs/ca.pem\n"
        "RDGWLITE_PER_USER=24\nRDGWLITE_IMAGE=" + IMAGE + "\n"
    )
    certs = root / "certs"
    cmd("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "14",
        "-subj", "/CN=RDGWLite isolated lab CA", "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout", str(root / "ca.key"), "-out", str(certs / "ca.pem"), capture=True)
    (root / "ca.key").chmod(0o600)
    (certs / "ca.pem").chmod(0o644)
    cert, key = issue(certs, root, "initial")
    cert.rename(certs / "fullchain.pem")
    key.rename(certs / "privkey.pem")
    with (root / "secrets/credential.key").open("xb") as file:
        file.write(secrets.token_bytes(32))
    cmd("sudo", "-n", "chown", "1001:1001", str(root / "state"), str(root / "secrets/credential.key"))
    cmd("sudo", "-n", "chmod", "700", str(root / "state"))
    cmd("sudo", "-n", "chmod", "600", str(root / "secrets/credential.key"))
    base = ("docker", "compose", "--project-directory", str(root), "-p", PROJECT)

    def app(*args, capture=False):
        return cmd(*base, "exec", "-T", "gateway", APP, *args, capture=capture)

    cmd(*base, "config", "--quiet")
    cmd(*base, "-f", "compose.yaml", "-f", "compose.acme.yaml", "config", "--quiet", cwd=root)
    cmd(*base, "up", "-d", "--no-build")
    until(lambda: subprocess.run(
        [*base, "exec", "-T", "gateway", APP, "health"],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5,
    ).returncode == 0)

    network = PROJECT + "_default"
    cmd("docker", "run", "--detach", "--name", ECHO, "--network", network,
        "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--mount", f"type=bind,source={binary},target=/labtest,readonly",
        "--env", "RDGWLITE_TEST_ECHO=1", "--entrypoint", "/labtest", IMAGE,
        "-test.v", "-test.run=^TestEchoFixture$", "-test.timeout=0")
    until(lambda: "RDGWLITE_ECHO_READY" in cmd("docker", "logs", ECHO, capture=True))
    cidr = cmd("docker", "network", "inspect", "--format",
               "{{(index .IPAM.Config 0).Subnet}}", network, capture=True).strip()
    app("target", "add", "pc", "--name", "pc.test.example", "--address", ECHO + ":3389",
        "--networks", cidr)
    password = secrets.token_hex(16)
    with (root / "test-password").open("x") as file:
        file.write(password)
    enter_password(base, "alice", password)
    app("group", "add", "operators")
    app("group", "member", "add", "operators", "alice")
    app("access", "grant", "--group", "operators", "--target", "pc")
    profile = app("rdp", "export", "pc", capture=True)
    assert f"gatewayhostname:s:{HOST}:24443" in profile and "promptcredentialonce:i:0" in profile
    app("doctor")

    args = client_environment(root)
    smoke = (binary, "-test.run=^TestDeployedGateway$", "-test.v", "-test.timeout=30s")

    def accept_count():
        return cmd("docker", "logs", ECHO, capture=True).count("RDGWLITE_ECHO_ACCEPT")

    cmd(*smoke, env=args)
    prior = accept_count()
    cmd(*smoke, env={**args, "RDGWLITE_TEST_PHASE": "wrong-password"})
    cmd(*smoke, env={**args, "RDGWLITE_TEST_PHASE": "unregistered"})
    app("user", "disable", "alice")
    cmd(*smoke, env={**args, "RDGWLITE_TEST_PHASE": "disabled"})
    app("user", "enable", "alice")
    app("access", "revoke", "--group", "operators", "--target", "pc")
    cmd(*smoke, env={**args, "RDGWLITE_TEST_PHASE": "revoked"})
    app("access", "grant", "--user", "alice", "--target", "pc")
    app("session", "drain")
    cmd(*smoke, env={**args, "RDGWLITE_TEST_PHASE": "drained"})
    app("session", "resume")
    assert accept_count() == prior, "a rejected request reached the target"

    signals = root / "signals"
    signals.mkdir(mode=0o700)
    worker = subprocess.Popen(
        [binary, "-test.run=^TestDeployedContinuity$", "-test.v", "-test.timeout=55s"],
        env={**args, "RDGWLITE_TEST_SIGNALS": str(signals)},
    )
    try:
        def served_certificate():
            verified = ssl.create_default_context(cafile=str(certs / "ca.pem"))
            verified.minimum_version = ssl.TLSVersion.TLSv1_2
            with socket.create_connection(("127.0.0.1", 24443), timeout=3) as conn:
                with verified.wrap_socket(conn, server_hostname=HOST) as gateway:
                    return gateway.getpeercert(binary_form=True)

        until(lambda: (signals / "open").exists())
        session_id = (signals / "open").read_text()
        assert session_id in app("session", "list", capture=True)
        before_cert = served_certificate()
        cert, key = issue(certs, root, "next")
        cert.rename(certs / "fullchain.pem")
        old_key = certs / "privkey.pem"

        def health():
            return json.loads(app("health", capture=True))

        assert until(lambda: health()["certificate"].get("warning", "").find("private key") >= 0)
        assert served_certificate() == before_cert
        cmd(*smoke, env=args)  # The old matching certificate stays in service.
        key.rename(old_key)
        until(lambda: "private key" not in health()["certificate"].get("warning", ""))
        assert served_certificate() != before_cert
        app("doctor")
        (signals / "rotated").touch()
        until(lambda: (signals / "confirmed").exists())
        (signals / "terminate").touch()
        app("session", "terminate", "--user", "alice")
        if worker.wait(15) != 0:
            raise RuntimeError("certificate rotation or session termination failed")
    finally:
        if worker.poll() is None:
            worker.kill()
            worker.wait()

    app("backup", "/var/lib/rdgwlite/backup.sqlite")
    cmd(*base, "up", "-d", "--no-build", "--force-recreate")
    until(lambda: subprocess.run(
        [*base, "exec", "-T", "gateway", APP, "health"], stdout=subprocess.DEVNULL,
        stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5,
    ).returncode == 0)
    cmd(*smoke, env=args)
    cmd(*base, "stop", "gateway")
    state = root / "state"
    cmd("sudo", "-n", "mv", str(state / "accounts.sqlite"), str(state / "before-restore.sqlite"))
    cmd("sudo", "-n", "install", "-o", "1001", "-g", "1001", "-m", "600",
        str(state / "backup.sqlite"), str(state / "accounts.sqlite"))
    cmd(*base, "start", "gateway")
    until(lambda: subprocess.run(
        [*base, "exec", "-T", "gateway", APP, "health"], stdout=subprocess.DEVNULL,
        stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5,
    ).returncode == 0)
    cmd(*smoke, env=args)
    app("doctor", "--probe")
    print("Docker acceptance passed: transport, policy, TLS rotation, revocation, recreation, backup/restore.",
          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("test_binary", type=Path)
    parser.add_argument("--benchmark", metavar="DURATION")
    args = parser.parse_args()
    root = args.root.resolve()
    binary = str(args.test_binary.resolve(strict=True))
    os.umask(0o077)
    if args.benchmark:
        run_benchmark(root, binary, args.benchmark)
    else:
        deployment(root, binary)


if __name__ == "__main__":
    main()
