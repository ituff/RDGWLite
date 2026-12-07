"""Exercise native Windows NTLM against the isolated RDGWLite TLS endpoint."""

import argparse
import base64
import ctypes as c
from ctypes import wintypes as w
import hashlib
from http.client import HTTPResponse
import os
import socket
import ssl
import struct
import sys
import uuid


class Handle(c.Structure):
    _fields_ = [("lower", c.c_void_p), ("upper", c.c_void_p)]


class Buffer(c.Structure):
    _fields_ = [("size", w.ULONG), ("type", w.ULONG), ("data", c.c_void_p)]


class Descriptor(c.Structure):
    _fields_ = [("version", w.ULONG), ("count", w.ULONG), ("buffers", c.POINTER(Buffer))]


class Identity(c.Structure):
    _fields_ = [
        ("user", w.LPWSTR), ("user_length", w.ULONG),
        ("domain", w.LPWSTR), ("domain_length", w.ULONG),
        ("password", w.LPWSTR), ("password_length", w.ULONG),
        ("flags", w.ULONG),
    ]


def descriptor(*items):
    memory = [c.create_string_buffer(data, len(data)) for _, data in items]
    buffers = (Buffer * len(items))(
        *(Buffer(len(buf), kind, c.addressof(buf)) for (kind, _), buf in zip(items, memory))
    )
    return Descriptor(0, len(items), buffers), buffers, memory


def status(value, *expected):
    if (value & 0xFFFFFFFF) not in expected:
        raise RuntimeError(f"SSPI returned 0x{value & 0xFFFFFFFF:08x}")


def verify(host, port, name, ca, user, password, with_binding=True):
    provider = c.WinDLL("Secur32.dll")
    creds, ctx, new_ctx = Handle(), Handle(), Handle()
    identity = Identity(user, len(user), "", 0, password, len(password), 2)
    status(provider.AcquireCredentialsHandleW(
        None, c.c_wchar_p("NTLM"), 2, None, c.byref(identity), None, None, c.byref(creds), None,
    ), 0)

    def token(incoming=None, binding=None):
        desc, values, output = descriptor((2, bytes(16384)))
        inputs = []
        if incoming is not None:
            inputs.append((2, incoming))
        if binding is not None:
            inputs.append((14, binding))
        input_desc = descriptor(*inputs) if inputs else None
        attributes = w.ULONG()
        result = provider.InitializeSecurityContextW(
            c.byref(creds), c.byref(ctx) if incoming is not None else None,
            c.c_wchar_p("HTTP/" + name), 0x10810, 0, 0x10,
            c.byref(input_desc[0]) if input_desc else None, 0,
            c.byref(new_ctx), c.byref(desc), c.byref(attributes), None,
        )
        status(result, 0x90312 if incoming is None else 0)
        ctx.lower, ctx.upper = new_ctx.lower, new_ctx.upper
        return output[0].raw[:values[0].size]

    try:
        tls = ssl.create_default_context(cafile=ca)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        with socket.create_connection((host, port), timeout=8) as tcp:
            with tls.wrap_socket(tcp, server_hostname=name) as conn:
                app_data = b"tls-server-end-point:" + hashlib.sha256(conn.getpeercert(binary_form=True)).digest()
                binding = struct.pack("<8I", 0, 0, 0, 0, 0, 0, len(app_data), 32) + app_data if with_binding else None
                tunnel = uuid.uuid4()
                ws_key = base64.b64encode(os.urandom(16)).decode("ascii")

                def request(value):
                    auth = base64.b64encode(value).decode("ascii")
                    conn.sendall((
                        f"RDG_OUT_DATA /remoteDesktopGateway/ HTTP/1.1\r\nHost: {name}\r\n"
                        f"Rdg-Connection-Id: {tunnel}\r\nContent-Length: 0\r\n"
                        "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
                        f"Sec-WebSocket-Key: {ws_key}\r\nAuthorization: NTLM {auth}\r\n\r\n"
                    ).encode("ascii"))
                    response = HTTPResponse(conn, method="RDG_OUT_DATA")
                    response.begin()
                    return response

                response = request(token(binding=binding))
                with response:
                    challenge_header = response.getheader("WWW-Authenticate")
                    if response.status != 401 or not challenge_header or not challenge_header.startswith("NTLM "):
                        raise RuntimeError(f"NTLM challenge unavailable on HTTP {response.status}")
                    challenge = base64.b64decode(challenge_header[5:], validate=True)
                with request(token(challenge, binding)) as reply:
                    expected = 101 if with_binding else 401
                    if reply.status != expected:
                        raise RuntimeError(f"expected HTTP {expected}, received HTTP {reply.status}")
                    print(f"Windows SSPI NTLM with channel binding={with_binding}: HTTP {reply.status}")
    finally:
        if ctx.lower or ctx.upper:
            provider.DeleteSecurityContext(c.byref(ctx))
        provider.FreeCredentialsHandle(c.byref(creds))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=24444)
    parser.add_argument("--name", default="rdgw.test.example")
    parser.add_argument("--ca", required=True)
    parser.add_argument("--user", default="alice")
    args = parser.parse_args()
    password = sys.stdin.readline().rstrip("\r\n")
    if not password:
        parser.error("provide the isolated test account password on stdin")
    verify(args.host, args.port, args.name, args.ca, args.user, password)
    verify(args.host, args.port, args.name, args.ca, args.user, password, with_binding=False)


if __name__ == "__main__":
    main()
