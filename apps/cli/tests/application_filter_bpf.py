#!/usr/bin/env python3
"""Verify full filename matching of the production eBPF identity hooks without attaching traffic capture hooks."""
import argparse
import ctypes as C
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import tempfile


def client(addresses):
    # Intentionally set task comm differently from the filename to ensure truncated or mutable comm names do not cause false matches.
    C.CDLL(None).prctl(15, b"unrelated-comm", 0, 0, 0)
    cookies = []
    for family, host, port in addresses:
        for kind, connected in [(socket.SOCK_STREAM, True), (socket.SOCK_DGRAM, True), (socket.SOCK_DGRAM, False)]:
            with socket.socket(family, kind) as sock:
                if connected:
                    sock.connect((host, port))
                    if kind == socket.SOCK_DGRAM:
                        sock.send(b"identity")
                else:
                    sock.sendto(b"first", (host, port))
                    sock.sendto(b"second", (host, port + 1))
                cookies.append(struct.unpack("=Q", sock.getsockopt(socket.SOL_SOCKET, 57, 8))[0])
    print(json.dumps(cookies))


def verify(object_path):
    lib = C.CDLL("libbpf.so.1", use_errno=True)
    signatures = {
        "bpf_object__open_file": (C.c_void_p, [C.c_char_p, C.c_void_p]),
        "bpf_object__next_program": (C.c_void_p, [C.c_void_p, C.c_void_p]),
        "bpf_program__name": (C.c_char_p, [C.c_void_p]),
        "bpf_program__set_autoload": (C.c_int, [C.c_void_p, C.c_bool]),
        "bpf_object__load": (C.c_int, [C.c_void_p]),
        "bpf_object__find_map_fd_by_name": (C.c_int, [C.c_void_p, C.c_char_p]),
        "bpf_map_update_elem": (C.c_int, [C.c_int, C.c_void_p, C.c_void_p, C.c_ulonglong]),
        "bpf_map_lookup_elem": (C.c_int, [C.c_int, C.c_void_p, C.c_void_p]),
        "bpf_program__attach_cgroup": (C.c_void_p, [C.c_void_p, C.c_int]),
        "libbpf_get_error": (C.c_long, [C.c_void_p]),
        "bpf_link__destroy": (C.c_int, [C.c_void_p]),
        "bpf_object__close": (None, [C.c_void_p]),
    }
    for name, (result, args) in signatures.items():
        fn = getattr(lib, name)
        fn.restype, fn.argtypes = result, args
    obj = lib.bpf_object__open_file(os.fsencode(object_path), None)
    assert obj and not lib.libbpf_get_error(obj)
    links, servers = [], []
    group = Path(f"/sys/fs/cgroup/cage-application-filter-{os.getpid()}")
    group.mkdir()
    fd = os.open(group, os.O_RDONLY)
    try:
        programs = []
        program = None
        while True:
            program = lib.bpf_object__next_program(obj, program)
            if not program:
                break
            enabled = lib.bpf_program__name(program).startswith(b"identity_")
            assert lib.bpf_program__set_autoload(program, enabled) == 0
            if enabled:
                programs.append(program)
        assert len(programs) == 4 and lib.bpf_object__load(obj) == 0
        maps = {name: lib.bpf_object__find_map_fd_by_name(obj, name.encode()) for name in ("config", "applications", "socket_applications")}
        assert all(fd >= 0 for fd in maps.values())
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            cookie = probe.getsockopt(socket.SOL_SOCKET, 71, 8)
        cfg = bytearray(2184)
        struct.pack_into("=I", cfg, 0, 1)
        cfg[496:504] = cookie
        struct.pack_into("=I", cfg, 2180, 1)
        assert lib.bpf_map_update_elem(maps["config"], C.byref(C.c_uint(0)), C.create_string_buffer(bytes(cfg), len(cfg)), 0) == 0
        for program in programs:
            link = lib.bpf_program__attach_cgroup(program, fd)
            assert link and not lib.libbpf_get_error(link)
            links.append(link)
        addresses = []
        for family, host in [(socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")]:
            server = socket.socket(family, socket.SOCK_STREAM)
            server.bind((host, 0))
            server.listen(64)
            servers.append(server)
            addresses.append((family, host, server.getsockname()[1]))
        def enter_group():
            (group / "cgroup.procs").write_text(str(os.getpid()))
        with tempfile.TemporaryDirectory(prefix="cage-app-name-") as directory:
            listed = "same-first-15-characters-listed"
            for name in (listed, "n" * 255):
                key = C.create_string_buffer(name.encode(), 256)
                assert lib.bpf_map_update_elem(maps["applications"], key, C.byref(C.c_uint(1)), 0) == 0
            for name, expected in [(listed, 1), ("same-first-15-characters-other", 0), (listed.upper(), 0), ("n" * 255, 1)]:
                executable = Path(directory) / name
                shutil.copy2(Path(sys.executable).resolve(), executable)
                result = subprocess.run([str(executable), str(Path(__file__).resolve()), "--client", json.dumps(addresses)], preexec_fn=enter_group, capture_output=True, text=True, timeout=10)
                assert result.returncode == 0, result.stderr
                cookies = json.loads(result.stdout)
                assert len(cookies) == 6
                for cookie in cookies:
                    value = C.c_uint()
                    assert lib.bpf_map_lookup_elem(maps["socket_applications"], C.byref(C.c_ulonglong(cookie)), C.byref(value)) == 0
                    assert value.value == expected, (name, cookie, value.value)
        print(json.dumps({"identityHooksLoaded": 4, "socketMatchesChecked": 24, "fullName": True, "caseSensitive": True, "commIndependent": True, "udpMultipleTargets": True}))
    finally:
        for link in links:
            lib.bpf_link__destroy(link)
        lib.bpf_object__close(obj)
        for server in servers:
            server.close()
        os.close(fd)
        group.rmdir()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--object", type=Path)
    parser.add_argument("--client")
    options = parser.parse_args()
    if options.client:
        client(json.loads(options.client))
    else:
        assert options.object, "must specify the production-built intercept.bpf.o"
        verify(options.object)
