#!/usr/bin/env python3
"""Real TC eBPF capture verification; reuses the nft backend's traffic scenarios and only operates on isolated namespaces."""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import select
import signal
import socket
import subprocess
import sys
import time
from contextlib import ExitStack
from functools import partial
from pathlib import Path

import nft_tproxy
from nft_tproxy import main, run, stop


def listener_clients(gateway: bool) -> None:
    """A local wildcard listener on the same port must not hijack remote traffic, and the local service must remain reachable."""
    cases = 0
    endpoints = [(host, 18083) for host in (*nft_tproxy.TARGETS, "198.18.1.1", "fd00:1::1")]
    if gateway:
        endpoints.extend((host, 18086) for host in ("198.18.1.1", "fd00:1::1"))
    for host, port in endpoints:
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        with socket.socket(family, socket.SOCK_STREAM) as client:
            client.settimeout(3)
            client.connect((host, port))
            assert client.recv(1024) == b"GREETING\n"
            client.sendall(b"same-port")
            client.shutdown(socket.SHUT_WR)
            chunks = []
            while chunk := client.recv(65536):
                chunks.append(chunk)
            data = b"".join(chunks)
            value = json.loads(data)
            assert value["payload"] == b"same-port".hex(), value
            assert value["destination"] == [host, port], value
            if host in nft_tproxy.TARGETS:
                nft_tproxy.verify_reply(data, b"same-port", host, port)
            cases += 1
    print(json.dumps({"scenario": "wildcard-listeners", "gateway": gateway, "passed": cases}), flush=True)


def existing_sockets(sender_namespace: str) -> None:
    """Pre-existing TCP connections keep their original path across two activations, while new TCP and UDP remain subject to capture rules."""
    with ExitStack() as cleanup:
        original_namespace = cleanup.enter_context(Path("/proc/self/ns/net").open("rb"))
        sockets = []
        tcp_sessions = [[], []]
        for host in ("198.18.0.2", "198.18.0.3", "fd00:2::2", "fd00:2::3"):
            family = socket.AF_INET6 if ":" in host else socket.AF_INET
            client = cleanup.enter_context(socket.socket(family, socket.SOCK_DGRAM))
            client.settimeout(1)
            client.connect((host, 18082))
            client.send(b"before-capture")
            assert json.loads(client.recv(65536))["payload"] == b"before-capture".hex()
            sockets.append(client)
            for sessions in tcp_sessions:
                tcp = cleanup.enter_context(socket.socket(family, socket.SOCK_STREAM))
                tcp.settimeout(3)
                tcp.connect((host, 18082))
                sessions.append((host, tcp))
        with Path(f"/run/netns/{sender_namespace}").open("rb") as namespace:
            os.setns(namespace.fileno(), os.CLONE_NEWNET)
        print("READY", flush=True)
        for stage, sessions in enumerate(tcp_sessions):
            assert sys.stdin.readline().strip() == ("CHECK" if stage == 0 else "RECHECK")
            for host, tcp in sessions:
                original_peer = list(tcp.getsockname()[:2])
                payload = f"old-tcp-{stage}".encode()
                tcp.sendall(payload)
                tcp.shutdown(socket.SHUT_WR)
                chunks = []
                while chunk := tcp.recv(65536):
                    chunks.append(chunk)
                value = json.loads(b"".join(chunks))
                assert value["payload"] == payload.hex(), value
                assert value["destination"] == [host, 18082], value
                assert value["peer"] == original_peer, f"pre-existing TCP was rerouted: {value}"
            if stage == 0:
                for client in sockets:
                    client.send(b"after-capture")
                    try:
                        client.recv(65536)
                    except TimeoutError:
                        pass
                    else:
                        raise AssertionError("UDP socket created before capture bypassed the block rule")
            # The previous existing-socket checks preserve a cross-task netns scenario; new connections must be created in the original netns.
            os.setns(original_namespace.fileno(), os.CLONE_NEWNET)
            for host in nft_tproxy.TARGETS:
                family = socket.AF_INET6 if ":" in host else socket.AF_INET
                with socket.socket(family, socket.SOCK_STREAM) as client:
                    client.settimeout(3)
                    client.connect((host, 18082))
                    try:
                        client.sendall(b"new-tcp")
                        client.shutdown(socket.SHUT_WR)
                        data = client.recv(65536)
                    except ConnectionResetError:
                        data = b""
                    assert not data, "TCP connection created after activation bypassed the block rule"
            print(json.dumps({"scenario": "connection-lifetime", "stage": stage + 1,
                              "oldTcpDirect": len(sessions), "newTcpBlocked": len(nft_tproxy.TARGETS),
                              "oldUdpBlocked": len(sockets) if stage == 0 else 0}), flush=True)


def assert_clean(namespace: str) -> None:
    tables = json.loads(run("ip", "netns", "exec", namespace, "nft", "-j", "list", "tables"))
    assert not any(entry.get("table", {}).get("name", "").startswith("cage_ebpf_") for entry in tables["nftables"]), tables
    for family in ("-4", "-6"):
        rules = json.loads(run("ip", "-n", namespace, family, "-j", "rule", "show"))
        assert not any(rule.get("priority") == 100 for rule in rules), rules
        routes = json.loads(run("ip", "-n", namespace, family, "-j", "route", "show", "table", "all"))
        assert not any(str(route.get("table")) == "100" for route in routes), routes
    for interface in ("lan", "lo"):
        filters = json.loads(run("ip", "netns", "exec", namespace, "tc", "-j", "filter", "show", "dev", interface, "ingress"))
        assert not any(entry.get("kind") == "bpf" for entry in filters), filters


def lifecycle(proxy_args: list[str], directory: Path, namespace: str, *, expected_netns_method: str | None = None) -> None:
    # Commands always run in the test namespace; pre-existing resources must be preserved.
    net = ["ip", "netns", "exec", namespace]
    original = json.loads(Path(proxy_args[-1]).read_text())
    changed = directory / "failure-config.json"
    changed.write_text(json.dumps({
        **original,
        "capture": {**original["capture"], "ebpf": {**original["capture"]["ebpf"], "interfaces": ["lan", "missing"]}},
    }))
    result = subprocess.run([*proxy_args[:-1], str(changed)], capture_output=True, text=True, timeout=10)
    assert result.returncode and "does not exist" in result.stderr, result
    assert_clean(namespace)

    for family in ("-4", "-6"):
        run("ip", "-n", namespace, family, "route", "add", "blackhole", "default", "table", "100")
        try:
            result = subprocess.run(proxy_args, capture_output=True, text=True, timeout=10)
            assert result.returncode and "policy routing table 100 is already in use" in result.stderr, result
            routes = json.loads(run("ip", "-n", namespace, family, "-j", "route", "show", "table", "100"))
            assert len(routes) == 1 and routes[0]["type"] == "blackhole", routes
        finally:
            run("ip", "-n", namespace, family, "route", "del", "blackhole", "default", "table", "100")
        assert_clean(namespace)

    run("ip", "-n", namespace, "-6", "rule", "add", "priority", "100", "lookup", "main")
    try:
        result = subprocess.run(proxy_args, capture_output=True, text=True, timeout=10)
        assert result.returncode and "policy routing priority 100 is already in use" in result.stderr, result
        rules = json.loads(run("ip", "-n", namespace, "-6", "-j", "rule", "show"))
        assert any(rule.get("priority") == 100 and rule.get("table") == "main" for rule in rules), rules
    finally:
        run("ip", "-n", namespace, "-6", "rule", "del", "priority", "100", "lookup", "main")
    assert_clean(namespace)

    run(*net, "tc", "filter", "add", "dev", "lan", "ingress", "pref", "100", "handle", "1", "matchall", "action", "pass")
    try:
        result = subprocess.run(proxy_args, capture_output=True, text=True, timeout=10)
        assert result.returncode and "attach" in result.stderr, result
        filters = json.loads(run(*net, "tc", "-j", "filter", "show", "dev", "lan", "ingress"))
        filters = [entry for entry in filters if "options" in entry]
        assert len(filters) == 1 and filters[0]["kind"] == "matchall", filters
    finally:
        run(*net, "tc", "filter", "del", "dev", "lan", "ingress", "pref", "100")
    assert_clean(namespace)

    # Normal shutdown must not delete other filters under the same clsact qdisc.
    run(*net, "tc", "filter", "add", "dev", "lan", "ingress", "pref", "200", "handle", "5", "matchall", "action", "pass")
    try:
        # SIGKILL both main process and guard simultaneously; recovery must only delete resources matching ownership records.
        with (directory / "recovery.log").open("w+") as log:
            process = subprocess.Popen(proxy_args, stdout=log, stderr=log)
            try:
                for _ in range(100):
                    assert process.poll() is None, (directory / "recovery.log").read_text()
                    if "Linux eBPF capture enabled" in (directory / "recovery.log").read_text():
                        break
                    time.sleep(0.05)
                else:
                    raise AssertionError("crash recovery scenario timed out during startup")
                children = Path(f"/proc/{process.pid}/task/{process.pid}/children").read_text().split()
                guards = [int(pid) for pid in children if Path(f"/proc/{pid}/cmdline").read_bytes().endswith(b"\x00linux\x00guard\x00")]
                assert len(guards) == 1, children
                # Stop scheduling first so neither side performs normal cleanup when the other exits.
                os.kill(process.pid, signal.SIGSTOP)
                os.kill(guards[0], signal.SIGSTOP)
                os.kill(guards[0], signal.SIGKILL)
                os.kill(process.pid, signal.SIGKILL)
                process.wait(timeout=5)
                binary = proxy_args[proxy_args.index("serve") - 1]
                run(*net, binary, "linux", "recover")
                run(*net, binary, "linux", "recover")  # Repeated recovery must be a no-op.
                assert_clean(namespace)
                filters = json.loads(run(*net, "tc", "-j", "filter", "show", "dev", "lan", "ingress"))
                assert any(entry.get("kind") == "matchall" for entry in filters), filters
            finally:
                stop(process)
        with (directory / "lifecycle.log").open("w+") as log:
            existing = None
            if original["capture"]["ebpf"]["local"]:
                # Echo server was started before the first run; wait for explicit readiness before verifying native traffic.
                for _ in range(100):
                    if "READY" in (directory / "echo.log").read_text():
                        break
                    time.sleep(0.05)
                else:
                    raise AssertionError("target service timed out during startup")
                existing = subprocess.Popen(
                    [*net, sys.executable, "-B", str(Path(__file__).resolve()), "--existing-sockets", namespace.removesuffix("-proxy") + "-client"],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                )
                try:
                    assert select.select([existing.stdout], [], [], 10)[0], "existing-socket scenario timed out during startup"
                    assert existing.stdout.readline().strip() == "READY", existing.stderr.read()
                except BaseException:
                    stop(existing)
                    raise
            # Cover external clients' ephemeral ports so misdirected replies from local services are caught.
            # The narrower scope only covered remote service ports, so the local listener check missed the reply path.
            service_config = directory / "service-config.json"
            service_settings = json.loads(Path(proxy_args[-1]).read_text())
            service_settings["capture"]["ebpf"]["destinations"] = ["0.0.0.0/0", "::/0"]
            service_settings["capture"]["ebpf"]["ports"] = []
            service_config.write_text(json.dumps(service_settings))
            process = subprocess.Popen([*proxy_args[:-1], str(service_config)], stdout=log, stderr=log)
            try:
                for _ in range(100):
                    assert process.poll() is None, (directory / "lifecycle.log").read_text()
                    if "Linux eBPF capture enabled" in (directory / "lifecycle.log").read_text():
                        break
                    time.sleep(0.05)
                else:
                    raise AssertionError("clean shutdown scenario timed out during startup")
                if expected_netns_method is not None and original["capture"]["ebpf"]["local"]:
                    programs = json.loads(run("bpftool", "-j", "cgroup", "show", original["capture"]["ebpf"]["cgroupPath"]))
                    captures = [program["name"] for program in programs if program["name"] in ("capture_local", "capture_compat")]
                    expected = "capture_local" if expected_netns_method == "helper" else "capture_compat"
                    assert captures == [expected], captures
                    print(json.dumps({"scenario": "netns-method", "method": expected_netns_method, "passed": 1}), flush=True)
                if existing is not None:
                    existing.stdin.write("CHECK\n")
                    existing.stdin.flush()
                    assert select.select([existing.stdout], [], [], 15)[0], "existing-connection check timed out"
                    output = existing.stdout.readline().strip()
                    assert output, existing.stderr.read()
                    print(output, flush=True)
                with (directory / "listeners.log").open("w+") as listener_log:
                    listeners = subprocess.Popen(
                        [*net, sys.executable, "-B", str(Path(__file__).resolve()), "--listeners"],
                        stdout=listener_log, stderr=listener_log,
                    )
                    try:
                        for _ in range(100):
                            assert listeners.poll() is None, (directory / "listeners.log").read_text()
                            if "READY" in (directory / "listeners.log").read_text():
                                break
                            time.sleep(0.05)
                        else:
                            raise AssertionError("local wildcard listener timed out during startup")
                        for gateway in ((False, True) if original["capture"]["ebpf"]["local"] else (True,)):
                            sender = namespace.removesuffix("-proxy") + "-client" if gateway else namespace
                            try:
                                print(run("ip", "netns", "exec", sender, sys.executable, "-B",
                                          str(Path(__file__).resolve()), "--listener-clients",
                                          "gateway" if gateway else "local").strip(), flush=True)
                            except BaseException:
                                print((directory / "lifecycle.log").read_text(), file=sys.stderr)
                                raise
                    finally:
                        stop(listeners)
                # Use a separate data directory so the ledger lock does not fail before the capture mutual-exclusion check.
                second_directory = directory / "second"
                second_directory.mkdir()
                second_config = second_directory / "config.json"
                second = json.loads(Path(proxy_args[-1]).read_text())
                second["inbounds"][0]["listen"] = ["0.0.0.0:12346", "[::]:12346"]
                second_config.write_text(json.dumps(second))
                second_args = [*proxy_args[:-1], str(second_config)]
                result = subprocess.run(second_args, capture_output=True, text=True, timeout=10)
                assert result.returncode and "capture guard process is already running" in result.stderr, result
                assert process.poll() is None
                process.terminate()
                assert process.wait(timeout=5) == 0, (directory / "lifecycle.log").read_text()
                if existing is not None:
                    process = subprocess.Popen([*proxy_args[:-1], str(service_config)], stdout=log, stderr=log)
                    for _ in range(100):
                        assert process.poll() is None, (directory / "lifecycle.log").read_text()
                        if (directory / "lifecycle.log").read_text().count("Linux eBPF capture enabled") == 2:
                            break
                        time.sleep(0.05)
                    else:
                        raise AssertionError("re-enabling capture timed out")
                    output, errors = existing.communicate("RECHECK\n", timeout=15)
                    assert existing.returncode == 0, errors
                    print(output.strip(), flush=True)
                    process.terminate()
                    assert process.wait(timeout=5) == 0, (directory / "lifecycle.log").read_text()
            finally:
                stop(process)
                if existing is not None:
                    stop(existing)
        assert_clean(namespace)
        filters = json.loads(run(*net, "tc", "-j", "filter", "show", "dev", "lan", "ingress"))
        filters = [entry for entry in filters if "options" in entry]
        assert len(filters) == 1 and filters[0]["kind"] == "matchall", filters
    finally:
        run(*net, "tc", "filter", "del", "dev", "lan", "ingress", "pref", "200")
    print(json.dumps({"scenario": "lifecycle", "passed": 8, "recoverAfterBothKilled": True}), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path(__file__).resolve().parents[3] / "target/debug/cage")
    parser.add_argument("--gateway-only", action="store_true", help="verify gateway capture only")
    parser.add_argument("--application-mode", choices=("all", "include", "exclude"), default="all", help="verify application filtering does not affect gateway traffic; uses an empty list")
    parser.add_argument("--existing-sockets", metavar="SENDER_NETNS", help=argparse.SUPPRESS)
    parser.add_argument("--listeners", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--listener-clients", choices=("local", "gateway"), help=argparse.SUPPRESS)
    parser.add_argument("--expected-netns-method", choices=("helper", "compat"), help="verify the actually attached netns detection program via bpftool")
    options = parser.parse_args()
    if options.listeners:
        async def listeners() -> None:
            servers = []

            async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                try:
                    # Close the listener after accepting the connection; the existing session must still receive replies normally.
                    address = writer.get_extra_info("sockname")[:2]
                    if address[1] == 18086:
                        for server in servers:
                            if any(sock.getsockname()[:2] == address for sock in server.sockets):
                                server.close()
                    writer.write(b"GREETING\n")
                    await writer.drain()
                    payload = await reader.read()
                    writer.write(nft_tproxy.response(payload, writer.get_extra_info("peername"),
                                                    writer.get_extra_info("sockname")))
                    await writer.drain()
                finally:
                    writer.close()
                    await writer.wait_closed()

            for host, port in (("0.0.0.0", 18083), ("::", 18083),
                               ("198.18.1.1", 18086), ("fd00:1::1", 18086)):
                servers.append(await asyncio.start_server(echo, host, port))
            print("READY", flush=True)
            try:
                await asyncio.Event().wait()
            finally:
                for server in servers:
                    server.close()

        asyncio.run(listeners())
        raise SystemExit(0)
    if options.listener_clients:
        listener_clients(options.listener_clients == "gateway")
        raise SystemExit(0)
    if options.existing_sockets:
        existing_sockets(options.existing_sockets)
        raise SystemExit(0)
    main(options.binary, backend="ebpf", managed_checks=partial(lifecycle, expected_netns_method=options.expected_netns_method), local_checks=not options.gateway_only,
         application_filter={"mode": options.application_mode})
