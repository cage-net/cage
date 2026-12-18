#!/usr/bin/env python3
"""Real nftables TPROXY verification; only operates on network namespaces created for this run."""
from __future__ import annotations

import argparse
import asyncio
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from collections.abc import Callable

PORTS = (18080, 18081, 18082, 18083)
TARGETS = ("198.18.0.2", "198.18.0.3", "fd00:2::2", "fd00:2::3")
TEST_MAC = "02:11:22:33:44:55"
MAC_PORT = 18084


def run(*args: str, input: str | None = None) -> str:
    result = subprocess.run(args, input=input, text=True, capture_output=True)
    if result.returncode:
        raise RuntimeError(f"command failed: {args}\n{result.stdout}{result.stderr}")
    return result.stdout


def response(payload: bytes, peer: tuple, destination: tuple) -> bytes:
    return json.dumps({"payload": payload.hex(), "peer": peer[:2], "destination": destination[:2]}).encode()


async def echo_server() -> None:
    async def tcp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            if writer.get_extra_info("sockname")[1] == 18083:
                writer.write(b"GREETING\n")
                await writer.drain()
            payload = await reader.read()
            writer.write(response(payload, writer.get_extra_info("peername"), writer.get_extra_info("sockname")))
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    class Echo(asyncio.DatagramProtocol):
        def connection_made(self, transport: asyncio.DatagramTransport) -> None:
            self.transport = transport

        def datagram_received(self, data: bytes, addr: tuple) -> None:
            self.transport.sendto(response(data, addr, self.transport.get_extra_info("sockname")), addr)

    loop = asyncio.get_running_loop()
    servers = []
    transports = []
    for host in TARGETS:
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        for port in (*PORTS, 18084):
            servers.append(await asyncio.start_server(tcp, host, port, family=family))
            transport, _ = await loop.create_datagram_endpoint(Echo, local_addr=(host, port), family=family)
            transports.append(transport)
    print("READY", flush=True)
    try:
        await asyncio.Event().wait()
    finally:
        for server in servers:
            server.close()
        for transport in transports:
            transport.close()


def verify_reply(data: bytes, payload: bytes, host: str, port: int) -> None:
    value = json.loads(data)
    assert value["payload"] == payload.hex(), "payload mismatch"
    assert value["destination"] == [host, port], f"original destination mismatch: {value}"
    expected_ip = "fd00:2::1" if ":" in host else "198.18.0.1"
    # In gateway mode, if traffic did not actually traverse the proxy, the target sees the client address.
    assert value["peer"][0] == expected_ip, f"outbound source mismatch: {value}"


def clients(gateway: bool) -> None:
    cases = 0
    for host in TARGETS:
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        for port in PORTS[:2]:
            with socket.socket(family, socket.SOCK_STREAM) as client:
                client.settimeout(5)
                client.connect((host, port))
                payload = bytes(range(256)) * 512
                # Send in chunks and half-close to verify peeking and bidirectional forwarding lose no data.
                client.sendall(payload[:7])
                client.sendall(payload[7:])
                client.shutdown(socket.SHUT_WR)
                chunks = []
                while chunk := client.recv(65536):
                    chunks.append(chunk)
                verify_reply(b"".join(chunks), payload, host, port)
                cases += 1
        with socket.socket(family, socket.SOCK_STREAM) as client:
            client.settimeout(5)
            client.connect((host, 18083))
            assert client.recv(1024) == b"GREETING\n", "server-speaks-first delivery failed"
            client.sendall(b"after-greeting")
            client.shutdown(socket.SHUT_WR)
            chunks = []
            while chunk := client.recv(65536):
                chunks.append(chunk)
            verify_reply(b"".join(chunks), b"after-greeting", host, 18083)
            cases += 1
        for name in ("allowed.invalid", "blocked.example"):
            incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
            tls = ssl.create_default_context().wrap_bio(incoming, outgoing, server_hostname=name)
            try:
                tls.do_handshake()
            except ssl.SSLWantReadError:
                pass
            hello = outgoing.read()
            assert hello, "failed to generate ClientHello"
            with socket.socket(family, socket.SOCK_STREAM) as client:
                client.settimeout(5)
                client.connect((host, PORTS[0]))
                try:
                    client.sendall(hello[:7])
                    time.sleep(0.02)
                    client.sendall(hello[7:])
                    client.shutdown(socket.SHUT_WR)
                    chunks = []
                    while chunk := client.recv(65536):
                        chunks.append(chunk)
                    data = b"".join(chunks)
                except ConnectionResetError:
                    if name != "blocked.example":
                        raise
                    data = b""
                if name == "blocked.example":
                    assert not data, "SNI block rule did not take effect"
                else:
                    verify_reply(data, hello, host, PORTS[0])
                cases += 1
        with socket.socket(family, socket.SOCK_STREAM) as client:
            client.settimeout(5)
            try:
                client.connect((host, PORTS[2]))
                client.sendall(b"blocked")
                client.shutdown(socket.SHUT_WR)
                assert client.recv(1024) == b"", "blocked TCP connection received target response"
            except ConnectionResetError:
                pass
            cases += 1

    # Send from the same UDP source port alternately to different IPs and ports, reusing the existing session.
    for ipv6 in (False, True):
        hosts = TARGETS[2:] if ipv6 else TARGETS[:2]
        family = socket.AF_INET6 if ipv6 else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as client:
            client.settimeout(5)
            for iteration in range(4):
                for host in hosts:
                    for port in PORTS[:2]:
                        payload = (b"" if iteration == 0 else bytes(range(256)) * (iteration * 8))
                        client.sendto(payload, (host, port))
                        data, source = client.recvfrom(65535)
                        assert source[:2] == (host, port), f"reply source mismatch: {source}"
                        verify_reply(data, payload, host, port)
                        cases += 1
            client.settimeout(0.3)
            for host in hosts:
                client.sendto(b"blocked", (host, PORTS[2]))
                try:
                    client.recvfrom(65535)
                except TimeoutError:
                    pass
                else:
                    raise AssertionError("blocked UDP datagram received target response")
                cases += 1
    print(json.dumps({"scenario": "gateway" if gateway else "local", "passed": cases}), flush=True)


def native_clients() -> None:
    cases = 0
    for host in TARGETS:
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            with socket.socket(family, kind) as client:
                client.settimeout(5)
                client.connect((host, 18082))
                client.sendall(b"restored")
                if kind == socket.SOCK_STREAM:
                    client.shutdown(socket.SHUT_WR)
                    chunks = []
                    while chunk := client.recv(65536):
                        chunks.append(chunk)
                    data = b"".join(chunks)
                else:
                    data = client.recv(65535)
                value = json.loads(data)
                assert value["payload"] == b"restored".hex(), value
                assert value["peer"][0] == ("fd00:1::2" if ":" in host else "198.18.1.2"), value
                cases += 1
    print(json.dumps({"scenario": "restored-native", "passed": cases}), flush=True)


def scope_clients() -> None:
    cases = 0
    for host in TARGETS:
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            with socket.socket(family, kind) as client:
                client.settimeout(5)
                client.connect((host, 18084))
                payload = bytes(range(256)) * 24
                client.sendall(payload)
                if kind == socket.SOCK_STREAM:
                    client.shutdown(socket.SHUT_WR)
                    chunks = []
                    while chunk := client.recv(65535):
                        chunks.append(chunk)
                    data = b"".join(chunks)
                else:
                    data = client.recv(65535)
                value = json.loads(data)
                assert value["payload"] == payload.hex(), value
                expected = "fd00:1::2" if family == socket.AF_INET6 else "198.18.1.2"
                assert value["peer"][0] == expected, value
                cases += 1
    print(json.dumps({"scenario": "outside-scope", "passed": cases}), flush=True)


def header_clients() -> None:
    for host in TARGETS:
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as client:
            client.settimeout(5)
            if family == socket.AF_INET:
                client.setsockopt(socket.IPPROTO_IP, socket.IP_OPTIONS, b"\x01" * 4)
            else:
                client.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_HOPOPTS, bytes([17, 0, 1, 4, 0, 0, 0, 0]))
            payload = b"IP options and IPv6 extension header"
            client.sendto(payload, (host, PORTS[0]))
            data, source = client.recvfrom(65535)
            assert source[:2] == (host, PORTS[0]), source
            verify_reply(data, payload, host, PORTS[0])
    print(json.dumps({"scenario": "ip-headers", "passed": len(TARGETS)}), flush=True)


def stop(process: subprocess.Popen) -> None:
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def mac_clients(expected: str) -> None:
    for host, sources in (
        (TARGETS[0], ("198.18.1.2", "198.18.1.3")),
        (TARGETS[2], ("fd00:1::2", "fd00:1::3")),
    ):
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        for source in sources:
            with socket.socket(family, socket.SOCK_STREAM) as client:
                client.settimeout(5)
                client.bind((source, 0))
                try:
                    client.connect((host, MAC_PORT))
                    client.sendall(b"mac")
                    client.shutdown(socket.SHUT_WR)
                    data = client.makefile("rb").read()
                except ConnectionResetError:
                    data = b""
                if expected == "blocked":
                    assert not data, (source, data)
                else:
                    verify_reply(data, b"mac", host, MAC_PORT)
            with socket.socket(family, socket.SOCK_DGRAM) as client:
                client.settimeout(0.4 if expected == "blocked" else 5)
                client.bind((source, 0))
                client.sendto(b"mac", (host, MAC_PORT))
                try:
                    data = client.recv(65535)
                except TimeoutError:
                    assert expected == "blocked", source
                else:
                    assert expected == "allowed", (source, data)
                    verify_reply(data, b"mac", host, MAC_PORT)
    print(json.dumps({"scenario": f"source-mac-{expected}", "passed": 8}), flush=True)


def main(binary: Path, *, backend: str = "nft", managed_checks: Callable[[list[str], Path, str], None] | None = None, local_checks: bool = True, application_filter: dict | None = None, source_mac_checks: bool = False) -> None:
    if os.geteuid() != 0:
        raise SystemExit("must run as root; uses isolated namespaces without modifying host firewall")
    binary = binary.resolve(strict=True)
    prefix = f"cage-test-{os.getpid()}"
    client_ns, proxy_ns, target_ns = (f"{prefix}-{role}" for role in ("client", "proxy", "target"))
    script = str(Path(__file__).resolve())
    with ExitStack() as cleanup:
        directory = Path(cleanup.enter_context(tempfile.TemporaryDirectory(prefix="cage-tproxy-")))
        if backend == "ebpf" and local_checks:
            # ip netns exec remounts /sys, hiding the original cgroup2 mount.
            # Keep a dedicated test bind mount outside /sys; unmount before removing the temp directory.
            cgroup = directory / "cgroup"
            cgroup.mkdir()
            run("mount", "--bind", "/sys/fs/cgroup", str(cgroup))
            cleanup.callback(run, "umount", str(cgroup))
        for namespace in (client_ns, proxy_ns, target_ns):
            run("ip", "netns", "add", namespace)
            cleanup.callback(run, "ip", "netns", "del", namespace)
            run("ip", "-n", namespace, "link", "set", "lo", "up")
            run("ip", "netns", "exec", namespace, "sysctl", "-qw", "net.ipv6.conf.all.accept_dad=0", "net.ipv6.conf.default.accept_dad=0")
        for left_ns, left_if, right_ns, right_if in (
            (client_ns, "client", proxy_ns, "lan"),
            (proxy_ns, "wan", target_ns, "target"),
        ):
            run("ip", "-n", left_ns, "link", "add", left_if, "type", "veth", "peer", "name", right_if, "netns", right_ns)
            run("ip", "-n", left_ns, "link", "set", left_if, "up")
            run("ip", "-n", right_ns, "link", "set", right_if, "up")
        if source_mac_checks:
            run("ip", "-n", client_ns, "link", "set", "client", "address", TEST_MAC)
            for address in ("198.18.1.3/24", "fd00:1::3/64"):
                run("ip", "-n", client_ns, "addr", "add", address, "dev", "client")
        if backend == "ebpf" and local_checks:
            # Other namespaces in the same cgroup must not be marked for capture by the local hook.
            # If the socket netns check is missing, this filter drops packets and fails the gateway traffic check.
            run("ip", "netns", "exec", client_ns, "tc", "qdisc", "add", "dev", "client", "clsact")
            run("ip", "netns", "exec", client_ns, "tc", "filter", "add", "dev", "client", "egress",
                "protocol", "all", "pref", "100", "handle", "1", "fw", "action", "drop")
        for namespace, interface, addresses in (
            (client_ns, "client", ("198.18.1.2/24", "fd00:1::2/64")),
            (proxy_ns, "lan", ("198.18.1.1/24", "fd00:1::1/64")),
            (proxy_ns, "wan", ("198.18.0.1/24", "fd00:2::1/64")),
            (target_ns, "target", ("198.18.0.2/24", "198.18.0.3/24", "fd00:2::2/64", "fd00:2::3/64")),
        ):
            for address in addresses:
                run("ip", "-n", namespace, "addr", "add", address, "dev", interface)
        for namespace, gateway4, gateway6 in (
            (client_ns, "198.18.1.1", "fd00:1::1"),
            (target_ns, "198.18.0.1", "fd00:2::1"),
        ):
            run("ip", "-n", namespace, "route", "add", "default", "via", gateway4)
            run("ip", "-n", namespace, "-6", "route", "add", "default", "via", gateway6)
        run("ip", "netns", "exec", proxy_ns, "sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1", "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0", "net.ipv4.conf.lan.rp_filter=0", "net.ipv4.conf.wan.rp_filter=0")
        if backend == "ebpf" and local_checks:
            # Local IPv4 traffic loops back via lo ingress, so local source addresses must be accepted.
            run("ip", "netns", "exec", proxy_ns, "sysctl", "-qw", "net.ipv4.conf.lo.accept_local=1")
        if backend == "nft":
            for family in ("-4", "-6"):
                run("ip", "-n", proxy_ns, family, "rule", "add", "priority", "100", "fwmark", "1/255", "lookup", "100")
                run("ip", "-n", proxy_ns, family, "route", "add", "local", "0.0.0.0/0" if family == "-4" else "::/0", "dev", "lo", "table", "100")
        settings = {
            "inbounds": [
                {"name": "transparent", "type": "transparent", "listen": ["0.0.0.0:12345", "[::]:12345"], "bypassMark": 255},
            ],
            "rules": ["DOMAIN,blocked.example,REJECT", "AND,((INBOUND-PROTO,TRANSPARENT),(DST-PORT,18082)),REJECT", "DST-PORT,18081,PASS", "MATCH,DIRECT"],
        }
        if source_mac_checks:
            settings["rules"].insert(0, f"AND,((SRC-MAC,{TEST_MAC}),(DST-PORT,{MAC_PORT})),REJECT")
            if backend != "ebpf":
                settings.setdefault("capture", {})["sourceMacInterfaces"] = ["lan"]
        if backend == "tun":
            settings["inbounds"] = [
                {"name": "transit", "type": "tun", "interfaceName": "cage-test", "bypass": {"type": "mark", "mark": 255}},
            ]
        if backend == "ebpf":
            settings.setdefault("capture", {})["ebpf"] = {
                "inbound": "transparent", "local": local_checks, "interfaces": ["lan"],
                "destinations": [f"{host}/{'128' if ':' in host else '32'}" for host in TARGETS],
                "ports": [*PORTS, MAC_PORT] if source_mac_checks else list(PORTS),
            }
            if local_checks:
                settings["capture"]["ebpf"]["cgroupPath"] = str(cgroup)
        if application_filter is not None:
            settings.setdefault("capture", {})["apps"] = application_filter
        config = directory / "config.json"
        config.write_text(json.dumps(settings))
        echo_log = cleanup.enter_context((directory / "echo.log").open("w+"))
        echo = subprocess.Popen(["ip", "netns", "exec", target_ns, sys.executable, script, "--echo"], stdout=echo_log, stderr=echo_log)
        cleanup.callback(stop, echo)
        proxy_log = cleanup.enter_context((directory / "proxy.log").open("w+"))
        proxy_args = ["ip", "netns", "exec", proxy_ns, str(binary), "serve", "-c", str(config)]
        if managed_checks is not None:
            managed_checks(proxy_args, directory, proxy_ns)
        proxy = subprocess.Popen(proxy_args, stdout=proxy_log, stderr=proxy_log)
        cleanup.callback(stop, proxy)
        for _ in range(100):
            if echo.poll() is not None or proxy.poll() is not None:
                raise RuntimeError(f"service failed to start: {(directory / 'echo.log').read_text()} {(directory / 'proxy.log').read_text()}")
            log = (directory / "proxy.log").read_text()
            proxy_ready = {
                "nft": log.count("Inbound listener started") == 2,
                "ebpf": "Linux eBPF capture enabled" in log,
                "tun": "TUN interface ready" in log,
            }[backend]
            if "READY" in (directory / "echo.log").read_text() and proxy_ready:
                break
            time.sleep(0.05)
        else:
            raise RuntimeError("service startup timed out")
        # Restrict strictly to test destinations so the host and existing namespaces are unaffected.
        rules = """
        table inet cage_test {
            counter bypass_tcp {}
            counter bypass_udp {}
            counter gateway_tcp {}
            counter gateway_udp {}
            counter local_tcp {}
            counter local_udp {}
            chain output {
                type route hook output priority mangle; policy accept;
                meta mark 255 meta l4proto tcp counter name bypass_tcp return
                meta mark 255 meta l4proto udp counter name bypass_udp return
                ip daddr { 198.18.0.2, 198.18.0.3 } tcp dport { 18080, 18081, 18082, 18083 } counter name local_tcp meta mark set 1
                ip6 daddr { fd00:2::2, fd00:2::3 } tcp dport { 18080, 18081, 18082, 18083 } counter name local_tcp meta mark set 1
                ip daddr { 198.18.0.2, 198.18.0.3 } udp dport { 18080, 18081, 18082 } counter name local_udp meta mark set 1
                ip6 daddr { fd00:2::2, fd00:2::3 } udp dport { 18080, 18081, 18082 } counter name local_udp meta mark set 1
            }
            chain prerouting {
                type filter hook prerouting priority mangle; policy accept;
                meta mark 255 return
                iifname "lan" tcp dport { 18080, 18081, 18082, 18083 } counter name gateway_tcp
                iifname "lan" udp dport { 18080, 18081, 18082 } counter name gateway_udp
                iifname "lan" meta l4proto { tcp, udp } th dport { 18080, 18081, 18082, 18083 } tproxy to :12345 meta mark set 1 accept
                iifname "lo" meta mark 1 meta l4proto { tcp, udp } tproxy to :12345 accept
            }
        }
        """
        if backend == "nft":
            if source_mac_checks:
                rules = rules.replace("18082, 18083 } tproxy", "18082, 18083, 18084 } tproxy")
            run("ip", "netns", "exec", proxy_ns, "nft", "-f", "-", input=rules)
        if backend == "tun":
            for family in ("-4", "-6"):
                run("ip", "-n", proxy_ns, family, "rule", "add", "priority", "100", "iif", "lan", "lookup", "100")
                run("ip", "-n", proxy_ns, family, "route", "add", "default", "dev", "cage-test", "table", "100")
        try:
            if source_mac_checks:
                client_command = ("ip", "netns", "exec", client_ns, sys.executable, script, "--mac-client")
                print(run(*client_command, "blocked").strip(), flush=True)
                run("ip", "-n", client_ns, "link", "set", "client", "address", "02:11:22:33:44:56")
                run("ip", "-n", proxy_ns, "neigh", "flush", "dev", "lan")
                print(run(*client_command, "allowed").strip(), flush=True)
                return
            for namespace, mode in ((client_ns, "--gateway"), *(((proxy_ns, "--local"),) if local_checks else ())):
                print(run("ip", "netns", "exec", namespace, sys.executable, script, mode).strip(), flush=True)
            if backend == "ebpf":
                print(run("ip", "netns", "exec", client_ns, sys.executable, script, "--scope").strip(), flush=True)
                for namespace in ((client_ns, proxy_ns) if local_checks else (client_ns,)):
                    print(run("ip", "netns", "exec", namespace, sys.executable, script, "--headers").strip(), flush=True)
                nft_state = json.loads(run("ip", "netns", "exec", proxy_ns, "nft", "-j", "list", "ruleset"))
                fragment_counts = [expression["counter"]["packets"] for entry in nft_state["nftables"]
                                   if entry.get("rule", {}).get("chain") == "fragments"
                                   for expression in entry["rule"]["expr"] if "counter" in expression]
                assert len(fragment_counts) == 2 and all(fragment_counts), fragment_counts
                print(json.dumps({"fragment_counters": fragment_counts}), flush=True)
            if backend == "nft":
                counters = json.loads(run("ip", "netns", "exec", proxy_ns, "nft", "-j", "list", "counters", "table", "inet", "cage_test"))
                values = {entry["counter"]["name"]: entry["counter"]["packets"] for entry in counters["nftables"] if "counter" in entry}
                assert len(values) == 6 and all(value > 0 for value in values.values()), values
                print(json.dumps({"nft_counters": values}), flush=True)
            assert proxy.poll() is None, "proxy process exited unexpectedly"
            errors = (directory / "proxy.log").read_text()
            assert "failed" not in errors.lower(), errors
            # The nft backend is torn down by the test; the eBPF backend must be restored automatically by its guard daemon.
            proxy.kill()
            proxy.wait(timeout=5)
            if backend == "nft":
                run("ip", "netns", "exec", proxy_ns, "nft", "delete", "table", "inet", "cage_test")
                run("ip", "-n", proxy_ns, "-4", "rule", "del", "priority", "100")
                run("ip", "-n", proxy_ns, "-6", "rule", "del", "priority", "100")
            else:
                for _ in range(100):
                    if not run("ip", "netns", "pids", proxy_ns).strip():
                        break
                    time.sleep(0.05)
                else:
                    raise AssertionError("guard daemon did not finish cleanup after abnormal exit")
                state = json.loads(run("ip", "netns", "exec", proxy_ns, "nft", "-j", "list", "tables"))
                assert not any(entry.get("table", {}).get("name", "").startswith("cage_ebpf_") for entry in state["nftables"]), state
                for family in ("-4", "-6"):
                    rules_state = json.loads(run("ip", "-n", proxy_ns, family, "-j", "rule", "show"))
                    assert all(rule.get("priority") != 100 for rule in rules_state), rules_state
                for interface in ("lan", "lo"):
                    filters = json.loads(run("ip", "netns", "exec", proxy_ns, "tc", "-j", "filter", "show", "dev", interface, "ingress"))
                    assert not filters, filters
                log = (directory / "proxy.log").read_text()
                values = next(json.loads(line)["ebpfCounters"] for line in log.splitlines() if line.startswith('{"ebpfCounters"'))
                assert values["tcp"] > 0 and values["udp"] > 0, values
                if local_checks:
                    assert values["bypass"] > 0, values
                assert values["dropped"] == 0, values
                print(json.dumps({"ebpf_counters": values}), flush=True)
            print(run("ip", "netns", "exec", client_ns, sys.executable, script, "--native").strip(), flush=True)
            print(f"PASS: {backend} capture restored; namespaces cleaned up on exit", flush=True)
        except BaseException:
            print((directory / "proxy.log").read_text(), file=sys.stderr)
            print(run("ip", "netns", "exec", proxy_ns, "nft", "list", "ruleset"), file=sys.stderr)
            raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path(__file__).resolve().parents[3] / "target/debug/cage")
    parser.add_argument("--source-mac-backend", choices=("nft", "ebpf", "tun"))
    roles = parser.add_mutually_exclusive_group()
    roles.add_argument("--echo", action="store_true")
    roles.add_argument("--gateway", action="store_true")
    roles.add_argument("--local", action="store_true")
    roles.add_argument("--native", action="store_true")
    roles.add_argument("--scope", action="store_true")
    roles.add_argument("--headers", action="store_true")
    roles.add_argument("--mac-client", choices=("allowed", "blocked"))
    options = parser.parse_args()
    if options.echo:
        asyncio.run(echo_server())
    elif options.gateway or options.local:
        clients(options.gateway)
    elif options.native:
        native_clients()
    elif options.scope:
        scope_clients()
    elif options.headers:
        header_clients()
    elif options.mac_client:
        mac_clients(options.mac_client)
    elif options.source_mac_backend:
        main(options.binary, backend=options.source_mac_backend, local_checks=False, source_mac_checks=True)
    else:
        main(options.binary)
