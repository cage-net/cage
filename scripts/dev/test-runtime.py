#!/usr/bin/env python3
"""Verify local IPC, service lifecycle, and hot updates for TCP and UDP flows without modifying system capture."""
import argparse
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import threading
import time
import uuid


def frame_read(stream, length):
    data = b''
    while len(data) < length:
        chunk = stream.read(length - len(data))
        if not chunk:
            raise EOFError('The backend closed the control connection')
        data += chunk
    return data


def request(endpoint, action, request_id=None, protocol=1):
    data = json.dumps({'protocolVersion': protocol, 'requestId': request_id or str(uuid.uuid4()), 'action': action}).encode()
    if os.name == 'nt':
        stream = open(endpoint, 'r+b', buffering=0)
        sock = None
    else:
        sock = socket.socket(socket.AF_UNIX)
        sock.settimeout(30)
        sock.connect(endpoint)
        stream = sock.makefile('rwb', buffering=0)
    try:
        stream.write(struct.pack('!I', len(data)) + data)
        size = struct.unpack('!I', frame_read(stream, 4))[0]
        assert 0 < size <= 32 * 1024 * 1024
        return json.loads(frame_read(stream, size))
    finally:
        stream.close()
        if sock:
            sock.close()


def available_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def echoes():
    tcp = socket.socket()
    tcp.bind(('127.0.0.1', 0))
    tcp.listen()
    def echo(client):
        with client:
            while data := client.recv(4096):
                client.sendall(data)
    def accept():
        while True:
            try:
                client, _ = tcp.accept()
            except OSError:
                break
            threading.Thread(target=echo, args=(client,), daemon=True).start()
    threading.Thread(target=accept, daemon=True).start()
    udps = []
    for _ in range(2):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(('127.0.0.1', 0))
        def echo_udp(sock=sock):
            while True:
                try:
                    data, peer = sock.recvfrom(65536)
                    sock.sendto(data, peer)
                except OSError:
                    break
        threading.Thread(target=echo_udp, daemon=True).start()
        udps.append(sock)
    return tcp, udps


def http_connect(port, target):
    client = socket.create_connection(('127.0.0.1', port), timeout=3)
    client.sendall(f'CONNECT 127.0.0.1:{target} HTTP/1.1\r\nHost: 127.0.0.1:{target}\r\n\r\n'.encode())
    reply = b''
    while b'\r\n\r\n' not in reply:
        data = client.recv(4096)
        assert data
        reply += data
    return client, reply


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--binary', required=True)
    args = parser.parse_args()
    binary = str(Path(args.binary).resolve())
    tcp, udps = echoes()
    process = None
    old = None
    control = None
    udp = None
    with tempfile.TemporaryDirectory(prefix='cage-runtime-test-') as temporary:
        directory = Path(temporary)
        endpoint = rf'\\.\pipe\cage-test-{uuid.uuid4()}' if os.name == 'nt' else str(directory / 'control.sock')
        state = directory / 'state.json'
        options = ['--config', str(directory / 'config.json'), '--state', str(state), '--endpoint', endpoint]
        # Without a driver declaration the standalone daemon starts only listeners.
        (directory / 'config.json').write_text(json.dumps({}))
        log = open(directory / 'runtime.log', 'w+b')
        def launch(parent=False):
            command = [binary, 'daemon', *options] + (['--parent-stdio'] if parent else [])
            process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=log, stderr=log)
            for _ in range(100):
                if process.poll() is not None:
                    log.seek(0)
                    raise AssertionError(log.read().decode(errors='replace'))
                try:
                    request(endpoint, {'action': 'status'})
                    return process
                except (OSError, EOFError):
                    time.sleep(.1)
            raise AssertionError('The backend did not become ready')
        try:
            process = launch()
            duplicate = subprocess.run([binary, 'daemon', *options], capture_output=True, timeout=8)
            assert duplicate.returncode != 0
            port = available_port()
            config = {'inbounds': [{'name': 'local', 'type': 'mixed', 'listen': f'127.0.0.1:{port}'}], 'rules': ['MATCH,DIRECT']}
            reply = request(endpoint, {'action': 'enable', 'config': config, 'expectedRevision': 0})
            # Action variant fields also use camelCase.
            if reply.get('error'):
                raise AssertionError(reply)
            assert reply['status']['enabled'] and reply['status']['revision'] == 1
            old, reply = http_connect(port, tcp.getsockname()[1])
            assert b'200' in reply
            old.sendall(b'before')
            assert old.recv(6) == b'before'
            control = socket.create_connection(('127.0.0.1', port), timeout=3)
            control.sendall(b'\x05\x01\x00')
            assert control.recv(2) == b'\x05\x00'
            control.sendall(b'\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00')
            reply = control.recv(10)
            assert len(reply) == 10 and reply[1] == 0
            relay = (socket.inet_ntoa(reply[4:8]), int.from_bytes(reply[8:10], 'big'))
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp.bind(('127.0.0.1', 0))
            udp.settimeout(2)
            def udp_packet(index, payload):
                return b'\x00\x00\x00\x01\x7f\x00\x00\x01' + udps[index].getsockname()[1].to_bytes(2, 'big') + payload
            udp.sendto(udp_packet(0, b'old-udp'), relay)
            assert udp.recv(100).endswith(b'old-udp')
            updated = {**config, 'rules': ['MATCH,REJECT']}
            apply = {'action': 'apply', 'config': updated, 'expectedRevision': 1}
            assert request(endpoint, apply, 'apply-once')['status']['revision'] == 2
            assert request(endpoint, apply, 'apply-once')['status']['revision'] == 2
            assert request(endpoint, apply)['error']
            old.sendall(b'after')
            assert old.recv(5) == b'after'
            udp.sendto(udp_packet(0, b'same-udp'), relay)
            assert udp.recv(100).endswith(b'same-udp')
            udp.sendto(udp_packet(1, b'new-udp'), relay)
            try:
                udp.recv(100)
                raise AssertionError('The new UDP flow did not use the updated rule')
            except socket.timeout:
                pass
            new, reply = http_connect(port, tcp.getsockname()[1])
            assert b'403' in reply
            new.close()
            changed = {**updated, 'inbounds': [{'name': 'other', 'type': 'mixed', 'listen': f'127.0.0.1:{available_port()}'}]}
            assert request(endpoint, {'action': 'apply', 'config': changed, 'expectedRevision': 2})['error']
            assert request(endpoint, {'action': 'status'}, protocol=99)['error']
            assert request(endpoint, {'action': 'status'})['status']['revision'] == 2
            request(endpoint, {'action': 'shutdown'})
            process.wait(timeout=10)
            assert json.loads(state.read_text())['enabled']
            process = launch()
            status = request(endpoint, {'action': 'status'})['status']
            assert status['enabled'] and status['revision'] == 2
            request(endpoint, {'action': 'disable', 'expectedRevision': 2})
            assert not request(endpoint, {'action': 'status'})['status']['enabled']
            assert not json.loads(state.read_text())['enabled']
            request(endpoint, {'action': 'shutdown'})
            process.wait(timeout=10)
            process = launch(parent=True)
            process.stdin.close()
            process.wait(timeout=10)
            assert process.returncode == 0
            print(json.dumps({'result': 'passed', 'nativeIpc': True, 'singleInstance': True, 'tcpFlowReload': True,
                'udpFlowReload': True, 'requestReplay': True, 'revisionConflict': True, 'resourceChangeRejected': True,
                'restoreEnabledState': True, 'portableParentExit': True}))
        except Exception:
            log.seek(0)
            print(log.read().decode(errors='replace'))
            raise
        finally:
            if old: old.close()
            if control: control.close()
            if udp: udp.close()
            if process and process.poll() is None:
                try:
                    request(endpoint, {'action': 'shutdown'})
                    process.wait(timeout=10)
                except Exception:
                    process.kill()
                    process.wait()
            log.close()
            tcp.close()
            for sock in udps: sock.close()


if __name__ == '__main__':
    main()
