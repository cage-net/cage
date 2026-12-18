#!/usr/bin/env python3
"""Exercise loopback proxying, connection controls, the HTTP API, and foreground CLI management without changing system capture."""

import argparse
import http.client
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import uuid

# Values returned by the current CLI, runtime, and control API.
BACKEND_NOT_RUNNING = 'Background service is not running.'
PROXY_ROUTE = 'Proxy'
DIRECT_ROUTE = 'Direct'
CONNECTION_ENDED = 'Connection has already closed.'

# Reuse the control protocol helpers and echo service from the runtime tests.
spec = importlib.util.spec_from_file_location('test_runtime', Path(__file__).with_name('test-runtime.py'))
runtime_test = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runtime_test)
request, available_port, echoes, http_connect = (
    runtime_test.request, runtime_test.available_port, runtime_test.echoes, runtime_test.http_connect)

results = {}


def check(name, condition, detail=''):
    results[name] = bool(condition)
    print(('PASS ' if condition else 'FAIL ') + name + (f'  {detail}' if detail and not condition else ''))


def api(port, method, path, body=None, headers=None):
    connection = http.client.HTTPConnection('127.0.0.1', port, timeout=10)
    address = f'127.0.0.1:{port}'
    headers = {'Host': address, 'Origin': f'http://{address}', **(headers or {})}
    data = None
    if body is not None:
        data = json.dumps(body)
        headers['Content-Type'] = 'application/json'
    try:
        connection.request(method, path, body=data, headers=headers)
        response = connection.getresponse()
        payload = response.read()
    finally:
        connection.close()
    try:
        payload = json.loads(payload) if payload else None
    except ValueError:
        payload = payload.decode(errors='replace')
    return response.status, {key.lower(): value for key, value in response.getheaders()}, payload


def wait(predicate, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if value := predicate():
            return value
        time.sleep(.1)
    return predicate()


def closed_by_peer(sock):
    sock.settimeout(3)
    try:
        return sock.recv(1) == b''
    except OSError:
        return True


def new_endpoint(directory):
    return rf'\\.\pipe\cage-test-{uuid.uuid4()}' if os.name == 'nt' else str(directory / 'control.sock')


def daemon_checks(binary, directory, echo_port):
    endpoint = new_endpoint(directory)
    user = str(uuid.uuid4())
    mixed, relay, controller = available_port(), available_port(), available_port()
    config = {
        'inbounds': [
            {'name': 'local', 'type': 'mixed', 'listen': f'127.0.0.1:{mixed}'},
            {'name': 'relay', 'type': 'vless', 'listen': f'127.0.0.1:{relay}', 'users': [{'uuid': user}]},
        ],
        'proxies': [{'name': 'hop', 'type': 'vless', 'server': '127.0.0.1', 'port': relay, 'uuid': user,
                     'tls': False, 'tags': []}],
        'rules': ['INBOUND,relay,DIRECT', 'MATCH,hop'],
        'controller': {'listen': f'127.0.0.1:{controller}', 'webui': False},
    }

    def ctl(target, *args):
        # Point the CLI at a nonexistent endpoint so it cannot discover the running local backend.
        environment = {**os.environ, 'CAGE_CONTROL_ENDPOINT': target}
        return subprocess.run([binary, 'ctl', '--endpoint', target, *args],
                              capture_output=True, text=True, timeout=30, env=environment)

    missing = ctl(new_endpoint(directory / 'missing'), 'status')
    check('ctl_reports_not_running', missing.returncode != 0 and BACKEND_NOT_RUNNING in missing.stderr, missing.stderr)

    # Without a driver declaration the standalone daemon starts only listeners.
    (directory / 'config.json').write_text(json.dumps({}))
    log = open(directory / 'runtime.log', 'w+b')
    process = subprocess.Popen([binary, 'daemon', '--config', str(directory / 'config.json'),
                                '--state', str(directory / 'state.json'), '--endpoint', endpoint],
                               stdin=subprocess.PIPE, stdout=log, stderr=log)
    sockets = []

    def ready():
        try:
            return request(endpoint, {'action': 'status'})
        except (OSError, EOFError):
            return None

    try:
        if not wait(ready, 10):
            raise AssertionError('The backend did not become ready')
        reply = request(endpoint, {'action': 'enable', 'config': config, 'expectedRevision': 0})
        check('enable_with_chain_config', not reply.get('error') and reply['status']['enabled'], reply.get('error'))

        status, _, _ = api(controller, 'GET', '/api/v1/status')
        check('http_requires_login', status == 401, status)
        password = uuid.uuid4().hex
        reply = request(endpoint, {'action': 'setManagementPassword', 'password': password})
        if reply.get('error'):
            raise AssertionError(reply['error'])
        status, headers, _ = api(controller, 'POST', '/api/v1/auth/login', {'password': password})
        if status != 204 or 'set-cookie' not in headers:
            raise AssertionError(f'Management login failed (HTTP {status})')
        cookie = headers['set-cookie'].partition(';')[0]

        def authenticated_api(method, path, body=None, headers=None):
            return api(controller, method, path, body, {'Cookie': cookie, **(headers or {})})

        # Route the mixed inbound through a local VLESS hop to the echo service.
        client, response = http_connect(mixed, echo_port)
        sockets.append(client)
        client.sendall(b'through-chain')
        check('tcp_via_proxy_chain', b'200' in response and client.recv(13) == b'through-chain', response[:40])

        status, _, snapshot = authenticated_api('GET', '/api/v1/connections')
        check('http_connections_200', status == 200, status)
        active = snapshot['active']
        proxied = [item for item in active if (item.get('inbound') or {}).get('name') == 'local']
        direct = [item for item in active if (item.get('inbound') or {}).get('name') == 'relay']
        check('proxied_session_route_and_outbound',
              len(proxied) == 1 and proxied[0]['route'] == PROXY_ROUTE and proxied[0].get('outboundName') == 'hop',
              json.dumps(proxied, ensure_ascii=False)[:400])
        check('direct_session_route_and_outbound',
              len(direct) == 1 and direct[0]['route'] == DIRECT_ROUTE and direct[0].get('outboundName') == 'DIRECT',
              json.dumps(direct, ensure_ascii=False)[:400])
        outbounds = {item['name'] for item in snapshot['stats'].get('outbounds', [])}
        check('outbound_traffic_labels', {'hop', DIRECT_ROUTE} <= outbounds, sorted(outbounds))

        listed = subprocess.run([binary, 'connections', '--endpoint', endpoint, 'list'], capture_output=True, text=True, timeout=30)
        check('connections_list_daemon', listed.returncode == 0 and 'hop' in listed.stdout, listed.stderr)

        # The first close returns 204 and disconnects the client. Closing an ended connection returns 404.
        if proxied:
            target = proxied[0]['id']
            status, _, _ = authenticated_api('DELETE', f'/api/v1/connections/{target}')
            check('http_close_connection_204', status == 204, status)
            check('closed_connection_reaches_client', closed_by_peer(client))
            check('closed_connection_leaves_active_list', wait(lambda: all(
                item['id'] != target for item in authenticated_api('GET', '/api/v1/connections')[2]['active'])))
            status, _, body = authenticated_api('DELETE', f'/api/v1/connections/{target}')
            check('http_close_ended_connection_404', status == 404 and body.get('error') == CONNECTION_ENDED, (status, body))
        status, _, _ = authenticated_api('DELETE', '/api/v1/connections/999999')
        check('http_close_unknown_connection_404', status == 404, status)

        status, headers, saved = authenticated_api('GET', '/api/v1/config')
        check('http_get_config_with_etag', status == 200 and saved and headers.get('etag') == '"1"',
              (status, headers.get('etag')))
        updated = {**config, 'rules': ['INBOUND,relay,DIRECT', 'MATCH,REJECT']}
        status, _, _ = authenticated_api('PUT', '/api/v1/config', updated)
        check('http_put_without_revision_428', status == 428, status)
        status, _, _ = authenticated_api('PUT', '/api/v1/config', updated, {'If-Match': '"0"'})
        check('http_put_stale_revision_412', status == 412, status)
        status, _, body = authenticated_api('PUT', '/api/v1/config', updated, {'If-Match': '"1"'})
        check('http_put_config_applies', status == 200 and body['revision'] == 2, (status, body))
        rejected, response = http_connect(mixed, echo_port)
        sockets.append(rejected)
        check('new_flow_uses_updated_rules', b'403' in response, response[:40])
        status, _, body = authenticated_api('POST', '/api/v1/config/validate', {**config, 'rules': ['BOGUS,x']})
        check('http_validate_invalid_422', status == 422 and body.get('error'), (status, body))

        status, _, _ = authenticated_api('DELETE', '/api/v1/connections')
        check('http_close_all_204', status == 204, status)
        check('active_list_empty_after_close_all',
              wait(lambda: not authenticated_api('GET', '/api/v1/connections')[2]['active']))

        stopped = ctl(endpoint, 'stop')
        check('ctl_stop', stopped.returncode == 0 and not request(endpoint, {'action': 'status'})['status']['enabled'],
              stopped.stderr)
        shutdown = ctl(endpoint, 'shutdown')
        process.wait(timeout=10)
        check('ctl_shutdown', shutdown.returncode == 0 and process.returncode == 0, shutdown.stderr)
    finally:
        for sock in sockets:
            sock.close()
        if process.poll() is None:
            process.kill()
            process.wait()
        log.close()


def serve_checks(binary, directory, echo_port):
    """Verify foreground proxy connection management with cage connections."""
    port = available_port()
    config = directory / 'serve.json'
    config.write_text(json.dumps({
        'inbounds': [{'name': 'local', 'type': 'mixed', 'listen': f'127.0.0.1:{port}'}],
        'rules': ['MATCH,DIRECT'],
    }))
    log = open(directory / 'serve.log', 'w+b')
    serve = subprocess.Popen([binary, 'serve', '-c', str(config)], stdout=log, stderr=log)
    client = None

    def connect():
        try:
            return http_connect(port, echo_port)[0]
        except OSError:
            return None

    def listed():
        result = subprocess.run([binary, 'connections', 'list'], capture_output=True, text=True, timeout=30)
        return result if str(echo_port) in result.stdout else None

    try:
        client = wait(connect, 10)
        if not client:
            raise AssertionError('The foreground proxy did not become ready')
        client.sendall(b'serve')
        check('serve_tcp_direct', client.recv(5) == b'serve')
        check('serve_connections_list', wait(listed) is not None)
        closed = subprocess.run([binary, 'connections', 'close', '--all'], capture_output=True, text=True, timeout=30)
        check('serve_connections_close_all', closed.returncode == 0 and closed_by_peer(client), closed.stderr)
    finally:
        if client:
            client.close()
        serve.terminate()
        serve.wait(timeout=10)
        log.close()
    # Windows terminate forcibly stops the process and does not exercise graceful shutdown.
    if os.name != 'nt':
        check('serve_exits_on_sigterm', serve.returncode in (0, -15), serve.returncode)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--binary', required=True)
    args = parser.parse_args()
    binary = str(Path(args.binary).resolve())
    tcp, udps = echoes()
    try:
        with tempfile.TemporaryDirectory(prefix='cage-loopback-test-') as temporary:
            directory = Path(temporary)
            for checks in (daemon_checks, serve_checks):
                try:
                    checks(binary, directory, tcp.getsockname()[1])
                except Exception as error:
                    check(f'{checks.__name__}_completed', False, repr(error))
            failed = [name for name, ok in results.items() if not ok]
            if failed:
                for path in sorted(directory.glob('*.log')):
                    print(f'--- {path.name} ---\n{path.read_text(errors="replace")[-4000:]}')
    finally:
        tcp.close()
        for sock in udps:
            sock.close()
    print(json.dumps({'result': 'failed' if failed else 'passed', 'passed': len(results) - len(failed),
                      'failed': failed}, ensure_ascii=False))
    raise SystemExit(1 if failed else 0)


if __name__ == '__main__':
    main()
