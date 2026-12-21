"""Four real FPM workers. Measure FastCGI response completion separately from PHP script occupancy."""

import asyncio
import base64
import collections
import json
import math
import os
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import zlib

RECEIVER, PHP, FPM, APCU, AUTOLOAD = sys.argv[1:]
HERE = Path(__file__).resolve().parent
WORKERS = 4
N = 128
MARKER = 'private-test-marker'


def length(n):
    return bytes([n]) if n < 128 else struct.pack('!I', n | 0x80000000)


def record(kind, data):
    return struct.pack('!BBHHBB', 1, kind, 1, len(data), 0, 0) + data


def request(mode):
    params = dict(SCRIPT_FILENAME=str(HERE / 'request.php'), SCRIPT_NAME='/index.php', SERVER_PROTOCOL='HTTP/1.1',
                  REQUEST_METHOD='GET', REQUEST_URI=f'/orders/42?sku={MARKER}&quantity=2', REMOTE_ADDR='192.0.2.1',
                  HTTP_HOST='shop.example', HTTP_USER_AGENT='bench', HTTP_ACCEPT='text/html', BENCH_MODE=mode)
    wire = b''.join(length(len(k)) + length(len(v)) + k.encode() + v.encode() for k, v in params.items())
    return record(1, struct.pack('!HB5x', 1, 0)) + record(4, wire) + record(4, b'') + record(5, b'')


async def visit(path, wire):
    start = time.perf_counter_ns()
    reader, writer = await asyncio.open_unix_connection(path)
    try:
        writer.write(wire)
        output = b''
        while True:
            _, kind, _, size, padding, _ = struct.unpack('!BBHHBB', await reader.readexactly(8))
            chunk = await reader.readexactly(size + padding)
            if kind == 3:
                break
            if kind == 7 and size:
                raise RuntimeError('FPM stderr; see local FPM error log')
            if kind == 6:
                output += chunk[:size]
        ms = (time.perf_counter_ns() - start) / 1e6
        assert output.partition(b'\r\n\r\n')[2] == b'order accepted\n' and b'Status:' not in output
        return ms
    finally:
        writer.close()


class Relay:
    """Local verified TLS front end for the Rust receiver. Delay injection is per HTTP exchange, not per packet."""
    def __init__(self, root):
        self.root = root
        self.delay = 0
        self.registrations = self.posts = 0
        self.errors = 0

    async def open(self):
        root = self.root
        cert = root / 'cert.pem'
        key = root / 'tls.key'
        subprocess.run(['openssl', 'req', '-new', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
                        '-nodes', '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1',
                        '-keyout', key, '-out', cert], check=True, stderr=subprocess.DEVNULL)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        server = await asyncio.start_server(self.handle, '127.0.0.1', 0, ssl=context)
        # Redirect only the ephemeral receiver's endpoint, retaining its disposable enrollment credential.
        text = (root / 'receiver.key').read_bytes().removeprefix(b'emberkey1_')
        wire = base64.urlsafe_b64decode(text + b'===')[:-4]
        assert wire[0] == 10 and wire[1] < 128 and wire[2:].startswith(b'http://127.0.0.1:')
        self.upstream = int(wire[2:2 + wire[1]].rsplit(b':', 1)[1])
        url = f'https://127.0.0.1:{server.sockets[0].getsockname()[1]}'.encode()
        wire = bytes([10, len(url)]) + url + wire[2 + wire[1]:]
        encoded = base64.urlsafe_b64encode(wire + struct.pack('!I', zlib.crc32(wire))).rstrip(b'=')
        with (root / 'service.key').open('xb') as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(b'emberkey1_' + encoded)
        return server

    async def handle(self, reader, writer):
        try:
            headers = (await reader.readuntil(b'\r\n\r\n')).split(b'\r\n')[:-2]
            size = next(int(h.split(b':')[1]) for h in headers if h.lower().startswith(b'content-length:'))
            payload = await reader.readexactly(size)
            if headers[0].startswith(b'POST /v1/instances '):
                self.registrations += 1
            else:
                assert headers[0].startswith(b'POST /v1/capture ')
                self.posts += 1
            if self.delay is None:
                # Simulate a platform accepting TLS and the request, but never responding.
                await reader.read()
                return
            if self.delay:
                await asyncio.sleep(self.delay / 1000)
            upstream, tx = await asyncio.open_connection('127.0.0.1', self.upstream)
            try:
                tx.write(b'\r\n'.join(h for h in headers if not h.lower().startswith(b'connection:'))
                         + b'\r\nConnection: close\r\n\r\n' + payload)
                writer.write(await upstream.read())
                await writer.drain()
            finally:
                tx.close()
        except Exception:
            self.errors += 1
        finally:
            writer.close()


def pc(values, percentile):
    return round(sorted(values)[math.ceil(len(values) * percentile / 100) - 1], 3)


async def measure(root, done, relay, mode, label, count=N, clients=8):
    wire = request(mode)
    replies, workers = [], []
    results = collections.Counter()
    ids = iter(range(count))
    loop = asyncio.get_running_loop()
    idle = asyncio.Event()

    async def client():
        for _ in ids:
            replies.append(await visit(root / 'fpm.sock', wire))
            if clients == 1:  # no overlap with the previous request's post-response work
                await idle.wait()
                idle.clear()

    async def completions():
        for _ in range(count):
            code, ms = (await loop.sock_recv(done, 100)).decode().split()
            workers.append(float(ms))
            results[code] += 1
            idle.set()

    posts, enrollments = relay.posts, relay.registrations
    start = time.perf_counter()
    await asyncio.wait_for(asyncio.gather(completions(), *(client() for _ in range(clients))), 8)
    seconds = time.perf_counter() - start
    print(f'{label:20s} n={count:3d} c={clients} response_ms={pc(replies, 50)}/{pc(replies, 95)}/{pc(replies, 100)} '
          f'worker_ms={pc(workers, 50)}/{pc(workers, 95)}/{pc(workers, 100)} rps={count / seconds:.0f} '
          f'register={relay.registrations - enrollments} post={relay.posts - posts} {dict(results)}', flush=True)
    assert not relay.errors, 'relay failure'
    return results


async def run(root, done, relay):
    cli = [PHP, '-d', f'curl.cainfo={root}/cert.pem', '-d', 'ffi.enable=0', '-d', 'zend.exception_ignore_args=1',
           HERE / 'request.php']
    env = dict(os.environ, BENCH_DIR=str(root), PURE_AUTOLOAD=AUTOLOAD)
    subprocess.run(cli + ['prepare'], check=True, env=env)
    config = root / 'fpm.conf'
    config.write_text(f'''[global]
daemonize = no
error_log = /dev/stderr
[php]
listen = {root}/fpm.sock
pm = static
pm.max_children = {WORKERS}
catch_workers_output = yes
env[BENCH_DIR] = {root}
''' + (f'env[PURE_AUTOLOAD] = {AUTOLOAD}\n' if AUTOLOAD else ''))
    args = [FPM, '-y', config, '-d', f'curl.cainfo={root}/cert.pem', '-d', 'ffi.enable=0',
            '-d', 'zend.exception_ignore_args=1', '-d', 'opcache.enable=1', '-d', 'opcache.jit=disable',
            '-d', 'display_errors=0', '-d', 'log_errors=1', '-d', 'apc.use_request_time=0']
    if APCU:
        args += ['-d', f'extension={APCU}']
    print(subprocess.check_output([FPM, '-v'], text=True).splitlines()[0], 'workers=', WORKERS, 'p50/p95/max')
    fpm = await asyncio.create_subprocess_exec(*args)
    try:
        await ready(root / 'fpm.sock', fpm)

        async def sample(mode, label, count=N, clients=8):
            return await measure(root, done, relay, mode, label, count, clients)

        async def scheduled(label):
            queued = await sample('queue', label)
            # Even before capacity, eight probes may miss a free slot. Count losses, never retry them.
            n = queued['queued']
            assert n > 0 and n + queued['drop'] == N
            proc = await asyncio.create_subprocess_exec(*cli, 'drain', env=env, stdout=asyncio.subprocess.PIPE)
            out, _ = await proc.communicate()
            result = json.loads(out)
            print('scheduled drain', result, flush=True)
            assert proc.returncode == 0 and result['accepted'] == n and result['dropped'] == 0
            return n

        await sample('off', 'warmup', 12, 4)
        assert (await sample('direct', 'cold registration', 1, 1))['ack'] == 1
        assert (await sample('direct', 'cache across pool', 12, 4))['ack'] == 12
        assert (await sample('off', 'off'))['off'] == N
        queued = await scheduled('scheduled')
        assert (await sample('direct', 'direct local TLS'))['ack'] == N
        relay.delay = 20
        assert (await sample('direct', 'direct +20ms c1', 24, 1))['ack'] == 24
        assert (await sample('direct', 'direct +20ms c8'))['ack'] == N
        queued += await scheduled('scheduled +20ms')
        relay.delay = None
        posts = relay.posts
        stalled = await sample('direct', 'stalled endpoint')
        assert stalled['transport'] == WORKERS and stalled['backoff'] == N - WORKERS and relay.posts == posts + WORKERS
        assert (await sample('direct', 'breaker open'))['backoff'] == N
        relay.delay = 0
        await asyncio.sleep(1.05)  # let the measured one-second circuit breaker expire
        assert (await sample('direct', 'recovery probe', 1, 1))['ack'] == 1
        assert relay.registrations == 3, 'expected one shared direct registration and two independent drains'
        await asyncio.sleep(0.05)  # receiver flushes verified counters every 20 ms
        counts = collections.Counter((root / 'results').read_text().splitlines())
        assert counts['event direct http'] == 1 + 12 + N + 24 + N + 1 and counts['event scheduled http'] == queued
        print('Rust receiver verified all acknowledged HTTP events; one direct registration across four workers.')
    finally:
        if fpm.returncode is None:
            fpm.terminate()
        await fpm.wait()


async def ready(path, process):
    async with asyncio.timeout(5):
        while not path.exists():
            if process.returncode is not None:
                raise RuntimeError('benchmark process did not start')
            await asyncio.sleep(0.01)


async def main():
    # Keep socket paths below the Unix limit even in a deeply nested checkout.
    with tempfile.TemporaryDirectory(prefix='fpm-') as name, socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as done:
        root = Path(name)
        done.bind(str(root / 'done'))
        done.setblocking(False)
        (root / 'queue').mkdir(mode=0o700)
        receiver = await asyncio.create_subprocess_exec(RECEIVER, root / 'receiver.key', root / 'results', MARKER)
        try:
            await ready(root / 'receiver.key', receiver)
            relay = Relay(root)
            async with await relay.open():
                await run(root, done, relay)
            assert receiver.returncode is None
        finally:
            if receiver.returncode is None:
                receiver.terminate()
            await receiver.wait()


if __name__ == '__main__':
    asyncio.run(main())
