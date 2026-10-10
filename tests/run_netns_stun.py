#!/usr/bin/env python3
"""Real UDP STUN across isolated Linux namespaces, nftables NAT and netem.

Uses a private user/mount/network namespace when not root. Exit 77 means an
unavailable prerequisite; setup and protocol failures otherwise fail the test.
Never changes the host's routing, firewall rules or traffic-control settings.
"""
import argparse
import contextlib
import os
import pathlib
import re
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid


def run(*args, input=None, check=True, timeout=10):
    return subprocess.run(args, input=input, text=True, capture_output=True,
                          timeout=timeout, check=check)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('client', type=pathlib.Path)
    parser.add_argument('server', type=pathlib.Path)
    parser.add_argument('--inside', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if sys.platform != 'linux':
        print('SKIP: Linux network namespaces required')
        return 77
    for tool in ('ip', 'nft', 'tc', 'sysctl'):
        if not shutil.which(tool):
            print(f'SKIP: missing {tool}')
            return 77
    client, server = args.client.resolve(), args.server.resolve()
    for binary in (client, server):
        if not binary.is_file() or not os.access(binary, os.X_OK):
            raise RuntimeError(f'missing executable: {binary}')
    if os.geteuid() != 0:
        for tool in ('unshare', 'mount', 'umount'):
            if not shutil.which(tool):
                print(f'SKIP: non-root namespace fixture requires {tool}')
                return 77
        child = run('unshare', '--user', '--map-root-user', '--mount', '--net', '--fork',
                    sys.executable, str(pathlib.Path(__file__).resolve()),
                    str(client), str(server), '--inside', check=False, timeout=35)
        print(child.stdout, end='')
        if child.returncode and any(s in child.stderr.lower() for s in
                                   ('operation not permitted', 'permission denied')):
            print('SKIP: unprivileged network namespace creation is prohibited')
            print(child.stderr, end='', file=sys.stderr)
            return 77
        print(child.stderr, end='', file=sys.stderr)
        return child.returncode

    mounts = contextlib.ExitStack()
    if args.inside:
        # User namespaces give networking capabilities but do not make the
        # host-owned /run/netns directory writable. Overlay it privately.
        directory = mounts.enter_context(tempfile.TemporaryDirectory(prefix='byoio-netns-'))
        try:
            run('mount', '--bind', directory, '/run/netns')
        except BaseException:
            mounts.close()
            raise
        mounts.callback(run, 'umount', '/run/netns', check=False)

    tag = uuid.uuid4().hex[:8]
    names = {role: f'byoio-{tag}-{role}' for role in ('client', 'router', 'server')}
    created, links = [], []
    process = None

    def ns(role, *command, **kwargs):
        return run('ip', 'netns', 'exec', names[role], *command, **kwargs)

    def connect(left, right, prefix):
        a, b = f'{prefix}a{tag}', f'{prefix}b{tag}'
        run('ip', 'link', 'add', a, 'type', 'veth', 'peer', 'name', b)
        links.extend((a, b))
        run('ip', 'link', 'set', a, 'netns', names[left])
        run('ip', 'link', 'set', b, 'netns', names[right])
        return a, b

    def configure(role, interface, address):
        ns(role, 'ip', 'addr', 'add', address, 'dev', interface)
        ns(role, 'ip', 'link', 'set', interface, 'up')

    def binding():
        result = ns('client', str(client), '198.18.0.2', '3478', '4')
        match = re.fullmatch(r'srflx = 198\.18\.0\.1:(\d+)\s*', result.stdout)
        if not match or not 40000 <= int(match.group(1)) <= 40100:
            raise RuntimeError(f'wrong translated endpoint: {result.stdout!r} {result.stderr!r}')
        return result.stdout.strip()

    try:
        for name in names.values():
            run('ip', 'netns', 'add', name)
            created.append(name)
        for role in names:
            ns(role, 'ip', 'link', 'set', 'lo', 'up')
        cli, lan = connect('client', 'router', 'l')
        wan, srv = connect('router', 'server', 'w')
        configure('client', cli, '10.77.0.2/24')
        configure('router', lan, '10.77.0.1/24')
        configure('router', wan, '198.18.0.1/24')
        configure('server', srv, '198.18.0.2/24')
        ns('client', 'ip', 'route', 'add', 'default', 'via', '10.77.0.1')
        ns('server', 'ip', 'route', 'add', 'default', 'via', '198.18.0.1')
        ns('router', 'sysctl', '-qw', 'net.ipv4.ip_forward=1')
        # Restrict translated ports to a small range. A single fixed port would
        # collide with the previous client's still-live conntrack binding.
        # This is not a cone/symmetric
        # NAT conformance fixture: it tests a specific SNAT/conntrack ruleset.
        ns('router', 'nft', '-f', '-', input=f'''
table ip byoio_nat {{
    chain postrouting {{
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr 10.77.0.0/24 oifname "{wan}" meta l4proto udp counter snat to 198.18.0.1:40000-40100
    }}
}}
table inet byoio_filter {{
    chain forward {{
        type filter hook forward priority filter; policy drop;
        ct state established,related counter accept
        iifname "{lan}" oifname "{wan}" counter accept
    }}
}}
''')
        process = subprocess.Popen(['ip', 'netns', 'exec', names['server'],
                                    str(server), '3478', '4'], text=True,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            if not selector.select(3):
                raise RuntimeError('STUN server startup timed out')
            line = process.stdout.readline()
            if not line.startswith('listening on '):
                raise RuntimeError(f'STUN server startup failed: {line!r}')
        print('SNAT Binding:', binding())
        ns('router', 'tc', 'qdisc', 'add', 'dev', lan, 'root', 'netem', 'delay', '100ms')
        started = time.monotonic()
        print('Delayed reply Binding:', binding())
        if time.monotonic() - started < 0.08:
            raise RuntimeError('configured reply delay was not observed')
        ns('router', 'tc', 'qdisc', 'del', 'dev', lan, 'root')
        # Drop all replies: bounded failure must cancel the client's async I/O.
        ns('router', 'tc', 'qdisc', 'add', 'dev', lan, 'root', 'netem', 'loss', '100%')
        failure = ns('client', str(client), '198.18.0.2', '3478', '4', check=False)
        if failure.returncode != 1 or 'operation deadline exceeded' not in failure.stderr:
            raise RuntimeError(f'unexpected loss result: {failure.returncode} {failure.stderr!r}')
        print('100% reply loss: application deadline correctly reported')
        ns('router', 'tc', 'qdisc', 'del', 'dev', lan, 'root')
        print('Recovery Binding:', binding())
        process.send_signal(signal.SIGTERM)
        output, _ = process.communicate(timeout=3)
        if process.returncode != 0:
            raise RuntimeError(f'STUN server shutdown failed: {output}')
        print('PASS: real NAT, delayed replies, complete loss, recovery and graceful shutdown')
        return 0
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate(timeout=3)
        for name in reversed(created):
            run('ip', 'netns', 'del', name, check=False)
        # Only needed if setup failed between veth creation and namespace moves.
        for link in links:
            run('ip', 'link', 'del', link, check=False)
        mounts.close()


if __name__ == '__main__':
    def interrupted(_signum, _frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, interrupted)
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print('Interrupted', file=sys.stderr)
        sys.exit(1)
    except (RuntimeError, subprocess.SubprocessError, OSError) as error:
        print(f'FAIL: {error}', file=sys.stderr)
        if isinstance(error, subprocess.CalledProcessError):
            print(error.stderr, file=sys.stderr)
        sys.exit(1)
