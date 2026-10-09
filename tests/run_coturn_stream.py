#!/usr/bin/env python3
"""Run a private loopback coturn fixture, with a temporary TLS identity.

Exit 77 only if required executables are missing. Startup/protocol failures fail.
"""
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import time


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def main():
    binary, mode = sys.argv[1:]
    turnserver = shutil.which("turnserver")
    openssl = shutil.which("openssl")
    if not turnserver or not openssl:
        print("SKIP: coturn stream test requires turnserver and openssl on PATH")
        return 77
    with tempfile.TemporaryDirectory(prefix="byoio-coturn-") as directory:
        root = pathlib.Path(directory)
        certificate, key = root / "cert.pem", root / "key.pem"
        subprocess.run([
            openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=turn.test", "-addext", "subjectAltName=DNS:turn.test",
            "-keyout", str(key), "-out", str(certificate),
        ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=15)
        tcp_port, tls_port = free_port(), free_port()
        while tls_port == tcp_port:
            tls_port = free_port()
        config = root / "turnserver.conf"
        config.write_text("\n".join([
            "listening-ip=127.0.0.1", "relay-ip=127.0.0.1",
            f"listening-port={tcp_port}", f"tls-listening-port={tls_port}",
            "realm=example.org", "lt-cred-mech", "user=alice:secret",
            "allow-loopback-peers", "no-cli", "no-dtls", "no-tlsv1", "no-tlsv1_1",
            "no-udp", "relay-threads=1", "no-tcp-relay",
            "no-tcp" if mode == "tls" else "no-tls",
            f"cert={certificate}", f"pkey={key}", f"pidfile={root / 'pid'}",
            "log-file=stdout", "simple-log", "verbose", f"userdb={root / 'users.sqlite'}",
        ]) + "\n")
        log = root / "server.log"
        process = None
        try:
            with log.open("w") as output:
                process = subprocess.Popen([turnserver, "-c", str(config)], stdout=output,
                                           stderr=subprocess.STDOUT)
                port = tls_port if mode == "tls" else tcp_port
                until = time.monotonic() + 10
                ready = False
                while time.monotonic() < until and process.poll() is None:
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                            ready = True
                            break
                    except OSError:
                        time.sleep(0.05)
                if not ready:
                    raise RuntimeError("coturn did not open its listener")
                result = subprocess.run([binary, "--coturn", str(port), mode, str(certificate)],
                                        timeout=35)
                if result.returncode:
                    raise RuntimeError(f"coturn {mode} interoperability failed ({result.returncode})")
                return 0
        except (RuntimeError, subprocess.TimeoutExpired) as error:
            print(error, file=sys.stderr)
            if log.exists():
                print("\n".join(log.read_text(errors="replace").splitlines()[-35:]), file=sys.stderr)
            return 1
        finally:
            if process is not None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


if __name__ == "__main__":
    sys.exit(main())
