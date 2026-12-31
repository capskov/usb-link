"""OpenSSL-backed PKI helper for private team CA, server certs, and revocable client certs.

Uses standard system `openssl` CLI (ECDSA P-256 + SHA-256, X.509 v3) — zero custom crypto.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import shutil
import ssl
import subprocess
import tempfile
from pathlib import Path
from typing import Iterable, Tuple

from cap_usbip.policy import PolicyError, validate_slug


class PkiError(RuntimeError):
    """Raised when OpenSSL certificate generation or validation fails."""


def _find_openssl() -> str:
    exe = shutil.which("openssl")
    if not exe:
        raise PkiError("openssl binary not found in PATH")
    return exe


def _run_openssl(args: list[str]) -> str:
    exe = _find_openssl()
    proc = subprocess.run(
        [exe, *args],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise PkiError(f"openssl {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout


def cert_fingerprint_sha256(cert_pem: str) -> str:
    """Compute lowercase hex SHA-256 fingerprint of a PEM X.509 certificate."""
    der = ssl.PEM_cert_to_DER_cert(cert_pem)
    return hashlib.sha256(der).hexdigest()


def cert_fingerprint_from_file(cert_path: Path) -> str:
    return cert_fingerprint_sha256(cert_path.read_text(encoding="utf-8"))


def _chmod_private(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _build_san_entries(hosts: Iterable[str]) -> str:
    entries: list[str] = []
    for raw in hosts:
        h = raw.strip()
        if not h:
            continue
        try:
            ipaddress.ip_address(h)
            entries.append(f"IP:{h}")
        except ValueError:
            entries.append(f"DNS:{h}")
    if not entries:
        entries = ["DNS:localhost", "IP:127.0.0.1"]
    return ",".join(dict.fromkeys(entries))


def init_ca(pki_dir: Path, common_name: str = "CAP-Secure-USBIP Team CA", days: int = 3650) -> Tuple[Path, Path]:
    """Generate a private ECDSA P-256 CA key and self-signed X.509 v3 root cert."""
    pki_dir.mkdir(parents=True, exist_ok=True)
    ca_key = pki_dir / "ca.key"
    ca_cert = pki_dir / "ca.crt"

    with tempfile.NamedTemporaryFile("w", suffix=".cnf", delete=False, encoding="utf-8") as cfg:
        cfg.write(
            "[req]\n"
            "distinguished_name = dn\n"
            "x509_extensions = v3_ca\n"
            "prompt = no\n"
            "[dn]\n"
            f"CN = {common_name}\n"
            "[v3_ca]\n"
            "basicConstraints = critical,CA:TRUE,pathlen:0\n"
            "keyUsage = critical,keyCertSign,cRLSign\n"
            "subjectKeyIdentifier = hash\n"
        )
        cfg_path = Path(cfg.name)

    try:
        _run_openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(ca_key)])
        _chmod_private(ca_key)
        _run_openssl(
            [
                "req",
                "-new",
                "-x509",
                "-sha256",
                "-days",
                str(days),
                "-key",
                str(ca_key),
                "-out",
                str(ca_cert),
                "-config",
                str(cfg_path),
            ]
        )
    finally:
        cfg_path.unlink(missing_ok=True)

    return ca_cert, ca_key


def issue_server_cert(
    pki_dir: Path,
    san_hosts: Iterable[str],
    common_name: str = "cap-usbip-gateway",
    days: int = 825,
) -> Tuple[Path, Path]:
    """Issue a server TLS certificate signed by the team CA."""
    ca_cert = pki_dir / "ca.crt"
    ca_key = pki_dir / "ca.key"
    if not ca_cert.exists() or not ca_key.exists():
        raise PkiError("Team CA not initialized in pki_dir")

    srv_key = pki_dir / "server.key"
    srv_cert = pki_dir / "server.crt"
    san_value = _build_san_entries(san_hosts)

    with (
        tempfile.NamedTemporaryFile("w", suffix=".csr", delete=False, encoding="utf-8") as csr_f,
        tempfile.NamedTemporaryFile("w", suffix=".ext", delete=False, encoding="utf-8") as ext_f,
    ):
        csr_path = Path(csr_f.name)
        ext_path = Path(ext_f.name)
        ext_f.write(
            "basicConstraints = critical,CA:FALSE\n"
            "keyUsage = critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage = serverAuth\n"
            f"subjectAltName = {san_value}\n"
        )

    try:
        _run_openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(srv_key)])
        _chmod_private(srv_key)
        _run_openssl(
            [
                "req",
                "-new",
                "-sha256",
                "-key",
                str(srv_key),
                "-subj",
                f"/CN={common_name}",
                "-out",
                str(csr_path),
            ]
        )
        _run_openssl(
            [
                "x509",
                "-req",
                "-sha256",
                "-in",
                str(csr_path),
                "-CA",
                str(ca_cert),
                "-CAkey",
                str(ca_key),
                "-CAcreateserial",
                "-out",
                str(srv_cert),
                "-days",
                str(days),
                "-extfile",
                str(ext_path),
            ]
        )
    finally:
        csr_path.unlink(missing_ok=True)
        ext_path.unlink(missing_ok=True)

    return srv_cert, srv_key


def issue_client_cert(
    pki_dir: Path,
    client_id: str,
    days: int = 365,
) -> Tuple[Path, Path, str]:
    """Issue a per-colleague mTLS client cert and return (cert_path, key_path, sha256_fp)."""
    validate_slug(client_id, "client_id")
    ca_cert = pki_dir / "ca.crt"
    ca_key = pki_dir / "ca.key"
    if not ca_cert.exists() or not ca_key.exists():
        raise PkiError("Team CA not initialized in pki_dir")

    clients_dir = pki_dir / "clients"
    clients_dir.mkdir(parents=True, exist_ok=True)
    cli_key = clients_dir / f"{client_id}.key"
    cli_cert = clients_dir / f"{client_id}.crt"

    with (
        tempfile.NamedTemporaryFile("w", suffix=".csr", delete=False, encoding="utf-8") as csr_f,
        tempfile.NamedTemporaryFile("w", suffix=".ext", delete=False, encoding="utf-8") as ext_f,
    ):
        csr_path = Path(csr_f.name)
        ext_path = Path(ext_f.name)
        ext_f.write(
            "basicConstraints = critical,CA:FALSE\n"
            "keyUsage = critical,digitalSignature\n"
            "extendedKeyUsage = clientAuth\n"
        )

    try:
        _run_openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(cli_key)])
        _chmod_private(cli_key)
        _run_openssl(
            [
                "req",
                "-new",
                "-sha256",
                "-key",
                str(cli_key),
                "-subj",
                f"/CN={client_id}",
                "-out",
                str(csr_path),
            ]
        )
        _run_openssl(
            [
                "x509",
                "-req",
                "-sha256",
                "-in",
                str(csr_path),
                "-CA",
                str(ca_cert),
                "-CAkey",
                str(ca_key),
                "-CAcreateserial",
                "-out",
                str(cli_cert),
                "-days",
                str(days),
                "-extfile",
                str(ext_path),
            ]
        )
    finally:
        csr_path.unlink(missing_ok=True)
        ext_path.unlink(missing_ok=True)

    fp = cert_fingerprint_from_file(cli_cert)
    return cli_cert, cli_key, fp


def write_enrollment_bundle(
    output_path: Path,
    *,
    client_id: str,
    display_name: str,
    server_host: str,
    server_port: int,
    server_sni: str,
    ca_cert_path: Path,
    client_cert_path: Path,
    client_key_path: Path,
    computer_name: Optional[str] = None,
) -> Path:
    """Write a single self-contained enrollment JSON bundle for one-step colleague import."""
    if not server_host or not (1 <= server_port <= 65535):
        raise PolicyError("Invalid server_host or server_port in enrollment bundle")
    bundle = {
        "schema_version": 1,
        "client_id": client_id,
        "display_name": display_name,
        "computer_name": computer_name,
        "server_host": server_host,
        "server_port": int(server_port),
        "server_sni": server_sni or server_host,
        "ca_cert_pem": ca_cert_path.read_text(encoding="utf-8"),
        "client_cert_pem": client_cert_path.read_text(encoding="utf-8"),
        "client_key_pem": client_key_path.read_text(encoding="utf-8"),
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    _chmod_private(output_path)
    return output_path
