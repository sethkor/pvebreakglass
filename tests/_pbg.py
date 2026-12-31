"""Loads bin/pvebreakglass (a script without .py) as the module `pvebreakglass`, and helpers the tests share."""

import base64
import importlib.machinery
import importlib.util
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
_loader = importlib.machinery.SourceFileLoader("pvebreakglass", str(ROOT / "bin" / "pvebreakglass"))
_spec = importlib.util.spec_from_loader("pvebreakglass", _loader)
pbg = importlib.util.module_from_spec(_spec)
sys.modules["pvebreakglass"] = pbg
_loader.exec_module(pbg)

# RFC 6238's SHA-1 test secret, "12345678901234567890", in base32
RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


def wire(*fields):
    """The bytes of an SSH public key: each field after its length."""
    return b"".join(len(f).to_bytes(4, "big") + f for f in fields)


def line(word, *fields):
    """A public key line, "<type> <base64>"."""
    return f"{word} {base64.b64encode(wire(word.encode(), *fields)).decode()}"


def rsa_line(bits, e=b"\x01\x00\x01"):
    return line("ssh-rsa", e, ((1 << (bits - 1)) | 1).to_bytes(bits // 8 + 1, "big"))


# P-384's own base point (NIST SP 800-186), uncompressed: a point known to be on the curve
POINT = b"\x04" + bytes.fromhex(
    "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7"
    "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f")
# A key of each type, made here in OpenSSH's layout (sshkey.c; for the hybrids ssh-mldsa-eddsa.c and ssh-mldsa-ecdsa.c
# of 10.7p2): the right shape, not real keys. test_signer checks the layout against ssh-keygen's own keys, for the types
# the machine's OpenSSH has, and real_openssh.py for both hybrids
KEYS = {
    "rsa": rsa_line(4096),
    "ecdsa-p384": line("ecdsa-sha2-nistp384", b"nistp384", POINT),
    "ed25519": line("ssh-ed25519", b"\x01" * 32),
    "mldsa44-ed25519": line("ssh-mldsa44-ed25519", b"\x01" * (1312 + 32)),
    "mldsa87-p384": line("ssh-mldsa87-p384", b"\x01" * 2592 + wire(POINT)),
}


def config(tmp, **kw):
    """A Config whose every path is under the directory tmp."""
    tmp = str(tmp)
    args = {"client_nets": (pbg.ipaddress.ip_network("192.0.2.0/24"), pbg.ipaddress.ip_network("2001:db8::/32")),
            "priv_dir": f"{tmp}/priv", "state_dir": f"{tmp}/state", "lock_file": f"{tmp}/sign.lock",
            "sshd_dir": f"{tmp}/ssh", "unit_dir": f"{tmp}/units"}
    args.update(kw)
    for d in ("priv_dir", "state_dir", "sshd_dir", "unit_dir"):
        pathlib.Path(args[d]).mkdir(parents=True, exist_ok=True)
    return pbg.Config(**args)
