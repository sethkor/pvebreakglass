"""Loads bin/pvebreakglass (a script without .py) as the module `pvebreakglass`, and helpers the tests share."""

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
