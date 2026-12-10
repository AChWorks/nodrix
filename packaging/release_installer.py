"""Render release-bound native local setup launchers."""
import shlex
from urllib.parse import quote


SETUP_ROLES = ("controller", "agent")


def installer_assets(os_name, arch):
    return {role: f"install-{role}-{os_name}-{arch}.sh"
            for role in SETUP_ROLES} if os_name == "linux" else {}


def release_installer(role, version, asset, selected, template):
    """One platform-specific launcher for exact release bytes.

    Shell-quote all generated literals. The script is itself a release
    artifact covered by the candidate manifest and external checksums.
    It cannot prove publisher trust from its own embedded digest.
    """
    if role not in SETUP_ROLES:
        raise ValueError("unknown local setup role")
    official = ("https://github.com/AChWorks/nodrix/releases/download/" +
                quote(version, safe="") + "/" + quote(asset, safe=""))
    values = {"role": role, "role_label": role.capitalize(),
              "example": ("-ip SERVER_IP" if role == "controller" else
                          "-config /absolute/prepared/agent.json"),
              "version": version, "asset": asset, "official": official,
              "bytes": str(selected["bytes"]), "digest": selected["sha256"]}
    prelude = "".join(key + "=" + shlex.quote(value) + "\n"
                      for key, value in values.items())
    return "#!/bin/sh\n" + prelude + template
