"""Render the release-bound native Controller bootstrap asset."""
import shlex
from urllib.parse import quote


def controller_installer(version, asset, selected, template):
    """One platform-specific launcher for exact release bytes.

    Shell-quote all generated literals. The script is itself a release
    artifact covered by the candidate manifest and external checksums.
    It cannot prove publisher trust from its own embedded digest.
    """
    official = ("https://github.com/AChWorks/nodrix/releases/download/" +
                quote(version, safe="") + "/" + quote(asset, safe=""))
    values = {"version": version, "asset": asset, "official": official,
              "bytes": str(selected["bytes"]), "digest": selected["sha256"]}
    prelude = "".join(key + "=" + shlex.quote(value) + "\n"
                      for key, value in values.items())
    return "#!/bin/sh\n" + prelude + template
