"""Shared release label and same-generation update contract."""
import base64


def update_generation(root):
    generation = (root / "internal/deployment/update_generation.txt").read_text().strip()
    if not generation:
        raise ValueError("missing update generation")
    return generation


def release_flags(version, channel):
    # Encode the release tag as data, never another linker argument.
    if not version or channel not in ("stable", "preview"):
        raise ValueError("expected exact release tag and channel")
    encoded = base64.urlsafe_b64encode(version.encode()).decode()
    package = "github.com/AChWorks/nodrix/internal/deployment"
    return f"-ldflags=-X {package}.updateVersion64={encoded} -X {package}.updateChannel={channel}"
