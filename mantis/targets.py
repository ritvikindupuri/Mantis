"""Container image and running-container target detection (read-only Docker lookups)."""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path

from mantis.containers import get_docker_client
from mantis.models import TargetType

RUNTIME_PREFIX = "container:"
IMAGE_PREFIX = "image:"

# name[:tag][@sha256:...] with optional registry host and path components.
_IMAGE_RE = re.compile(
    r"^(?:(?P<registry>(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}(?::\d+)?|localhost(?::\d+)?|[a-zA-Z0-9-]+:\d+)/)?"
    r"(?P<path>[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*)"
    r"(?::(?P<tag>[\w][\w.-]{0,127}))?"
    r"(?:@(?P<digest>[A-Za-z][A-Za-z0-9]*:[A-Fa-f0-9]{32,}))?$"
)

_HOST_PORT_RE = re.compile(r"^(?P<host>\[[0-9a-fA-F:]+\]|[^/:]+):(?P<port>\d{1,5})(?:/.*)?$")


def runtime_container_name(target: str) -> str | None:
    t = target.strip()
    if t.lower().startswith(RUNTIME_PREFIX):
        name = t[len(RUNTIME_PREFIX):].strip()
        return name or None
    return None


def _looks_like_host_port(t: str) -> bool:
    """host:port forms such as 127.0.0.1:3009 or localhost:8080 are web targets."""
    m = _HOST_PORT_RE.match(t)
    if not m:
        return False
    host = m.group("host").strip("[]")
    if host.lower() == "localhost" or "." in host or ":" in host:
        return True
    return False


def image_reference(target: str) -> str | None:
    """Return the image reference if the target names a container image, else None."""
    t = target.strip()
    if t.lower().startswith(IMAGE_PREFIX) and not t.lower().startswith(RUNTIME_PREFIX):
        ref = t[len(IMAGE_PREFIX):].strip()
        return ref or None
    if not t or "://" in t or t.startswith(("git@", "/", "./", "../", "~")):
        return None
    if any(ch.isspace() for ch in t):
        return None
    if _looks_like_host_port(t):
        return None
    m = _IMAGE_RE.match(t)
    if not m:
        return None
    has_tag = m.group("tag") is not None
    has_digest = m.group("digest") is not None
    if has_tag or has_digest:
        return t
    # Untagged bare names count as images only when that image exists locally.
    if "." not in t and local_image_info(t) is not None:
        return t
    return None


def local_image_info(ref: str) -> dict | None:
    """Read-only lookup of a local image. Returns None when absent or Docker is unavailable."""
    try:
        client = get_docker_client()
    except Exception:
        return None
    try:
        image = client.images.get(ref)
        attrs = image.attrs or {}
        return {
            "id": attrs.get("Id", ""),
            "repo_digests": list(attrs.get("RepoDigests") or []),
            "repo_tags": list(attrs.get("RepoTags") or []),
            "size": int(attrs.get("Size") or 0),
            "os": attrs.get("Os", ""),
            "architecture": attrs.get("Architecture", ""),
            "created": attrs.get("Created", ""),
            "config": attrs.get("Config") or {},
        }
    except Exception:
        return None
    finally:
        try:
            client.close()
        except Exception:
            pass


def classify_container_target(target: str) -> TargetType | None:
    if runtime_container_name(target):
        return TargetType.CONTAINER_RUNTIME
    t = target.strip()
    if not t.lower().startswith(IMAGE_PREFIX):
        try:
            if Path(t).exists():
                return None
        except OSError:
            pass
    if image_reference(t):
        return TargetType.CONTAINER_IMAGE
    return None
