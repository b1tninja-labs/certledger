"""Which URL to ask for a log's accepted roots.

RFC 6962 §4.7 is `GET <log>/ct/v1/get-roots`. RFC 9162 §5.7 is `GET <base>/ct/v2/get-anchors`.
The list those endpoints return is not a chain stored with an entry, and it is not signed.
Choosing the URL does not authenticate the answer.
"""

from __future__ import annotations

from collections.abc import Mapping

__all__ = ["anchor_targets"]


def anchor_targets(log: Mapping[str, object]) -> tuple[tuple[str, str], ...]:
    """`(endpoint, url)` pairs for one log-list entry.

    An RFC 6962 log is asked at its `url`. A tiled log is asked at its submission URL,
    which is the CT API, and get-anchors is also asked at the monitoring URL when that
    host is different. A repeated URL is asked once.
    """
    kind = str(log.get("kind") or "")
    url = _base(log.get("url"))
    submission = _base(log.get("submission_url")) or url
    monitoring = _base(log.get("monitoring_url"))
    if kind == "rfc6962":
        bases = (url,)
        monitor = ""
    else:
        bases = (submission,)
        monitor = monitoring if monitoring and monitoring != submission else ""
    seen: set[str] = set()
    found: list[tuple[str, str]] = []
    for base in bases:
        if not base:
            continue
        for endpoint, path in (
            ("get-roots", "/ct/v1/get-roots"),
            ("get-anchors", "/ct/v2/get-anchors"),
        ):
            target = base + path
            if target not in seen:
                seen.add(target)
                found.append((endpoint, target))
    if monitor:
        target = monitor + "/ct/v2/get-anchors"
        if target not in seen:
            found.append(("get-anchors", target))
    return tuple(found)


def _base(value: object) -> str:
    if not isinstance(value, str):
        return ""
    return value.strip().rstrip("/")
