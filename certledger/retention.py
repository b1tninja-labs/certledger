"""Local retention policy for the stored harvest (`cl.retention-admin`).

The document is `certledger.retention/1`. It says which certificates the local
store keeps as bytes, which it keeps for a number of days, which it samples,
and which it keeps only as a lookup pointer. A pointer is enough to fetch the
entry again from the log that stored it. The file name and the upstream server
are functions of the log and the leaf index, so the policy does not name them.

`decide` picks the strongest matching rule. `body` outranks `days`, `days`
outranks `sample`, and `sample` outranks `index`. A watchlist row set to
`index` does not weaken a class set to `body`. Saving the file does not delete
stored bytes, and nothing here claims a certificate is missing from a log.

The starting domain list is package and distribution names. The admin page
edits it. A domain matches the subject common name. It also matches a subject
alternative name when `include_sans` is true, which is how a new policy starts.
`anyExtendedKeyUsage` is a purpose of its own.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from .errors import CertLedgerError
from .hostevidence import normalise_host
from .keyuse import canonical_eku
from .queryschema import forbidden_strings

SCHEMA = "certledger.retention/1"
DECISION_SCHEMA = "certledger.retention-decision/1"

CLASSES = (
    "subordinate-ca",
    "self-issued-ca",
    "code-signing",
    "precert-signing",
    "other",
)
KEEPS = ("body", "days", "sample", "index")
CLASS_LABELS = {
    "subordinate-ca": "Subordinate CA",
    "self-issued-ca": "Self-issued CA",
    "code-signing": "Code signing",
    "precert-signing": "Precertificate signing",
    "other": "Everything else",
}
KEEP_LABELS = {
    "body": "Keep the certificate",
    "days": "Keep for a number of days",
    "sample": "Keep a sample",
    "index": "Lookup pointer only",
}
KNOWN_PURPOSES = (
    "serverAuth",
    "clientAuth",
    "codeSigning",
    "emailProtection",
    "timeStamping",
    "OCSPSigning",
    "anyExtendedKeyUsage",
)
LIMITS = (
    "local store only",
    "saving does not delete stored bytes",
    "single path",
)

# Package indexes, distribution hosts, and the signing services that publish
# them. The page can add or drop a name; this is only the file a new store starts with.
DEFAULT_DOMAINS = (
    "pypi.org",
    "files.pythonhosted.org",
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "repo.maven.apache.org",
    "repo1.maven.org",
    "rubygems.org",
    "index.rubygems.org",
    "crates.io",
    "static.crates.io",
    "index.crates.io",
    "proxy.golang.org",
    "sum.golang.org",
    "packagist.org",
    "repo.packagist.org",
    "nuget.org",
    "api.nuget.org",
    "deb.debian.org",
    "security.debian.org",
    "archive.ubuntu.com",
    "security.ubuntu.com",
    "dl.fedoraproject.org",
    "packages.microsoft.com",
    "download.docker.com",
    "registry.hub.docker.com",
    "ghcr.io",
    "quay.io",
    "gcr.io",
    "archive.apache.org",
    "downloads.apache.org",
    "ftp.gnu.org",
    "registry.k8s.io",
    "github.com",
    "gitlab.com",
    "bitbucket.org",
    "objects.githubusercontent.com",
    "sigstore.dev",
    "rekor.sigstore.dev",
    "fulcio.sigstore.dev",
)
DEFAULT_EKUS = (
    ("timeStamping", "body"),
    ("OCSPSigning", "body"),
)

_KEEP_RANK = {"body": 3, "days": 2, "sample": 1, "index": 0}
_SOURCE_RANK = {"domain": 0, "eku": 1, "class": 2}
_RULE_KEYS = frozenset({"keep", "keep_days", "sample_percent"})
_HEX = frozenset("0123456789abcdefABCDEF")
_NUMBER = re.compile(r"[1-9][0-9]*")
_ROW = re.compile(r"(eku|domain)\.(\d+)\.(purpose|name|keep|keep_days|sample_percent)\Z")
MAX_DAYS = 36500
MAX_DOMAINS = 500
MAX_EKUS = 64
BLANK_DOMAINS = 5
BLANK_EKUS = 2
MAX_BODY = 256 * 1024

__all__ = [
    "BLANK_DOMAINS",
    "BLANK_EKUS",
    "CLASSES",
    "CLASS_LABELS",
    "DECISION_SCHEMA",
    "DEFAULT_DOMAINS",
    "KEEPS",
    "KEEP_LABELS",
    "KNOWN_PURPOSES",
    "LIMITS",
    "MAX_BODY",
    "SCHEMA",
    "RetentionRejected",
    "canonical_domain",
    "decide",
    "decision_from_fields",
    "default_policy",
    "domain_matches",
    "form_rows",
    "form_to_policy",
    "load_policy",
    "origin_errors",
    "parse_form",
    "parse_policy",
    "policy_from_body",
    "refused",
    "save_policy",
]


class RetentionRejected(CertLedgerError):
    """The posted policy was refused. `draft` is what the page shows again."""

    def __init__(self, errors: list[str], draft: dict[str, Any] | None = None) -> None:
        super().__init__(errors[0] if errors else "rejected")
        self.errors = errors
        self.draft = draft


def default_policy() -> dict[str, Any]:
    """The policy a store starts with, before anyone saves the admin page."""
    policy, errors = parse_policy(
        {
            "schema": SCHEMA,
            "classes": {
                class_id: _rule("index" if class_id == "other" else "body") for class_id in CLASSES
            },
            "ekus": [_row("purpose", purpose, keep) for purpose, keep in DEFAULT_EKUS],
            "domains": [_row("name", name, "body") for name in DEFAULT_DOMAINS],
            "include_sans": True,
            "limits": list(LIMITS),
            "may_claim_absent": False,
        }
    )
    if policy is None:
        detail = errors[0] if errors else "the starting retention policy does not parse"
        raise CertLedgerError(detail)
    return policy


def parse_policy(document: object) -> tuple[dict[str, Any] | None, list[str]]:
    """A canonical policy, or the reasons `document` is not one."""
    errors: list[str] = []
    if not isinstance(document, Mapping):
        return None, ["a policy is an object"]
    if document.get("schema") != SCHEMA:
        errors.append("schema is certledger.retention/1")
    if document.get("may_claim_absent") is not False:
        errors.append("the flag stays false")
    if list(document.get("limits") or ()) != list(LIMITS):
        errors.append("limits are the three local-store lines")
    classes = document.get("classes")
    parsed_classes: dict[str, dict[str, Any]] = {}
    if not isinstance(classes, Mapping) or set(classes) != set(CLASSES):
        errors.append(
            "classes are subordinate-ca, self-issued-ca, code-signing, precert-signing and other"
        )
    else:
        for class_id in CLASSES:
            rule, row_errors = _parse_rule(classes[class_id], CLASS_LABELS[class_id])
            errors.extend(row_errors)
            parsed_classes[class_id] = rule
    ekus, eku_errors = _parse_named(document.get("ekus"), "purpose", "purpose", MAX_EKUS)
    domains, domain_errors = _parse_named(document.get("domains"), "name", "domain", MAX_DOMAINS)
    errors.extend(eku_errors)
    errors.extend(domain_errors)
    include_sans = True
    if "include_sans" in document:
        flag = document["include_sans"]
        if isinstance(flag, bool):
            include_sans = flag
        else:
            errors.append("include_sans is true or false")
    if forbidden_strings(document):
        errors.append("a string value contains a forbidden phrase")
    if errors:
        return None, errors
    return (
        {
            "schema": SCHEMA,
            "classes": parsed_classes,
            "ekus": ekus,
            "domains": domains,
            "include_sans": include_sans,
            "limits": list(LIMITS),
            "may_claim_absent": False,
        },
        [],
    )


def load_policy(path: Path | None) -> dict[str, Any]:
    """The saved policy, or `default_policy` when `path` is missing or unset.

    A file that does not parse raises `CertLedgerError`. The caller leaves the
    bytes in place so a bad edit is not overwritten by the starting policy.
    """
    if path is None or not path.is_file():
        return default_policy()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise CertLedgerError("the retention file could not be read") from exc
    policy, errors = parse_policy(raw)
    if policy is None:
        raise CertLedgerError("the retention file could not be read") from _first(errors)
    return policy


def save_policy(path: Path, policy: Mapping[str, Any]) -> dict[str, Any]:
    """Write `policy` atomically. The replacement happens on the same directory."""
    canonical, errors = parse_policy(policy)
    if canonical is None:
        raise RetentionRejected(errors)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(canonical, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(payload, encoding="utf-8")
    temporary.replace(path)
    return canonical


def decide(
    policy: Mapping[str, Any],
    *,
    dns_names: Sequence[str] = (),
    ekus: Sequence[str] = (),
    subordinate_ca: bool = False,
    self_issued_ca: bool = False,
    code_signing: bool = False,
    precert_signing: bool = False,
    subject_names: Sequence[str] = (),
    sans: Sequence[str] = (),
) -> dict[str, Any]:
    """The strongest rule that matches this certificate. `other` always matches.

    Domain rules match `dns_names` and `subject_names`. They match `sans` when
    `include_sans` is true, and when a policy saved earlier omits the key.
    """
    matches: list[dict[str, Any]] = []
    classes = policy["classes"]
    flags = {
        "subordinate-ca": subordinate_ca,
        "self-issued-ca": self_issued_ca,
        "code-signing": code_signing,
        "precert-signing": precert_signing,
    }
    for class_id, enabled in flags.items():
        if enabled:
            matches.append(_picked("class", class_id, classes[class_id]))
    matches.append(_picked("class", "other", classes["other"]))
    purposes = _purposes(ekus)
    for rule in policy["ekus"]:
        if rule["purpose"] in purposes:
            matches.append(_picked("eku", rule["purpose"], rule))
    names = [*dns_names, *subject_names]
    if policy.get("include_sans") is not False:
        names.extend(sans)
    hosts = _hosts(names)
    for rule in policy["domains"]:
        if any(domain_matches(rule["name"], host) for host in hosts):
            matches.append(_picked("domain", rule["name"], rule))
    chosen = matches[0]
    for item in matches[1:]:
        chosen = _prefer(chosen, item)
    ordered = sorted(matches, key=lambda item: (str(item["source"]), str(item["value"])))
    return {
        "schema": DECISION_SCHEMA,
        "keep": chosen["keep"],
        "keep_days": chosen["keep_days"],
        "sample_percent": chosen["sample_percent"],
        "chosen": {"source": chosen["source"], "value": chosen["value"]},
        "matches": [
            {"source": item["source"], "value": item["value"], "keep": item["keep"]}
            for item in ordered
        ],
        "limits": list(LIMITS),
        "may_claim_absent": False,
    }


def decision_from_fields(
    policy: Mapping[str, Any], fields: Mapping[str, list[str]]
) -> dict[str, Any]:
    """The check form. A name or purpose that does not canonicalise is refused.

    `name` is the subject common name. `san` is subject alternative names,
    separated by a comma or whitespace. The saved `include_sans` flag decides
    whether those names match a domain rule.
    """
    name = _field(fields, "name").strip()
    purpose = _field(fields, "eku").strip()
    errors: list[str] = []
    names: list[str] = []
    if name:
        canonical = canonical_domain(name)
        if canonical is None:
            errors.append("domain is not a DNS reference name")
        else:
            names.append(canonical)
    sans: list[str] = []
    saw_bad_san = False
    for raw in _split_names(_field(fields, "san")):
        canonical = canonical_domain(raw)
        if canonical is None:
            saw_bad_san = True
            continue
        sans.append(canonical)
    if saw_bad_san:
        errors.append("subject alternative name is not a DNS reference name")
    purposes: list[str] = []
    if purpose:
        labelled = _purpose(purpose)
        if labelled is None:
            errors.append("purpose is not a key purpose")
        else:
            purposes.append(labelled)
    if errors:
        return refused(errors)
    return decide(
        policy,
        subject_names=names,
        sans=sans,
        ekus=purposes,
        subordinate_ca=_flag(fields, "subordinate-ca"),
        self_issued_ca=_flag(fields, "self-issued-ca"),
        code_signing=_flag(fields, "code-signing"),
        precert_signing=_flag(fields, "precert-signing"),
    )


def form_rows(policy: Mapping[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """Class rows, purpose rows and domain rows, plus blank lines for new rules."""
    classes_in = policy.get("classes")
    classes: list[dict[str, Any]] = []
    for class_id in CLASSES:
        rule = classes_in.get(class_id) if isinstance(classes_in, Mapping) else None
        if not isinstance(rule, Mapping):
            rule = _rule("index")
        classes.append(
            {
                "id": class_id,
                "label": CLASS_LABELS[class_id],
                "keep": rule.get("keep") or "",
                "keep_days": rule.get("keep_days"),
                "sample_percent": rule.get("sample_percent"),
            }
        )
    by_purpose: dict[str, Mapping[str, Any]] = {}
    ekus_in = policy.get("ekus")
    if isinstance(ekus_in, Sequence) and not isinstance(ekus_in, str | bytes):
        for item in ekus_in:
            if isinstance(item, Mapping) and isinstance(item.get("purpose"), str):
                by_purpose[item["purpose"]] = item
    ekus: list[dict[str, Any]] = []
    index = 0
    for purpose in KNOWN_PURPOSES:
        ekus.append(_form_purpose(index, purpose, by_purpose.pop(purpose, None)))
        index += 1
    for purpose in sorted(by_purpose):
        ekus.append(_form_purpose(index, purpose, by_purpose[purpose]))
        index += 1
    for _blank in range(BLANK_EKUS):
        ekus.append(_form_purpose(index, "", None))
        index += 1
    domains: list[dict[str, Any]] = []
    domains_in = policy.get("domains")
    if isinstance(domains_in, Sequence) and not isinstance(domains_in, str | bytes):
        for item in domains_in:
            if isinstance(item, Mapping):
                domains.append(_form_domain(len(domains), item))
    for _blank in range(BLANK_DOMAINS):
        domains.append(_form_domain(len(domains), {}))
    return {"classes": classes, "ekus": ekus, "domains": domains}


def form_to_policy(fields: Mapping[str, list[str]]) -> tuple[dict[str, Any], list[str]]:
    """The admin form as a policy. Blank purpose and domain rows are dropped."""
    errors: list[str] = []
    classes: dict[str, dict[str, Any]] = {}
    for class_id in CLASSES:
        rule, row_errors = _rule_from_text(
            _field(fields, f"class.{class_id}.keep"),
            _field(fields, f"class.{class_id}.keep_days"),
            _field(fields, f"class.{class_id}.sample_percent"),
            CLASS_LABELS[class_id],
        )
        errors.extend(row_errors)
        classes[class_id] = rule
    ekus, eku_errors = _rows_from_form(fields, "eku", "purpose")
    domains, domain_errors = _rows_from_form(fields, "domain", "name")
    errors.extend(eku_errors)
    errors.extend(domain_errors)
    draft: dict[str, Any] = {
        "schema": SCHEMA,
        "classes": classes,
        "ekus": ekus,
        "domains": domains,
        "include_sans": _field(fields, "include_sans") == "1",
        "limits": list(LIMITS),
        "may_claim_absent": False,
    }
    if errors:
        return draft, errors
    canonical, parse_errors = parse_policy(draft)
    if canonical is None:
        return draft, parse_errors
    return canonical, []


def policy_from_body(body: bytes, content_type: str | None) -> dict[str, Any]:
    """A JSON policy or an admin form body. Anything else is refused."""
    if not body:
        raise RetentionRejected(["the body is empty"])
    if content_type is None:
        raise RetentionRejected(["content type is json or a form"])
    kind = content_type.split(";", 1)[0].strip().casefold()
    if kind == "application/json":
        try:
            raw = json.loads(body.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise RetentionRejected(["the body is not json"]) from exc
        policy, errors = parse_policy(raw)
        if policy is None:
            raise RetentionRejected(errors)
        return policy
    if kind == "application/x-www-form-urlencoded":
        draft, errors = form_to_policy(parse_form(body))
        if errors:
            raise RetentionRejected(errors, draft)
        return draft
    raise RetentionRejected(["content type is json or a form"])


def parse_form(body: bytes) -> dict[str, list[str]]:
    """`application/x-www-form-urlencoded` fields. A plus sign is a space."""
    text = body.decode("utf-8", "replace")
    found: dict[str, list[str]] = {}
    for part in text.split("&"):
        if not part:
            continue
        key, _, value = part.partition("=")
        decoded_key = _percent_decode(key.replace("+", " "))
        decoded_value = _percent_decode(value.replace("+", " "))
        found.setdefault(decoded_key, []).append(decoded_value)
    return found


def origin_errors(origin: str | None, host: str | None) -> list[str]:
    """A browser post from another site is refused. A missing Origin is allowed.

    The reader is loopback-only. A page on another origin can still be rendered
    in a browser on this machine, and that page can post here. The Origin
    header is how the browser names that page.
    """
    if origin is None or origin == "":
        return []
    if host and origin == f"http://{host}":
        return []
    return ["a post from another site is refused"]


def refused(errors: list[str]) -> dict[str, Any]:
    """A refusal document. The grade is `refused` and the flag stays false."""
    return {
        "schema": SCHEMA,
        "grade": "refused",
        "errors": list(errors),
        "limits": list(LIMITS),
        "may_claim_absent": False,
    }


def canonical_domain(text: str) -> str | None:
    """A reference name, or `*.` plus one parent. Anything else is None."""
    raw = text.strip().casefold()
    wildcard = raw.startswith("*.")
    if wildcard:
        raw = raw[2:]
    if not raw or raw.startswith("."):
        return None
    name, _reason = normalise_host(raw)
    if name is None:
        return None
    return f"*.{name}" if wildcard else name


def domain_matches(pattern: str, host: str) -> bool:
    """True when `host` is `pattern`, or one label under a `*.parent` pattern.

    The parent itself does not match the wildcard. A second label does not match.
    """
    if host == pattern:
        return True
    if not pattern.startswith("*."):
        return False
    parent = pattern[2:]
    suffix = "." + parent
    if host == parent or not host.endswith(suffix):
        return False
    label = host[: -len(suffix)]
    return bool(label) and "." not in label and not label.startswith("*.")


def _rule(
    keep: str, *, keep_days: int | None = None, sample_percent: int | None = None
) -> dict[str, Any]:
    return {"keep": keep, "keep_days": keep_days, "sample_percent": sample_percent}


def _row(key: str, value: str, keep: str) -> dict[str, Any]:
    return {key: value, **_rule(keep)}


def _parse_rule(value: object, label: str) -> tuple[dict[str, Any], list[str]]:
    if not isinstance(value, Mapping) or set(value) != _RULE_KEYS:
        return _rule("index"), [f"{label} is a keep rule"]
    return _rule_values(
        value.get("keep"), value.get("keep_days"), value.get("sample_percent"), label
    )


def _rule_values(
    keep: object, keep_days: object, sample_percent: object, label: str
) -> tuple[dict[str, Any], list[str]]:
    errors: list[str] = []
    if not isinstance(keep, str) or keep not in KEEPS:
        errors.append(f"{label} keep is body, days, sample or index")
        keep = "index"
    days = _json_span(keep_days)
    percent = _json_span(sample_percent)
    if keep in {"days", "sample"}:
        if days is None or not 1 <= days <= MAX_DAYS:
            errors.append(f"{label} days is a whole number from 1 to {MAX_DAYS}")
            days = None
    elif keep_days is not None:
        errors.append(
            f"{label} days apply only when the rule keeps for a number of days or keeps a sample"
        )
        days = None
    else:
        days = None
    if keep == "sample":
        if percent is None or not 1 <= percent <= 100:
            errors.append(f"{label} sample percent is a whole number from 1 to 100")
            percent = None
    elif sample_percent is not None:
        errors.append(f"{label} sample percent applies only when the rule keeps a sample")
        percent = None
    else:
        percent = None
    return _rule(str(keep), keep_days=days, sample_percent=percent), errors


def _json_span(value: object) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _parse_named(
    value: object, key: str, kind: str, limit: int
) -> tuple[list[dict[str, Any]], list[str]]:
    errors: list[str] = []
    if not isinstance(value, list):
        return [], [f"{kind} rules are a list"]
    if len(value) > limit:
        errors.append(f"{kind} rules are limited to {limit}")
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    allowed = _RULE_KEYS | {key}
    for item in value:
        if not isinstance(item, Mapping) or set(item) != allowed:
            errors.append(f"a {kind} rule has the wrong fields")
            continue
        raw_name = item.get(key)
        if not isinstance(raw_name, str):
            errors.append(f"a {kind} rule needs a {key}")
            continue
        name = _purpose(raw_name) if key == "purpose" else canonical_domain(raw_name)
        if name is None:
            if key == "purpose":
                errors.append("purpose is not a key purpose")
            else:
                errors.append("domain is not a DNS reference name")
            continue
        if name in seen:
            errors.append(f"duplicate {kind}")
            continue
        seen.add(name)
        rule, row_errors = _parse_rule({field: item.get(field) for field in _RULE_KEYS}, name)
        errors.extend(row_errors)
        rows.append({key: name, **rule})
    rows.sort(key=lambda item: str(item[key]))
    return rows, errors


def _rule_from_text(
    keep_text: str, days_text: str, percent_text: str, label: str
) -> tuple[dict[str, Any], list[str]]:
    errors: list[str] = []
    keep = keep_text.strip()
    if keep not in KEEPS:
        errors.append(f"{label} keep is body, days, sample or index")
        keep = "index"
    days, days_error = _form_span(days_text, f"{label} days is a whole number from 1 to {MAX_DAYS}")
    percent, percent_error = _form_span(
        percent_text, f"{label} sample percent is a whole number from 1 to 100"
    )
    if keep in {"days", "sample"} and days_error:
        errors.append(days_error)
    if keep == "sample" and percent_error:
        errors.append(percent_error)
    if keep == "sample" and percent is not None and not 1 <= percent <= 100:
        errors.append(f"{label} sample percent is a whole number from 1 to 100")
        percent = None
    if keep in {"days", "sample"} and days is not None and not 1 <= days <= MAX_DAYS:
        errors.append(f"{label} days is a whole number from 1 to {MAX_DAYS}")
        days = None
    if keep not in {"days", "sample"}:
        days = None
    if keep != "sample":
        percent = None
    return _rule(keep, keep_days=days, sample_percent=percent), errors


def _form_span(text: str, message: str) -> tuple[int | None, str | None]:
    stripped = text.strip()
    if not stripped:
        return None, message
    if _NUMBER.fullmatch(stripped) is None:
        return None, message
    return int(stripped), None


def _rows_from_form(
    fields: Mapping[str, list[str]], kind: str, key: str
) -> tuple[list[dict[str, Any]], list[str]]:
    grouped: dict[int, dict[str, str]] = {}
    for field, values in fields.items():
        matched = _ROW.fullmatch(field)
        if matched is None or matched.group(1) != kind:
            continue
        index = int(matched.group(2))
        if index > MAX_DOMAINS + BLANK_DOMAINS + MAX_EKUS:
            continue
        grouped.setdefault(index, {})[matched.group(3)] = values[0] if values else ""
    errors: list[str] = []
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index in sorted(grouped):
        item = grouped[index]
        raw = item.get(key, "").strip()
        keep = item.get("keep", "").strip()
        if not raw and not keep:
            continue
        if raw and not keep:
            if kind == "eku" and raw in KNOWN_PURPOSES:
                continue
            errors.append(f"{raw} has no rule")
            continue
        if keep and not raw:
            errors.append(f"a {kind} row has a rule and no name")
            continue
        name = _purpose(raw) if kind == "eku" else canonical_domain(raw)
        if name is None:
            errors.append(
                "purpose is not a key purpose"
                if kind == "eku"
                else "domain is not a DNS reference name"
            )
            rows.append({key: raw, **_rule(keep if keep in KEEPS else "index")})
            continue
        if name in seen:
            errors.append(f"duplicate {kind}")
            continue
        seen.add(name)
        rule, row_errors = _rule_from_text(
            keep, item.get("keep_days", ""), item.get("sample_percent", ""), name
        )
        errors.extend(row_errors)
        rows.append({key: name, **rule})
    return rows, errors


def _form_purpose(index: int, purpose: str, rule: Mapping[str, Any] | None) -> dict[str, Any]:
    return {
        "index": index,
        "purpose": purpose,
        "keep": "" if rule is None else rule.get("keep") or "",
        "keep_days": None if rule is None else rule.get("keep_days"),
        "sample_percent": None if rule is None else rule.get("sample_percent"),
    }


def _form_domain(index: int, rule: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "index": index,
        "name": rule.get("name") or "",
        "keep": rule.get("keep") or "",
        "keep_days": rule.get("keep_days"),
        "sample_percent": rule.get("sample_percent"),
    }


def _picked(source: str, value: str, rule: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "source": source,
        "value": value,
        "keep": rule["keep"],
        "keep_days": rule["keep_days"],
        "sample_percent": rule["sample_percent"],
    }


def _prefer(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    left_rank = _KEEP_RANK[str(left["keep"])]
    right_rank = _KEEP_RANK[str(right["keep"])]
    if left_rank != right_rank:
        return left if left_rank > right_rank else right
    if left["keep"] == "sample" and left["sample_percent"] != right["sample_percent"]:
        return left if int(left["sample_percent"]) >= int(right["sample_percent"]) else right
    if left["keep"] in {"days", "sample"} and _span(left) != _span(right):
        return left if _span(left) >= _span(right) else right
    if _SOURCE_RANK[str(left["source"])] <= _SOURCE_RANK[str(right["source"])]:
        return left
    return right


def _span(rule: Mapping[str, Any]) -> int:
    days = rule.get("keep_days")
    return days if isinstance(days, int) else 0


def _hosts(names: Sequence[str]) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for name in names:
        canonical = canonical_domain(name)
        if canonical is None or canonical in seen:
            continue
        seen.add(canonical)
        found.append(canonical)
    return found


def _purposes(values: Sequence[str]) -> set[str]:
    found: set[str] = set()
    for value in values:
        labelled = _purpose(value)
        if labelled is not None:
            found.add(labelled)
    return found


def _purpose(text: str) -> str | None:
    found = canonical_eku(text.strip())
    if found is None:
        return None
    return found[1]


def _split_names(text: str) -> list[str]:
    return [part for part in re.split(r"[\s,]+", text.strip()) if part]


def _field(fields: Mapping[str, list[str]], key: str) -> str:
    values = fields.get(key)
    if not values:
        return ""
    return values[0]


def _flag(fields: Mapping[str, list[str]], key: str) -> bool:
    return _field(fields, key) == "1"


def _percent_decode(text: str) -> str:
    if "%" not in text:
        return text
    raw = bytearray()
    index = 0
    size = len(text)
    while index < size:
        character = text[index]
        if (
            character == "%"
            and index + 2 < size
            and text[index + 1] in _HEX
            and text[index + 2] in _HEX
        ):
            raw.append(int(text[index + 1 : index + 3], 16))
            index += 3
            continue
        raw.extend(character.encode("utf-8"))
        index += 1
    return bytes(raw).decode("utf-8", "replace")


def _first(errors: list[str]) -> CertLedgerError:
    return CertLedgerError(errors[0] if errors else "the retention file could not be read")
