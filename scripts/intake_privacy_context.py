"""Public-safe privacy finding context. Never suppresses findings or authorizes acceptance."""
import argparse
import ipaddress
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from .review_public_evidence import PATTERNS, review_text

CREDENTIAL_URL = re.compile(
    r"https?://[^\s/@:]+:[^\s/@]+@[A-Za-z0-9.\-:_\[\]]+",
    re.I,
)
RESERVED_SUFFIXES = (".invalid", ".example", ".test", ".localhost")
RESERVED_HOSTS = {
    "example.com", "example.net", "example.org", "localhost",
}


def _normalized_host(host):
    if not isinstance(host, str) or not host:
        return ""
    return host.strip().strip("[]").lower()


def _parsed_ip(host):
    hostname = _normalized_host(host)
    if not hostname:
        return None
    try:
        return ipaddress.ip_address(hostname)
    except ValueError:
        return None


def _is_loopback_ip(host):
    parsed = _parsed_ip(host)
    if parsed is None:
        return False
    if parsed.is_loopback:
        return True
    mapped = getattr(parsed, "ipv4_mapped", None)
    return bool(mapped is not None and mapped.is_loopback)


def _is_localhost_name(host):
    return _normalized_host(host) == "localhost"


def _host_labels(host):
    labels = []
    hostname = _normalized_host(host)
    if not hostname:
        return ["unparsed-host"]
    if _is_loopback_ip(hostname):
        labels.append("loopback-host")
    elif _is_localhost_name(hostname):
        labels.append("localhost-host")
    if hostname in RESERVED_HOSTS or hostname.endswith(RESERVED_SUFFIXES):
        labels.append("reserved-documentation-host")
    if ("loopback-host" not in labels and "localhost-host" not in labels
            and "reserved-documentation-host" not in labels):
        labels.append("non-reserved-host")
    return labels


def _userinfo_labels(parsed):
    labels = []
    candidates = [parsed.username, parsed.password]
    if any(_is_loopback_ip(value) for value in candidates if value):
        labels.append("userinfo-loopback-literal")
    if any(_is_localhost_name(value) for value in candidates if value):
        labels.append("userinfo-localhost-literal")
    return labels


def credential_url_context(line):
    """Return host-class labels for credential-shaped URLs; never return the URL."""
    if not isinstance(line, str):
        raise ValueError("Privacy context requires text")
    labels = set()
    matches = list(CREDENTIAL_URL.finditer(line))
    if not matches:
        return ["unparsed-credential-url"]
    for match in matches:
        raw = match.group(0)
        try:
            parsed = urlsplit(raw)
        except ValueError:
            labels.add("unparsed-host")
            continue
        labels.update(_host_labels(parsed.hostname or ""))
        if parsed.username or parsed.password or "@" in raw:
            labels.add("userinfo-present")
        labels.update(_userinfo_labels(parsed))
    return sorted(labels)


def privacy_finding_context(text):
    """Describe privacy findings without matched values or path exemptions."""
    findings = review_text(text)
    contexts = []
    lines = text.splitlines()
    for finding in findings:
        item = {
            "rule": finding["rule"],
            "channel": finding["channel"],
            "line": finding["line"],
            "pointer": finding["pointer"],
            "context_labels": ["finding-retained"],
            "publication_authorized": False,
            "acceptance_effect": "none",
        }
        line_no = finding.get("line")
        if finding["rule"] == "credential-url" and type(line_no) is int and 1 <= line_no <= len(lines):
            item["context_labels"] = ["finding-retained", *credential_url_context(lines[line_no - 1])]
        contexts.append(item)
    return {
        "schema_version": "1.0.0",
        "finding_count": len(findings),
        "findings": contexts,
        "privacy_rules": sorted(PATTERNS),
        "publication_authorized": False,
        "merge_authorized": False,
        "acceptance_effect": "none",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    args = parser.parse_args()
    text = args.path.read_text(encoding="utf-8")
    print(json.dumps(privacy_finding_context(text), sort_keys=True))


if __name__ == "__main__":
    raise SystemExit(main())
