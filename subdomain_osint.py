#!/usr/bin/env python3
"""subdomain-osint — enumerate subdomains from public Certificate Transparency logs.

Queries the public crt.sh API (https://crt.sh) for all certificates issued
for a domain and extracts the unique subdomains found in them. Certificate
Transparency logs are public by design: every publicly trusted TLS
certificate is recorded there, so the subdomains listed are public data.

Usage:
    python3 subdomain_osint.py example.com
    python3 subdomain_osint.py example.com --json
    python3 subdomain_osint.py example.com --include-wildcards --output subs.txt
    python3 subdomain_osint.py --from-file sample_crtsh_response.json example.com

Authorised use only: run this against domains you own, or domains you are
authorised to assess. The results are public certificate data, but how you
use them is your responsibility.
"""

import argparse
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter

CRTSH_API = "https://crt.sh/?q={domain}&output=json"
USER_AGENT = "subdomain-osint/1.0 (educational OSINT tool; contact: owner of this machine)"
TIMEOUT_SECONDS = 30


def fetch_crtsh(domain):
    """Fetch the raw certificate list for a domain from crt.sh.

    Returns a list of certificate dicts (each with at least a
    'name_value' field). Raises RuntimeError on network/API failure.
    """
    url = CRTSH_API.format(domain=urllib.parse.quote(domain))
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            return json.load(response)
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"crt.sh returned HTTP {exc.code} for {domain}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"could not reach crt.sh: {exc.reason}") from exc
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"crt.sh returned data that is not valid JSON: {exc}") from exc


def extract_subdomains(certificates, domain, include_wildcards=False):
    """Extract unique subdomains of `domain` from crt.sh certificate records.

    Each record's 'name_value' may hold several names separated by newlines.
    Wildcard entries (*.example.com) are dropped unless include_wildcards
    is set, in which case the base name is kept with the '*.' prefix removed
    and counted separately. Returns a sorted list of subdomain strings.
    """
    domain = domain.lower().lstrip("*.").lstrip(".")
    found = set()
    for cert in certificates:
        names = cert.get("name_value", "")
        for raw_name in names.splitlines():
            name = raw_name.strip().lower()
            if not name:
                continue
            if name.startswith("*."):
                if include_wildcards:
                    name = name[2:]
                else:
                    continue
            # Only keep names that are the domain itself or a subdomain of it.
            if name == domain or name.endswith("." + domain):
                found.add(name)
    return sorted(found)


def summarise(subdomains, domain):
    """Build a small summary: total count and depth distribution."""
    depths = Counter()
    for name in subdomains:
        # Depth = labels beyond the queried domain, e.g. a.b.example.com -> 2
        labels = name[: -len(domain)].rstrip(".").split(".") if name != domain else []
        depths[len(labels)] += 1
    return {
        "domain": domain,
        "total_subdomains": len(subdomains),
        "apex_included": domain in subdomains,
        "by_depth": {str(depth): count for depth, count in sorted(depths.items())},
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Enumerate subdomains of a domain from public "
                    "Certificate Transparency logs (crt.sh)."
    )
    parser.add_argument("domain", help="domain to enumerate, e.g. example.com")
    parser.add_argument("--json", action="store_true",
                        help="print results as JSON instead of a plain list")
    parser.add_argument("--include-wildcards", action="store_true",
                        help="include names from wildcard certificates "
                             "(*.example.com counts as example.com's subdomains)")
    parser.add_argument("--from-file", metavar="FILE",
                        help="read a saved crt.sh JSON response instead of "
                             "querying the network (offline demo / testing)")
    parser.add_argument("--output", "-o", metavar="FILE",
                        help="also write the subdomain list to FILE, one per line")
    args = parser.parse_args(argv)

    domain = args.domain.strip().lower().lstrip("*.").lstrip(".")
    if not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", domain):
        print(f"error: '{args.domain}' does not look like a valid domain name",
              file=sys.stderr)
        return 2

    if args.from_file:
        try:
            with open(args.from_file, encoding="utf-8") as handle:
                certificates = json.load(handle)
        except (OSError, json.JSONDecodeError) as exc:
            print(f"error: cannot read {args.from_file}: {exc}", file=sys.stderr)
            return 2
    else:
        try:
            certificates = fetch_crtsh(domain)
        except RuntimeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1

    subdomains = extract_subdomains(certificates, domain, args.include_wildcards)
    summary = summarise(subdomains, domain)

    if args.json:
        print(json.dumps({"summary": summary, "subdomains": subdomains}, indent=2))
    else:
        print(f"# {summary['total_subdomains']} subdomains found for {domain} "
              f"(source: crt.sh Certificate Transparency logs)")
        for name in subdomains:
            print(name)
        print(f"# depth breakdown: {summary['by_depth']}")

    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write("\n".join(subdomains) + ("\n" if subdomains else ""))
        print(f"# wrote {len(subdomains)} subdomains to {args.output}",
              file=sys.stderr)

    return 0


if __name__ == "__main__":
    sys.exit(main())
