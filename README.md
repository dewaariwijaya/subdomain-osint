# subdomain-osint

Enumerate subdomains of a domain from public **Certificate Transparency (CT) logs** via the [crt.sh](https://crt.sh) API — no API key, no install, Python 3 standard library only.

Every publicly trusted TLS certificate is published in CT logs by design, so the subdomains a domain has certificates for are public data. This tool turns that public record into a clean, deduplicated subdomain list — a standard first step in OSINT and in auditing your own attack surface.

## What it does

- Queries `crt.sh/?q=<domain>&output=json` for every certificate issued for the domain
- Extracts all names from each certificate's `name_value` field
- Keeps only the domain itself and its real subdomains (unrelated names in multi-domain certificates are dropped)
- Deduplicates, sorts, and reports a depth breakdown (how many subdomains sit 1, 2, … levels deep)
- Optional JSON output, wildcard handling, and writing the list to a file
- Offline mode: parse a saved crt.sh JSON response with `--from-file` (see the bundled `sample_crtsh_response.json`)

## Usage

No installation needed — Python 3.8+ with the standard library only.

```bash
# List subdomains of a domain
python3 subdomain_osint.py example.com

# JSON output (summary + list)
python3 subdomain_osint.py example.com --json

# Include names covered by wildcard certificates
python3 subdomain_osint.py example.com --include-wildcards

# Save the list to a file as well
python3 subdomain_osint.py example.com --output subs.txt

# Offline demo with the bundled sample response (no network needed)
python3 subdomain_osint.py --from-file sample_crtsh_response.json example.com
```

## Example run

```bash
$ python3 subdomain_osint.py --from-file sample_crtsh_response.json example.com
# 6 subdomains found for example.com (source: crt.sh Certificate Transparency logs)
api.example.com
dev.internal.example.com
example.com
mail.example.com
staging.example.com
www.example.com
# depth breakdown: {'0': 1, '1': 4, '2': 1}
```

A live run looks the same, just with the real certificate data for the domain you ask about:

```bash
$ python3 subdomain_osint.py github.com --json
{
  "summary": {
    "domain": "github.com",
    "total_subdomains": 118,
    "apex_included": true,
    "by_depth": {"0": 1, "1": 90, "2": 23, "3": 4}
  },
  "subdomains": [
    "api.github.com",
    "gist.github.com",
    ...
  ]
}
```

## How it works

1. **Fetch** — `GET https://crt.sh/?q=<domain>&output=json` (public, unauthenticated).
2. **Extract** — every certificate's `name_value` can list several names, one per line; each is normalised to lowercase and stripped.
3. **Filter** — a name is kept only if it equals the queried domain or ends with `.<domain>`. Wildcard entries (`*.example.com`) are skipped by default; `--include-wildcards` keeps the base name instead.
4. **Report** — deduplicated, sorted, with a per-depth count.

## Limitations

- Only subdomains that have (or had) a publicly logged TLS certificate appear. A subdomain with no certificate is invisible to CT logs.
- crt.sh rate-limits heavy use; for large scans, save responses and re-run with `--from-file`.
- Results reflect the public certificate record, not live DNS — a listed subdomain may no longer resolve.

## Authorised use only

This tool reads **public certificate data** and nothing else — it sends no traffic to the target domain and collects no private data. Run it only against domains you own or are authorised to assess, and use the results responsibly: discovering that a subdomain exists is public information, but probing, scanning or attacking it without authorisation is not. Educational and defensive use only.

## License

MIT — see [LICENSE](LICENSE).
