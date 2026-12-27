# The user directory

authz keeps users, groups and their passwords per tenant, for deployments
with no upstream identity provider of their own (roadmap
[#94](https://github.com/laiwf94/authz/issues/94)). The directory itself is
`internal/authn/directory`, and passwords are `internal/authn/password`.

## Breached passwords

A password that has turned up in a breach is the first one an attacker
tries. Following NIST SP 800-63B (5.1.1.2), authz can refuse such a password
when one is chosen. The check is off unless the configuration names where
the breach data is:

```json
"passwords": {
  "breach": {
    "url": "https://api.pwnedpasswords.com/range/",
    "min_count": 1,
    "timeout": "2s",
    "on_error": "allow"
  }
}
```

The member sits in the gateway section of `authz.json`, or at the top of a
wicket file. Set exactly one source:

| Member | Source |
| ------ | ------ |
| `file` | One file of every breached hash, a line `HASH:COUNT` each, ordered by hash: the Pwned Passwords "SHA-1, ordered by hash" download. It is searched where it lies, about 22 reads of 60 bytes for a million lines and 36 for the full corpus, with nothing loaded into memory. |
| `dir` | A directory of range files, `PREFIX.txt` for each five-digit prefix, each holding `SUFFIX:COUNT` lines: what the Pwned Passwords downloader writes. Every prefix must have its file; a missing one is an error, not a clean password. |
| `url` | An HTTPS range API: `GET <url><PREFIX>` answers `SUFFIX:COUNT` lines. The URL must be `https` and end in `/`. Redirects are refused. |

Each source uses k-anonymity: the password is hashed with SHA-1, and only
the first five hex digits of the hash choose a range of about a thousand
breached hashes. The rest of the hash is compared inside authz, so neither
the password nor its full hash leaves the process. Requests to a range API
ask for padding (`Add-Padding: true`), so the size of an answer does not
narrow down which suffix was wanted, and padding lines (count 0) are
ignored. A range must be well-formed throughout: an error page, an empty
answer or a truncated file is an error, never a clean result.

The other members:

- `min_count` (default 1, at most 1,000,000): how many times a password
  must have been seen to be refused.
- `timeout` (default 2s, between 10ms and 30s): how long one lookup may
  take.
- `on_error`: what happens to a password when the source cannot be read
  (unreadable or missing range file, timeout, an answer other than 200, or
  malformed data). `allow` (the default) lets it through and the error is
  reported to the caller for logging; `refuse` refuses it, so no password
  is accepted unchecked, at the cost of password changes failing while the
  source is down.

For a deployment that must not reach the internet, download the corpus
once and point `file` or `dir` at it. The file form is one 40 GB file and
needs no tooling to search; the directory form is a million small files
and is what an incremental update tool keeps fresh.
