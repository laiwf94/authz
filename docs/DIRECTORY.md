# The user directory

authz keeps users, groups and their passwords per tenant, for deployments
with no upstream identity provider of their own (roadmap
[#94](https://github.com/laiwf94/authz/issues/94)). The directory itself is
`internal/authn/directory`, and passwords are `internal/authn/password`.

## Signing in with a password

An app signs in directory users through a provider of type `password`:

```json
"providers": [
  {"id": "local", "type": "password", "display_name": "Example"}
],
"apps": [
  {"id": "wiki", "hosts": ["wiki.example.com"], "providers": ["local"],
   "allow": {"groups": ["eng"]}}
]
```

A password provider has an id, a type and a display name, and nothing
else: any OpenID Connect or SAML setting on it is an error. It lists in
the hosted sign-in page's choices like any provider, and choosing it
shows a form for a username (or the user's email address) and a
password. The users are those of the tenant the request is served in (the
default tenant without tenancy; an organization's address signs in its
tenant's users). `authz gateway` keeps the directory in the store of its
data directory, or in memory with tenancy and no data directory; a gateway
with neither, or a follower, refuses a configuration with a password
provider, since it has nowhere to keep users or to count failed sign-ins.

A successful sign-in starts a session like any other: its subject is the
user's ID, its email address is the user's once verified (an unverified
address is left out, so a rule on email domains cannot be met by typing in
someone else's address), its name is the display name or else the
username, and its groups are every group the user is in, through nested
groups too. An app whose claim condition reads `preferred_username` gets
the username. A user whose stored hash is not argon2id with the tenant's
current parameters (an imported bcrypt hash, say) has it replaced at that
sign-in.

The form is bound to the browser that opened it by a sealed, single-use
login cookie, like every other sign-in, so a form posted from another site
or replayed is refused. A wrong username, a wrong password, a disabled
user and a user without a password all read the same ("That username and
password don't match") and take as long as each other: for a name no user
can sign in with, a hash with the tenant's parameters is computed and
thrown away.

That alone would still tell one kind of user apart: one whose stored
hash takes longer or shorter to check than the tenant's parameters do,
such as an imported bcrypt or PBKDF2 hash, or an argon2id hash from
before the parameters changed. So the password store times every check
per tenant and per kind of hash (algorithm and cost), smoothed as TCP
smooths round-trip times (RFC 6298: the mean plus four deviations), and
a refused sign-in is answered only once the slowest kind checked in the
tenant in the last 24 hours would have finished, counted from the start
of its check. Every refusal then takes about as long, whichever hash it
checked or whether it checked one at all. The wait sleeps and holds no
hashing slot, and is at most 5 seconds. A kind is known once a check of it
has been timed in the running process, so after a restart the first wrong
password for each older kind of hash takes its own time.

### Lockout

Failed sign-ins are counted per account and per client address, in the
directory's store, so the counts hold across restarts and every node of a
cluster shares them:

```json
"passwords": {
  "lockout": {
    "user_failures": 10,
    "address_failures": 100,
    "window": "1h",
    "lock": "1m",
    "max_lock": "1h"
  }
}
```

Every `user_failures` failures of one account in a row (at most 100, the
limit of NIST SP 800-63B 5.2.2) lock it for `lock`; each further lock is
twice as long as the one before, up to `max_lock`. An account's failures
are counted together whichever of its names they used: the username in
any case or the email address, so taking turns with them gets no more
guesses. A name no user has is counted on its own. A sign-in that
succeeds clears the account's count. `address_failures` failures from one client
address, whatever usernames they tried, lock the address the same way; a
success does not clear that count, so an attacker's own account cannot
reset the address it sprays others from. IPv6 addresses count per /64. A
count with no failure for `window` starts again. While either is locked,
a try is refused with 429 and `Retry-After` before its password is
checked, and the form says to wait.

Tries still being checked count as failures until they are: while as many
tries at one account, or from one address, are under way as it would
take to lock it, another is refused with 429 and `Retry-After: 1`. So a
burst of guesses sent at the same moment gets no more of them checked
than guesses sent one after another. The audit record of a try refused as
locked says, in `checked`, whether its own password was checked first
(the failure that set the lock) or not.

The lock throttles rather than shuts out: an attacker who knows a username
can slow its owner down but never lock them out until an administrator
steps in, and gets at most about 250 guesses at it a day with the
defaults (the values above). Usernames no user has are counted the same
way, so the lockout does not tell which usernames exist. Counting by
account does tell one thing: someone who already knows both a username
and an email address, and locks the account through one, finds the other
locked as well, at the cost of locking it. The counters are
keyed by an HMAC of the username or address under a key kept per tenant,
so the store never holds what was typed into the username field, which is
sometimes a password. Counters that have run out are removed as failures
come in.

The client address is the connection's, or, from `trusted_proxies`, the
nearest untrusted address in `X-Forwarded-For`, read from the right, so
addresses a client puts in front of the one the proxy appends are ignored.
The per-address login rate limit (`login_rate`) applies to the form too.

The attack corpus (`test/attacks`, [docs/ATTACKS.md](ATTACKS.md)) runs
these against the gateway: the answers and timing of refusals for
accounts with every kind of hash against names nobody has, the lockout as
an oracle, spraying from one address, from a botnet and across an IPv6
/64, and getting round the lockout by spelling, forged `X-Forwarded-For`
and bursts.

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
