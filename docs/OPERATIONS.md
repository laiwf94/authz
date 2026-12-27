# Operating authz

This guide covers running authz in production: its keys, how they rotate,
and how configuration changes reach a running process. The design behind
them is in [DESIGN.md](DESIGN.md); each subcommand's `-h` lists every
variable it reads.

## Keys

authz holds four kinds of keys. Each sits on a key ring with a current key
that signs or seals, a next key that is already published, and retired keys
that keep verifying until their overlap ends (`internal/platform/keys`).

| Ring          | Algorithm | Part             | What it protects                             |
|---------------|-----------|------------------|----------------------------------------------|
| `consistency` | HS256     | `authz serve`    | consistency tokens (`written_at`, `checked_at`, ...) |
| `session`     | A256GCM   | `authz gateway`  | session and sign-in state cookies            |
| `upstream`    | ES256     | `authz gateway`  | the JWT passed to apps, published at `/.well-known/jwks.json` |
| `agent`       | HS256     | `authz mcp`      | signed agent tokens (`authz mcp token mint`) |

### Two ways to hold keys

**Configured keys** (the default, and how grantd, wicket and toolgate
always worked): `GRANTD_TOKEN_KEY`, `WICKET_COOKIE_KEYS`,
`WICKET_SIGNING_KEYS` and `TOOLGATE_SIGNING_KEYS` list the keys. The first
key signs and every listed key verifies. Nothing rotates on its own; you
rotate by putting a new key first, keeping the old ones listed for as long
as credentials they issued may still be in use, then removing them. Cookie
keys and agent signing keys in a platform file are applied while the process
runs; the others apply on restart.

**A key ring file** rotates every key on its own. Name it in each part:

| Part     | Section field (`-config`) | Variable                                   |
|----------|---------------------------|--------------------------------------------|
| serve    | `serve.keys_file`         | `GRANTD_KEYS_FILE`                         |
| gateway  | `gateway.keys_file`       | `WICKET_KEYS_FILE`                         |
| mcp      | `mcp.keys_file`           | `TOOLGATE_KEYS_FILE` or `AUTHZ_MCP_KEYS_FILE` |

and set how often each ring rotates and how long a retired key verifies:

| Ring          | Rotation period (default)                                  | Overlap (default)                               |
|---------------|------------------------------------------------------------|-------------------------------------------------|
| `consistency` | `token_rotate_every`, `GRANTD_TOKEN_ROTATE_EVERY` (24h)    | `token_overlap`, `GRANTD_TOKEN_OVERLAP` (168h)  |
| `session`     | `cookie_rotate_every`, `WICKET_COOKIE_ROTATE_EVERY` (24h)  | `cookie_overlap`, `WICKET_COOKIE_OVERLAP` (48h) |
| `upstream`    | `signing_rotate_every`, `WICKET_SIGNING_ROTATE_EVERY` (24h) | `signing_overlap`, `WICKET_SIGNING_OVERLAP` (24h) |
| `agent`       | `signing_rotate_every`, `TOOLGATE_SIGNING_ROTATE_EVERY` (24h) | `signing_overlap`, `TOOLGATE_SIGNING_OVERLAP` (24h) |
| `client-es256`, `client-rs256`, `client-eddsa` | `client_rotate_every`, `WICKET_CLIENT_ROTATE_EVERY` (168h) | `client_overlap`, `WICKET_CLIENT_OVERLAP` (1h) |

A period of `0s` never rotates. The shortest period is 1s, and a ring that
rotates must have an overlap. Choose the overlap from the longest-lived
credential the ring protects:

- `consistency`: as long as clients hold on to a token. A token whose key
  has gone is refused with 400 `invalid consistency token`, and the client
  must read again without it.
- `session`: at least the absolute session lifetime, or sessions end early.
  `authz check` warns when it is shorter.
- `upstream`: at least `upstream_token_ttl`, and apps should refetch the
  JWKS more often than the rotation period. The gateway publishes the next
  key a whole period before it signs, so an app that refetches once a period
  never sees an unknown key. `authz check` warns about a period under the
  5-minute JWKS cache and an overlap under the token lifetime.
- `agent`: at least the longest agent token lifetime in the agents config's
  tokens section. `authz check` warns when it is shorter.
- `client-*`: the gateway's keys for `private_key_jwt` client
  authentication towards providers. A ring is added the first time the
  gateway configuration has a provider with `client_auth:
  "private_key_jwt"` signing with its algorithm (`client_key_alg`: ES256,
  the default, RS256 or EdDSA), and its keys are published at
  `/jwks/client`; register that URL as the client's JWKS URL at the
  provider. Assertions live one minute, so any overlap covers them; what
  matters is that the provider refetches `/jwks/client` at least once a
  rotation period, because the next key is published a whole period
  before it signs. A provider that takes uploaded keys instead of a URL
  needs a period of `0s` and a new upload before each manual rotation.
  Without a keys file a `private_key_jwt` provider is refused.

### Moving to a key ring file

The first start with a keys file creates the file (mode 0600) and its
rings. A ring the file lacks starts from the configured keys when they are
set: the first key stays current and the others are retired for the
overlap. So the move signs nobody out, refuses no agent token and leaves
apps with the JWKS keys they cached. Consistency tokens are the exception:
`GRANTD_TOKEN_KEY` and `GRANTD_KEYS_FILE` cannot both be set, so tokens
issued under the old key are refused after the move, and clients read again
without them.

Once the file holds a ring, the configured keys are ignored and a warning
says they can be removed. `keys_file` and the rotation settings apply on
restart.

```console
$ export WICKET_KEYS_FILE=/var/lib/authz/keys.json WICKET_COOKIE_KEYS=...   # first start: seeds the rings
$ authz check -config authz.json                                          # checks the file and the policies
$ authz gateway
{"level":"INFO","msg":"starting the ring from cookie_keys","keys_file":"/var/lib/authz/keys.json","ring":"session","keys":1}
```

### One file per process

A ring file belongs to one process. Under `authz run`, every part naming the
same path shares one set of rings, rotated and saved once; point serve,
gateway and mcp at one file there. Separate processes need separate files:
before each save a process checks that the file still holds what it last
read or wrote, and if another process has changed or removed it, the save is
refused and logged (`key ring check failed; the rings keep their keys`). The
running rings keep their keys and verify as before, but they stop rotating
until the process restarts on its own file.

Rings are per process. Replicas of one part behind a load balancer do not
share a ring file, so a cookie sealed by one replica does not open on
another. Run replicas on configured keys (the same `WICKET_COOKIE_KEYS` and
so on everywhere) and rotate them by hand as above.

### What to watch

Each rotation is logged at info, with the ring and, for signing rings, the
new key id:

```
{"level":"INFO","msg":"key ring rotated","subcommand":"gateway","keys_file":"/var/lib/authz/keys.json","ring":"upstream","signing_kid":"..."}
```

Alert on `key ring check failed; the rings keep their keys` (the file could
not be saved) and on `refreshing the published keys failed` (the gateway
could not rebuild its JWKS). A process restarted inside the overlap reads
the saved file and keeps every retired key it held.

### Retiring a compromised key

There is no command yet to drop a single key from a running process. Stop
the process (every part, under `authz run`), then either:

- delete the key's entry from its ring's `previous` list in the file, if
  the key has already been retired: credentials it issued are refused from
  the restart on; or
- delete the whole ring from the file: on restart it is created with fresh
  keys, and every credential that ring protects is refused (everyone signs
  in again, agents get new tokens, apps refetch the JWKS). Unset the
  configured keys first, or the new ring starts from them again.

The file is JSON (`{"version":1,"rings":[...]}`); a file that no longer
matches its keys is refused at start with the reason. Check it with
`authz check -config` before starting.

### Verified end to end

`TestRunRotatesEveryKey` (cmd/authz/keyrotation_test.go) runs `authz run`
with serve, the gateway and mcp on one keys file, every ring rotating each
second with a four-second overlap, for six seconds. Meanwhile clients sign
in over SAML, call forward-auth with session cookies sealed up to 2.5 s
earlier and verify each upstream token against a JWKS fetched at most a
period earlier. Other clients write relationships and check them with the
consistency token of the write, held up to 2.5 s, and call tools through mcp
with agent tokens minted from the file up to 2.5 s earlier. Every ring
rotates several times, about half of all requests use a credential from a
key that has since stopped signing, and no request fails (a run on a
development machine: 23,064 forward-auths, 40,859 checks and 37,353 MCP
calls). With the overlap cut to one second, the same test fails within two
seconds with refused cookies and consistency tokens.

### Admin tokens and the audit signing key

Credentials that are not on a key ring rotate with an overlap you set: the
new value is put in force beside the old one, the old one keeps working
until a time you give, and from then on it is refused without a reload or
restart.

- **The mcp break-glass token.** Set the new token in
  `TOOLGATE_ADMIN_TOKEN` (or `AUTHZ_MCP_ADMIN_TOKEN`, or `$.mcp.admin_token`),
  the old one in `TOOLGATE_ADMIN_PREVIOUS_TOKEN` (`_FILE`, or
  `$.mcp.admin_previous_token`), and its end in RFC 3339 in
  `TOOLGATE_ADMIN_PREVIOUS_UNTIL` (`$.mcp.admin_previous_until`), then
  restart. The start logs `previous admin token accepted until the overlap
  ends`, or warns that it has ended already.
- **Each administrator's token.** In the agents config, move the old
  digest to `previous_token_sha256`, put the new one in `token_sha256` and
  the end in `previous_until`; it applies on reload:

  ```json
  {"id": "carol", "token_sha256": "<new>", "roles": ["approver"],
   "previous_token_sha256": "<old>", "previous_until": "2027-01-08T00:00:00Z"}
  ```

- **The audit signing key.** Generate a new key with `authz audit keygen`,
  put it in `AUTHZ_AUDIT_SIGNING_KEY` (or `_FILE`) on every process writing
  the log, the old key's public half in `AUTHZ_AUDIT_PREVIOUS_KEY` and the
  end in `AUTHZ_AUDIT_PREVIOUS_KEY_UNTIL`, then restart them. Until the end,
  the checkpoint the old key signed still stops a start on a log cut at its
  end, and retention still removes the segments the last checkpoint
  exported under the old key covers. Each open signs the log again with the
  new key, so export once under the new key (`POST /admin/audit/export`)
  before the overlap ends: after it, retention removes nothing until an
  export under the new key. Auditors check older checkpoints with the old
  public key, as before (`authz audit verify -key OLD -checkpoint NOTE`).

During an overlap every admin request made with an old token is counted in
`toolgate_admin_previous_token_total{admin}` and logged at warning level
with the administrator's id, so you can see who has still to switch. An old
token presented after the end is a 401, counted in
`toolgate_admin_expired_token_total{admin}`. Remove the previous values
once the overlap is over. A token that leaked is not rotated with an
overlap: replace it and leave the previous value unset.

### The audit argument key

`authz mcp` never writes a call's arguments to the audit log. Each record
carries `args_hmac` instead: an HMAC-SHA256 of the arguments under
`TOOLGATE_AUDIT_KEY`. Records with the same arguments have the same digest,
and the values cannot be recovered from the log by guessing. Name the key
with `TOOLGATE_AUDIT_KEY_ID` (or `AUTHZ_MCP_AUDIT_KEY_ID`,
`$.mcp.audit_key_id`): 1 to 64 letters, digits, `.`, `_` or `-`, such as
`2027-01`. Every record with a digest then also says which key it is under
in `args_key`.

To rotate the key, give it a new value and a new id, move the old one to
`TOOLGATE_AUDIT_PREVIOUS_KEYS` as `id:<64 hex>` (comma or newline
separated; `_FILE`, or `$.mcp.audit_previous_keys`), and restart. The
gateway only digests with the current key. It checks the previous keys at
start, and refuses a malformed list, a repeated id, the current id, or the
current key under another name. There is no overlap to end: keep the
previous keys for as long as you keep the records written under them.

`authz mcp audit args ARGUMENTS FILE` reads the keys from the same
variables. It prints, as JSON lines, every record whose digest is of
ARGUMENTS under the current key or a previous one. ARGUMENTS is the
arguments object the agent sent, `@file`, or `-` for standard input. The
key order and white space do not matter. A call without arguments is `{}`.
The chain is checked as the log is read, across its segments. For example,
to find every call made with the arguments an incident names:

```sh
TOOLGATE_AUDIT_KEY_FILE=/run/secrets/mcp-audit-key TOOLGATE_AUDIT_KEY_ID=2027-02 \
TOOLGATE_AUDIT_PREVIOUS_KEYS_FILE=/run/secrets/mcp-audit-previous-keys \
  authz mcp audit args '{"path":"reports/q1.txt"}' /var/lib/authz/mcp-audit.log
```

The summary on standard error says how many digests matched under each
key. Records written before the key had an id are tried under every key
given. A record that names a key you did not give cannot be checked, so the
summary counts those records and names the missing keys. It exits 0 when a
record matches, 1 when none does or the chain is broken, and 2 on bad
arguments or keys.

## Secrets in files

Every secret can be kept out of the environment in a file, as container
platforms mount secrets. In the configuration file a secret is
`{"file": "/run/secrets/name"}`; every secret variable also has a `_FILE`
spelling that names the file instead of holding the value:

| subcommand | variables |
|---|---|
| serve | `GRANTD_API_KEYS_FILE`, `GRANTD_TOKEN_KEY_FILE`, `GRANTD_REPLICATION_KEYS_FILE` |
| gateway | `WICKET_ADMIN_TOKEN_FILE`, `WICKET_COOKIE_KEYS_FILE`, `WICKET_REPLICATION_KEYS_FILE` |
| mcp | `TOOLGATE_ADMIN_TOKEN_FILE`, `TOOLGATE_ADMIN_PREVIOUS_TOKEN_FILE`, `TOOLGATE_AUDIT_KEY_FILE`, `TOOLGATE_AUDIT_PREVIOUS_KEYS_FILE`, `TOOLGATE_SIGNING_KEYS_FILE` (or `AUTHZ_MCP_…_FILE`) |
| all | `AUTHZ_AUDIT_SIGNING_KEY_FILE`, `…_AUDIT_SHIP_SECRET_FILE`, `…_AUDIT_SHIP_PREVIOUS_SECRET_FILE`, and the `AUTHZ_<SECTION>_<MEMBER>_FILE` override of every secret member |

Surrounding white space is trimmed, so a trailing newline does no harm; an
empty file, or a variable set together with its `_FILE` spelling, stops
the start.

A secret file must be a regular file (a symbolic link to one is followed,
as Kubernetes mounts secrets) that only its owner can change and other
users cannot read: mode 0600 or 0400, or 0640 or 0440 to let the service's
group read a file root owns. Group or world write, or world read, stops the
start with the file, its mode and the fix:

```
authz mcp: TOOLGATE_ADMIN_TOKEN_FILE: /run/secrets/admin: mode 0644 lets every user read the secret; chmod o-r /run/secrets/admin (0600 or 0640)
```

In Kubernetes, mount secrets with `defaultMode: 0440` and a pod
`securityContext.fsGroup` the process runs under (or `defaultMode: 0400`
with the process's own user), since the default of 0644 is refused. Docker
swarm mounts secrets 0444 unless a service's `secrets` entry sets `mode`
(0400, or 0440 with a `gid`); Compose without swarm bind-mounts the file
from the host, so set its mode there. On Windows only the regular-file
check applies.

## Configuration changes

`authz serve`, `authz gateway` and `authz mcp serve` started with `-config
file` (or `AUTHZ_CONFIG`) watch the file and the secret files it references
(`*_file` fields) once a second and apply a change within a second or two.
What applies live:

- serve: API keys and the log level;
- gateway: providers, apps, cookie keys (without a keys file) and the log
  level;
- mcp: the agents config, the policy, signing keys (without a keys file)
  and the log level.

Anything else is logged as applying on restart. A file that is half written,
fails its schema or fails a part's checks is refused: the error is logged
with its JSON path, and the process keeps the configuration it had, so no
request fails. Fix the file and the next poll applies it. `authz check
-config file` runs the same checks before you deploy a change, and `-online`
also fetches each provider's metadata.

SIGHUP reloads the gateway's configuration and the MCP policy at once,
under `authz run` too.

## Releases

A release is the tag's GitHub release and the image
`ghcr.io/laiwf94/authz:<version>` (linux/amd64 and linux/arm64). The
release holds, for Linux, macOS and Windows on amd64 and arm64:

- `authz_<version>_<os>_<arch>.tar.gz`: the binary, `LICENSE` and
  `README.md`;
- `authz_<version>_<os>_<arch>.spdx.json`: an SPDX 2.3 bill of materials
  for that binary: its SHA-256 and build settings, the Go toolchain and
  every module linked into it, with package URLs and go.sum hashes;
- `SHA256SUMS`: the digest of every other file;
- `SHA256SUMS.minisig`: an Ed25519 signature of `SHA256SUMS` by the
  release key, in minisign's format (over the file's BLAKE2b-512 digest),
  with a trusted comment the signature also covers:
  `timestamp:<commit time>	file:SHA256SUMS	hashed	release:authz <version>`.

An authz you already trust checks a download with the release keys built
into it: the signature and the release it names, that every file
`SHA256SUMS` lists belongs to that release, each file's digest, and that
the binary in each archive is the one its bill of materials describes.
Give `-version`, or a correctly signed older release passes too (reported
by its version). Name files to check only those; `-key` takes a public key
file or its base64 line instead of the built-in keys.

```console
$ authz verify-release -version v1.2.3
OK authz_v1.2.3_darwin_amd64.spdx.json
OK authz_v1.2.3_darwin_amd64.tar.gz
...
OK authz v1.2.3, built from a commit of 2026-12-20T10:31:05Z, signed by key 8F7B72EFE5DCB669; 12 of 12 files verified, 6 binaries match their bills of materials
$ authz verify-release -version v1.2.3 authz_v1.2.3_linux_amd64.tar.gz
```

It prints `FAIL <file>: <reason>` for each file that does not match and
exits 1; a bad signature, an untrusted key or another version fails the
whole release before any file is read.

A machine without authz checks the same signature with minisign, and the
files with `sha256sum`, then the provenance (the attestation names the
workflow run and the commit that built it):

```console
$ minisign -Vm SHA256SUMS -P <release public key>
Signature and comment signature verified
Trusted comment: timestamp:1797762665	file:SHA256SUMS	hashed	release:authz v1.2.3
$ sha256sum -c SHA256SUMS --ignore-missing
authz_v1.2.3_linux_amd64.tar.gz: OK
$ gh attestation verify authz_v1.2.3_linux_amd64.tar.gz --repo laiwf94/authz
$ gh attestation verify oci://ghcr.io/laiwf94/authz:v1.2.3 --repo laiwf94/authz
```

### Checking a release on a clean machine

`scripts/verify-release-clean.sh DIST VERSION KEY.pub...` does all of
that on one machine, as a new user would: it needs only the downloaded
files, the public keys, a shell and `tar` (and minisign, if installed). It
checks every digest with the system's own `sha256sum` or `shasum`, the
signature with minisign and the trusted comment's release, then unpacks
the authz binary for the machine it runs on into an empty directory and
runs `authz version` and `authz verify-release -version VERSION` from an
empty directory with an empty `HOME` (with `AUTHZ_BUILTIN_KEYS=1`, against
the keys built into the binary instead of `-key`). Last, it damages copies
of the release (one byte added to an archive, one digest changed in
`SHA256SUMS`, the signature removed) and asks for another version, and
fails unless each is refused with exit 1 and the reason.

```console
$ scripts/verify-release-clean.sh ~/Downloads/authz v1.2.3 internal/platform/release/keys/*.pub
...
OK: authz v1.2.3 verified on a clean darwin/arm64 machine
```

The release workflow's `clean-machine` job runs it on every change, on
fresh Linux (with minisign required), macOS and Windows runners that check
out only the script and the keys and build nothing: they take the files
the build job uploaded, and its public key (for a tag, the committed keys
and the binary's built-in ones). A tag is published only once all three
pass.

The release public keys are the `*.pub` files in
`internal/platform/release/keys`, built into every authz. Releases are
signed only once a key is there: a tag fails in CI unless the repository
secret `AUTHZ_RELEASE_SIGNING_KEY` is set, and the released binary then
checks its own release with its built-in keys, so a tag whose key is not
built in is not published. To set up or rotate the key:

```console
$ go run ./cmd/authz-release keygen -out release-2027
key 8F7B72EFE5DCB669
secret key: release-2027.key (keep it secret; it is not encrypted)
public key: release-2027.pub
$ cp release-2027.pub internal/platform/release/keys/   # commit this
$ # store the whole of release-2027.key as AUTHZ_RELEASE_SIGNING_KEY, then delete the file
```

A rotation adds the new public key while the old one stays, releases once
so that the next authz trusts both, then switches the secret; the old key
file is removed once no supported release is signed with it. A signature
names its key by id, so `authz verify-release` picks the right key among
several. `authz-release -sign-key FILE` refuses a key file readable by
group or others and checks the new signature before writing it; Ed25519
is deterministic, so the same key and commit give the same signature.
Every other change in CI is signed with a key made for that run and
checked the same way.

The image runs the archived linux binary unchanged
(`deploy/release.Dockerfile`), so its `/authz` has the digest the SBOM of
that archive names.

Every build is reproducible. `cmd/authz-release` builds with the module's
toolchain, `CGO_ENABLED=0`, `-trimpath`, an empty build ID and every
variable that changes code generation fixed (`GOAMD64=v1`, `GOARM64=v8.0`
and the like), and dates every archive entry and SBOM by the commit
(`SOURCE_DATE_EPOCH`). To rebuild a release from its tag and compare it
with the published files:

```console
$ git checkout v1.2.3
$ go run ./cmd/authz-release -version v1.2.3 -out /tmp/dist -reproduce
$ (cd /tmp/dist && sha256sum -c /path/to/downloaded/SHA256SUMS)
```

`-reproduce` itself builds every target a second time from a worktree of
the commit at another path with an empty build cache and fails unless both
are identical byte for byte. The release workflow
(`.github/workflows/release.yml`) does this, and builds and checks the
multi-arch image, on every change; on a tag it also attests and publishes.
Every action the workflows use is pinned to a commit SHA, which
`scripts/actions-pinned.go` checks in CI, and govulncheck runs on every
change and before every release.
