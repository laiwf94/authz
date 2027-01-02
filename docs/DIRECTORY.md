# The user directory

authz keeps users, groups and their passwords per tenant, for deployments
with no upstream identity provider of their own (roadmap
[#94](https://github.com/laiwf94/authz/issues/94)). The directory itself is
`internal/authn/directory`, and passwords are `internal/authn/password`.

## Managing users and groups

The gateway's admin listener (the admin token when one is set) keeps
each tenant's directory. `{tenant}` is `default` without tenancy:

```sh
A=http://127.0.0.1:4181/admin/tenants/default
H='Content-Type: application/json'

# Groups nest: everyone in devs is in eng too.
curl -sX POST $A/groups -H "$H" -d '{"id":"eng","display_name":"Engineering"}'
curl -sX POST $A/groups -H "$H" -d '{"id":"devs"}'
curl -sX PUT  $A/groups/eng/members/group/devs

# A user with a password, and one with a hash from another system.
curl -sX POST $A/users -H "$H" -d '{"id":"u-alice","username":"alice",
  "email":"alice@example.com","email_verified":true,"password":"..."}'
curl -sX POST $A/users -H "$H" -d '{"username":"bob","password_hash":"$2b$12$..."}'
curl -sX PUT  $A/groups/devs/members/user/u-alice
```

| Call | Does |
| ---- | ---- |
| `POST /users` | Creates a user: `username` (required), `id` (a random one when left out), `email`, `email_verified`, `display_name`, `disabled`, `attributes`, and either `password` or `password_hash`. 201 with the user and how its password is stored. The password is checked before anything is written, and a user whose password then cannot be stored is removed again, so a create makes both or neither. |
| `GET /users?after=&limit=` | A page of users by ID (100, at most 1,000) and `next`, the `after` of the next page, empty after the last. |
| `GET /users/{id}` | The user, `groups` (every group it is in, through nested groups, as a sign-in sees them) and `password`: `algorithm`, `digest` for PBKDF2, `imported`, `current` (argon2id with the tenant's parameters) and `updated`, or `null` without one. Never the hash. A user who accepted documents at [registration](#registration) has `consents`, each `id`, `version` and `given`. |
| `PATCH /users/{id}` | Changes the members the body names; `attributes` replaces them all. A new email address is unverified unless the body says otherwise. |
| `DELETE /users/{id}` | Deletes the user, its password, its consents and its memberships. |
| `PUT /users/{id}/password` | `{"password": "..."}` hashes and stores a new password; `{"hash": "..."}` imports one in any format the store reads (argon2id, argon2i, bcrypt, scrypt, PBKDF2 in PHC, passlib or Django form), replaced at the user's next sign-in. |
| `DELETE /users/{id}/password` | The user can no longer sign in with a password. Its hash stays in the user's password history. |
| `GET /password-policy` | The tenant's [password policy](#password-policy): `policy` (`min_length`, `max_length`, `history`) and `source`, `tenant` for its own or `gateway` for `passwords.policy`. |
| `PUT /password-policy` | Gives the tenant a policy of its own: `{"min_length": 15, "max_length": 64, "history": 5}`. A member left out takes its default (8, 128, 0), not the gateway's. |
| `DELETE /password-policy` | The tenant goes back to the gateway's policy. |
| `POST /groups`, `GET /groups`, `GET /groups/{id}`, `DELETE /groups/{id}` | Groups: `id`, `display_name`, `description`, `attributes`; one group comes with its direct `members`, each `user:<id>` or `group:<id>`. |
| `PUT /groups/{id}/members/{user or group}/{member}`, `DELETE ...` | Adds a user or a nested group, or removes it. Adding one already there is not an error; a nesting that would make a cycle is 409 `nesting_cycle`, one deeper than 8 groups 409 `nesting_too_deep`. |

Refusals say why: 400 `invalid_argument`, `attributes_invalid` (the
tenant's attribute schema), `unsupported_hash` or `hash_too_costly` (an
imported hash whose cost is beyond the store's limits, such as bcrypt
above 16), a password policy's reason (`password_too_short`,
`password_too_long`, `password_matches_user`, `password_breached`,
`password_reused`), 404 `not_found`, 409 `already_exists` for a taken ID,
username or email address, and 503 `breach_check_unavailable` when the
breached-password data cannot be read and the check fails closed. A
tenant that does not exist is 404 `tenant_not_found`. A follower answers
reads with 404, since it keeps no directory, and refuses writes with 409,
as it does every admin write.

Each change is audited as `authn.directory_written` (`kind` user, group,
member, password or password_policy; `op` create, update, delete, add,
remove, set or import, with the algorithm of an imported hash), and each refusal as
`authn.directory_request_rejected` with its reason. Neither a password
nor a hash is ever logged or audited.

Disabling or deleting a user stops its sign-ins at once. Sessions it
already has last until they expire or are revoked with
`POST /admin/sessions/revoke {"subject": "<user ID>", "provider": "<password provider>"}`.

Every password a call sets is held to the tenant's
[password policy](#password-policy) first; an imported hash is not, since
its password is not known.

`TestDirectoryEndToEnd` (`cmd/authz`) runs all of this through the built
binary: `authz gateway` with a data directory and a password provider,
users and nested groups made through these calls, one with a password and
one with an imported bcrypt hash, both signing in on the hosted page and
let into an app that needs the outer group, the bcrypt hash replaced by
argon2id at its first sign-in, everything still there after a restart,
and new argon2id parameters moving a user's hash to them at the next
sign-in. It holds the calls to `passwords.policy` with a local breach
file: a short password, one that is the username or email address, a
breached one and a user's current one are each refused with their
reason, and a tenant's own policy replaces the configuration's and
survives the restart. It checks no log line holds a password or a hash.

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

## Registration

A password provider can let people make their own account. Its
`registration` member turns it on, and the provider's sign-in form then
links to a registration form for the same app and return address
(`GET /register/{provider}?app=&rd=`):

```json
{"id": "local", "type": "password", "display_name": "Example",
 "registration": {
   "email": "required",
   "display_name": "optional",
   "fields": [
     {"attribute": "company", "label": "Company", "required": true},
     {"attribute": "plan", "label": "Plan"}
   ],
   "consents": [
     {"id": "terms", "version": "2026-12", "label": "I accept the terms of service",
      "url": "https://example.com/terms", "required": true},
     {"id": "marketing", "version": "v1", "label": "You may email me offers"}
   ],
   "min_fill_time": "2s",
   "challenge": {"type": "turnstile", "site_key": "0x4AAAAAAA...", "secret_env": "TURNSTILE_SECRET"}
 }}
```

| Member | Default | Says |
| ------ | ------- | ---- |
| `email` | `required` | Whether the form asks for an email address: `required`, `optional` or `off`. |
| `display_name` | `optional` | The same for a full name. |
| `fields` | none | Up to 32 custom attributes the form asks for, each a user attribute of the tenant's [attribute schema](#managing-users-and-groups), with a `label` (the attribute's name by default) and `required`. The schema gives each field its form: a string with an `enum` is a choice, a `boolean` a checkbox, an `integer` or `number` a number, `strings` a comma-separated line, and other strings a line of text with the schema's `max_length`. An attribute of a tenant with no schema is a line of text. |
| `consents` | none | Up to 8 documents to accept, each with an `id` (lower case), the `version` shown, a checkbox `label`, an optional https `url` and `required`. |
| `min_fill_time` | 2s | The least time, at most 1m, between showing the form and posting it. |
| `challenge` | none | A third-party bot check: `type` `turnstile`, `hcaptcha` or `recaptcha` (the v2 checkbox), `site_key`, the secret from `secret_env` or `secret_file`, and optionally `verify_url` (https) and `timeout` (default 5s, at most 30s). |

The username is always asked for (letters, digits and `.` `_` `-` `@`
`+`, as the admin API takes), and so is a password, held to the tenant's
[password policy](#password-policy) and the
[breached-password check](#breached-passwords) before anything is
written.

A posted form is checked in this order, and the first problem is what
the form, shown again, says; it keeps what was typed but the password:

1. **Bot checks.** Every form carries a honeypot, a field placed out of
   sight and out of the tab order that people leave empty: a form that
   fills it in, or that is posted sooner after it was shown than
   `min_fill_time`, is refused (`challenge_honeypot`,
   `challenge_too_fast`). The time the form was shown is kept in its
   sealed login cookie, so a client cannot claim it waited. Then the
   `challenge`, if there is one: the page loads the provider's script,
   which puts a token in the form, and the gateway asks the provider's
   siteverify endpoint about it with the secret and the client's address.
   No token is `challenge_missing`; a token the provider refuses, or one
   it issued for another host name, `challenge_rejected`; a provider that
   cannot be asked refuses the form with 503 `challenge_unavailable`,
   since a check that cannot run must not pass. The honeypot comes first,
   so the bots it catches cost no call to the provider.
2. **Fields**: the username, email address and full name, then each
   custom field, read as its attribute's type (`field_missing`,
   `field_invalid`, with the field in the audit record).
3. **Consents.** A required document not accepted is `consent_missing`.
   Each checkbox posts the version the form showed, and the version
   recorded is the one the user saw: if the configuration moved to
   another version while the form was open, the form is refused
   (`consent_outdated`) and shown again with the new one.
4. **Password**: the policy's reason, such as `password_too_short` or
   `password_breached`, or 503 `breach_check_unavailable` when the
   breach check fails closed.
5. **The account.** The user and its consents are written in one commit,
   then the password; one that cannot be stored removes the user again,
   so a registration makes both or neither. A taken username is 409
   `username_taken`; a taken email address 409 `email_taken`; an
   attribute the schema refuses `field_invalid`.

The new user is then signed in, as a password sign-in would sign it in,
and sent on to the app. Its email address is unverified, so it is left
out of the session, as it is for any unverified address, until the user
follows the link the gateway mails it ([below](#email-verification-and-change-of-address)). The
user's record keeps each consent it gave as `id`, `version` and the time
it was `given`, which `GET /users/{id}` shows.

Each registration is audited as `authn.user_registered` (the new user as
actor, the provider and app, the consents as `id@version` and the
challenges passed) and each refusal as `authn.registration_rejected` with
its reason and field; neither holds the password.
`wicket_registrations_total{result,reason}` counts both. The form is
bound to the browser by the same sealed, single-use login cookie as the
sign-in form, so a form posted from another site, from another browser or
twice is refused, and the per-address `login_rate` limits both pages.

A registration page carries its own Content-Security-Policy: the page's
stylesheets by hash and, with a `challenge`, the provider's origins for
scripts and frames (and for hCaptcha, styles and connections). Every
other page still allows no script at all.

Registration tells whether a username or an email address is taken, as
the admin API does; making taken addresses look the same as new ones is
part of verification.

## Email verification and change of address

The gateway proves that a directory user holds an email address by
mailing it a link. It sends two kinds:

- a **verification link** for the address the user has, mailed when a
  registration gives one and whenever the user asks for a new one; it
  marks the address verified, and from the user's next sign-in the
  session carries it (an unverified address is never in a session);
- a **change-of-email link** for a new address the user asks for; it
  moves the user to that address, verified, and the old address is told
  of the change.

Links are on when the gateway has somewhere to send mail and a From
address, `WICKET_MAIL_FROM` (`mail_from` in the configuration file's
gateway section), such as `Example <no-reply@example.com>`. Mail goes
either to a submission server, through a queue kept in the store (see
"Email delivery" below), or to a pickup directory: `WICKET_MAIL_DIR`
(`mail_dir`) names a directory that each message is written to as an
`.eml` file (RFC 5322, UTF-8, quoted-printable, readable only by the
gateway's user), for a mail transfer agent or a mail catcher to pick up.
Without either no link is sent and the pages below answer 404. A change
to any mail setting applies when the gateway restarts.

A link is `{public_url}/verify-email?token=...`, always at the tenant's
configured public URL, never the Host or X-Forwarded-Host of the request
that asked for it, so a forged header cannot send a user's link to
another site. Opening it shows what it will do and a button; only the
button's POST uses it, because mail scanners and link previews fetch
links nobody clicked.

| | Verification | Change of address |
| --- | --- | --- |
| Works for | 24 hours | 1 hour |
| Sent to | the user's address | the new address |
| Refused when | used, replaced, expired, or the user's address changed since (`email_stale`) | used, replaced, cancelled, expired, or another account took the address since (`email_taken`) |

The token is sealed with the gateway's cookie key ring for its purpose,
so it cannot be forged, or moved to another user, tenant or purpose. It
also carries a random secret of 32 bytes, of which only the SHA-256 is
stored, in one row per user and purpose: someone who can read the store
cannot make a working link, and a new link of a kind replaces the last,
which stops working. Using a link deletes its row in the same commit that
verifies or moves the address, so of two uses of one link exactly one
succeeds; a change also drops any verification link left for the old
address. Rotating the cookie keys out, or deleting the user, ends its
links. A refused link reads the same whatever is wrong with it, but for
an expired one: `invalid_link` covers tampered, replaced, used, cancelled
and other tenants' links alike.

### The account email page

A user signed in with a password provider manages its address at
`GET /account/email`: it shows the address and whether it is verified,
any change waiting for its link (which it can cancel), a button to send a
new verification link, and a form to change the address. Each form posts
to `POST /account/email` with a CSRF token bound to the session, and only
from the gateway's own origin.

- **A new verification link** (`action=resend`) is refused within a
  minute of the last one (429 `too_soon`, with Retry-After), so the form
  cannot flood a mailbox.
- **A change** (`action=change`, `new_email` and `password`) needs the
  current password, checked under the same lockout as a sign-in, since a
  session left open must not be enough to move the account's mail, and
  with it its recovery, elsewhere. A wrong password is
  `bad_credentials` and counts towards the lockout. Then the page says
  "If that address can be used, we sent a link to it" whether or not
  another account holds the address: it mails no link then, but does not
  say so, so the form tells nobody which addresses have accounts.
- **Cancelling** (`action=cancel`) withdraws a waiting change; its link
  stops working.

Each link followed is audited as `authn.email_confirmed` (the purpose,
the address and, for a change, the previous one) and each refusal as
`authn.email_request_rejected` with its kind (`link`, `resend` or
`change`) and reason. `wicket_emails_total{kind,result}` counts the
messages handed to the sender, `wicket_email_links_total{result,reason}`
the links followed and `wicket_email_requests_total{kind,reason}` the
requests refused. A registration whose verification link cannot be sent
still stands; the failure is logged and counted, and the user can ask for
another link.

## Password reset and magic links

A password provider with a `recovery` member lets its users get back into
their account by email: a **reset link** to choose a new password and,
with `magic_link`, a **magic link** that signs them in without one.

```json
{"id": "local", "type": "password", "display_name": "Example",
 "recovery": {"magic_link": true, "requests_per_hour": 10}}
```

The links need the mail settings of the section above; without them the
sign-in form offers neither and the pages answer 404. The sign-in form
then links to "Forgot your password?" (`GET /reset/{provider}`) and, with
`magic_link`, "Email me a sign-in link" (`GET /magic/{provider}`), each
carrying the app and return address of the sign-in. Both ask for a
username or an email address, on a form bound to the browser by a
sealed, single-use cookie like the sign-in form's.

**Asking for a link tells nobody which accounts exist.** Once the form is
checked and the client address is within its limit, the answer is "If an
account matches ..., we sent a link to its email address" whatever the
name, and it is given before the user is even looked up: the link is made
and mailed after the answer, so how long the answer takes says nothing
either. A name that is no one's, a disabled user, a user without an
address and a second request within a minute all get that page and no
mail, and each is audited (`no_account`, `user_disabled`, `no_email`,
`too_soon`). Requests are limited per client address and provider to
`requests_per_hour` (10 by default, at most 1,000), in a burst or spread
over the hour; beyond it the form says so (429 `rate_limited`, with
Retry-After). One user gets at most one link of each kind a minute
whatever the address, so the form cannot flood a mailbox.

| | Reset link | Magic link |
| --- | --- | --- |
| Works for | 30 minutes | 15 minutes |
| Opens | `GET /reset-password?token=`, a form for the new password | `GET /magic-link?token=`, a button to sign in |
| Used by | `POST /reset-password` with `token`, `password` and `confirm` | `POST /magic-link` with `token` |
| Then | the password is changed, every session of the user ends, its sign-in lockout is cleared and its address is told | the user is signed in with a new session and sent where the sign-in was going |

Both are built like the email links above: sealed for their purpose with
the cookie key ring (a reset link is never taken for a magic link or an
email link, nor the other way round), carrying a 32-byte secret of which
only the SHA-256 is stored, one row per user and purpose, at the tenant's
configured public URL whatever Host the request named, and used only by
the POST of the page the link opens, since mail scanners fetch links.
Opening a link uses nothing up, so it can be opened on any device.
Either link is refused once it is used, replaced by a newer one, past its
time, when the user has been disabled since (`user_disabled`), or when the
user's address changed since it was sent (`email_stale`), and a magic
link also when the provider or the app no longer offers it. Using either
verifies the address it was mailed to, since only its mailbox could
follow it.

A reset holds the new password to the tenant's password policy (length,
names, breached passwords and history) and stores it **in the commit that
uses the link up**: of two uses of one link exactly one succeeds, and a
password the policy refuses, or two passwords that differ, leave the link
working for another try. The reset also ends the user's magic link, then
ends every session of the user made through a password provider, at the
tenant's address and at each of its organizations' addresses open in this
process, clears the lockout counter of its username so the new password
works at once, and mails the address that the password was changed. It is
audited as `authn.password_reset` with the number of sessions it ended.

A magic link signs in the user it was mailed to, with a new session whose
authentication time is the moment of use, through the same path as a
password sign-in, so the app's access rules apply and the sign-in is
audited as `authn.login_succeeded`. It is not bound to the browser that
asked for it: it works from the phone that opened the mail.

Refused links and requests are audited as `authn.email_request_rejected`
with kind `reset`, `magic` (requests), `reset_link` or `magic_link`
(links). `wicket_emails_total` counts the `password_reset`,
`magic_link` and `password_changed` messages,
`wicket_email_links_total{reason="reset"|"magic"}` the links used and
`wicket_email_requests_total{kind="reset"|"magic"}` the requests that
sent nothing.

## Email delivery

With `WICKET_SMTP_ADDR` (`smtp_addr`), `host:port`, the gateway delivers
its mail to that submission server itself, with Go's `net/smtp`, instead
of writing files for another program. It needs a store (`data_dir` or a
tenancy section), since that is where the queue lives, and it cannot be
set together with `mail_dir`.

| Variable | Member | Meaning |
| --- | --- | --- |
| `WICKET_SMTP_ADDR` | `smtp_addr` | the server, such as `smtp.example.com:587` |
| `WICKET_SMTP_SECURITY` | `smtp_security` | `starttls` (the default): connect, then upgrade with STARTTLS before anything is sent, and refuse a server that does not offer it; `tls`: TLS from the start (port 465); `none`: in the clear, only to a relay on a loopback address |
| `WICKET_SMTP_USERNAME`, `WICKET_SMTP_PASSWORD` | `smtp_username`, `smtp_password` | sign in with AUTH PLAIN, which is only ever sent over TLS; the password can come from `WICKET_SMTP_PASSWORD_FILE`, or an `env` or `file` secret in the section |
| `WICKET_DKIM_DOMAIN`, `WICKET_DKIM_SELECTOR`, `WICKET_DKIM_KEY_FILE` | `dkim_domain`, `dkim_selector`, `dkim_key_file` | sign every message with DKIM, all three or none |

The server's certificate is verified against the system's roots for the
host of `smtp_addr`, with TLS 1.2 at least. Nothing is sent, not even the
envelope, before TLS is up unless `smtp_security` is `none`.

**The queue.** A message is encoded, signed and written to the store in
the rows of its tenant (`"d"` rows of the directory space, keyed by when
it is next tried) before the request that sent it answers, so a
registration or a reset request never waits for the mail server, and a
message queued is not lost when the gateway stops: the next start
delivers it. A worker delivers each message at once, and after a failure
tries again after 1, 2, 4... minutes, at most an hour apart. A message
the server refuses for good (a 5xx reply, such as an unknown recipient)
is dropped at once; one still failing after 24 hours is dropped then.
Each failed try keeps its error with the message and is logged
(`mail not delivered`, with the tenant, kind, message ID, attempts and
result); `wicket_email_deliveries_total{kind,result}` counts every try
by result: `delivered`, `retry`, `rejected` or `expired`. Delivery is at
least once: a gateway that stops after the server took a message but
before it recorded that sends it again on its next start. A follower,
whose copy of the store cannot be written, queues and delivers nothing;
deleting a tenant deletes its waiting mail.

**DKIM.** The key file holds a PEM private key: RSA of at least 1,024
bits (2,048 recommended; PKCS #1 or #8), or Ed25519 (PKCS #8). It is
read at start, and a key that is missing or unusable stops the start.
Each message is signed as it is queued with `rsa-sha256` (RFC 8301) or
`ed25519-sha256` (RFC 8463), relaxed canonicalization for the header and
the body, over From, To, Subject, Date, Message-ID, MIME-Version,
Content-Type, Content-Transfer-Encoding and Auto-Submitted. Each of
those is listed once more than the message has it, so a relay cannot
add a second From or Subject that a reader would see instead. Publish
the public key as a TXT record at `{selector}._domainkey.{domain}`:

```
s2027._domainkey.example.com. IN TXT "v=DKIM1; k=ed25519; p=<base64 public key>"
```

For an RSA key, `p=` is the base64 of the DER public key
(`openssl rsa -in dkim.pem -pubout -outform der | base64 -w0`); for an
Ed25519 key it is the 32 raw bytes of the public key. The
canonicalization and hashing are tested against the example signatures
of RFC 8463, appendix A, for both algorithms.

## Email templates and languages

Every email to a directory user is written from a template in
`internal/authn/mail/templates`, one file per language with a subject
and a plain-text body for each kind of message: `verify_email`,
`change_email`, `email_changed`, `password_reset`, `magic_link` and
`password_changed`. There are 20 built-in languages: Arabic (`ar`), Czech
(`cs`), Danish (`da`), German (`de`), English (`en`), Spanish (`es`),
Finnish (`fi`), French (`fr`), Indonesian (`id`), Italian (`it`),
Japanese (`ja`), Korean (`ko`), Norwegian Bokmål (`nb`), Dutch (`nl`),
Polish (`pl`), Portuguese (`pt`), Russian (`ru`), Swedish (`sv`),
Turkish (`tr`) and Simplified Chinese (`zh`). A test writes every kind
in every language and checks that each names the account, the addresses,
the link and when it expires, or for a notice the time of the change,
and that it is not the English text.

**Which language.** A message is written in the first language that
fits of: the account's `locale` attribute (a language tag such as
`pt-BR`, as OpenID Connect's claim of that name), then the languages the
request that causes the message accepts (its `Accept-Language`, by
quality), then `WICKET_MAIL_LANGUAGE` (`mail_language`), `en` by
default, which must be a built-in language. A tag fits a language the
templates have exactly or once subtags are cut from its end (`de-CH`
takes `de`, `zh-Hans-CN` takes `zh`), as RFC 4647's lookup does. Dates
are in UTC; English writes them as `9 Jul 2031 13:45 UTC`, the others as
`2031-07-09 13:45 UTC`.

**Overrides.** `WICKET_MAIL_TEMPLATES` (`mail_templates`) names a
directory of templates that replace built-in ones, block by block:

```
templates/
  en.tmpl          every tenant, in English
  pt-BR.tmpl       every tenant, in a language not built in
  acme/de.tmpl     tenant acme only, in German
```

A file defines any of the blocks `<kind>.subject` and `<kind>.text` with
Go's `text/template` and nothing else; whatever it leaves out comes from
the next layer: the file for every tenant, then the built-in template of
its language, then that of `mail_language` (for a language that is not
built in). For example, to put the product's name in the verification
subject for every tenant:

```
{{define "verify_email.subject"}}Confirm your email address for Example{{end}}
```

A template sees `.Name` (the display name, or the username),
`.Username`, `.Email` (the address the message goes to; for a change of
address, the new one), `.Previous` (`email_changed`: the old address),
`.Link`, `.Expires` and `.At` (times, written with `.Format`, such as
`{{.Expires.Format "2006-01-02 15:04 UTC"}}`). The text is plain text:
nothing is escaped, and the subject must be one line. Every template is
written once with sample data when the gateway starts, so a file with an
unknown block, a field that does not exist, text outside a block, a
subject of more than one line, a name that is not a language tag or a
directory that is not named for a tenant stops the start with the file
and the reason, and never a message. The directory is read at start: a
change applies on restart.

## Cost of a sign-in

New passwords are hashed with argon2id. A tenant that has not chosen its
own parameters takes the gateway's, `passwords.argon2id`, and without
that member the package default: 64 MiB, 7 passes, 1 lane
(`$argon2id$v=19$m=65536,t=7,p=1$...`). That default is what
`tune-passwords` (below) finds for a 250 ms hash on the reference
machine: the 4-vCPU GitHub runner class that CI and the benchmarks run
on, where it takes 265 ms (6 passes take 227 ms). 250 ms is short enough
that a user barely notices it, and long enough that every guess costs an
attacker the same.

The memory is RFC 9106's second recommended option. The lanes are not:
Go's argon2 runs each lane on its own goroutine, so more lanes make one
sign-in on an idle machine faster, but a busy server no faster. With 4
lanes a 250 ms hash takes about a second of processor time, and a
4-core node signs in 4 users a second; with 1 lane, 16. The passes are
what is left to reach the target. Against RFC 9106's own option (3
passes over 4 lanes, 49 ms on the runner), each guess costs 7/3 as much
memory-hard work.

Hashes made before a change of parameters, including those made with
the old default (3 passes, 4 lanes), are replaced at their users' next
sign-in, like imported ones.

### Tuning for your machine

`authz gateway tune-passwords` times argon2id where it runs and prints
the member to paste into the configuration. On the reference runner:

```
$ authz gateway tune-passwords
m=65536,t=1,p=1        39.9ms
m=65536,t=2,p=1        76.2ms
m=65536,t=7,p=1        264.5ms
m=65536,t=6,p=1        226.9ms
argon2id m=65536,t=7,p=1 takes 264.5ms (median of 5) against a target of 250ms, on 4 CPUs (linux/amd64)
{"passwords":{"argon2id":{"time":7,"memory_kib":65536,"threads":1}}}
```

It follows RFC 9106, section 4: it fixes the lanes (`-threads`, 1) and
the memory budget (`-memory`, in MiB, 64), then times one and two passes.
From those it predicts the passes that reach the target (`-target`,
250ms), then times that number and its neighbours and keeps the one
closest to the target. If even one pass over the budget is slower than
the target, it halves the memory until one is not. It never goes below
OWASP's least work (7 MiB, and memory times passes of at least 35 MiB).
On a machine fast enough that 16 passes, the most, still falls short, it
says so: raise `-memory`. Run it on the machine the gateway runs on,
with nothing else busy. A slower machine than the runner, such as the
2.8 GHz Xeon in the table below, takes 355 ms with the default, and
tunes to 5 passes there.

```json
"passwords": {
  "argon2id": {"time": 5, "memory_kib": 65536, "threads": 1},
  "max_concurrent_hashes": 4
}
```

`argon2id` takes `time` (1 to 16), `memory_kib` (7168 to 1048576) and
`threads` (1 to 16) together, with memory times passes of at least 35840
KiB. `max_concurrent_hashes` is the most hashes computed at once, others
waiting their turn. It bounds the memory hashing takes to that many times
`memory_kib`: 256 MiB with the defaults on 4 cores. 0 is the number of
CPUs. Both apply when `authz gateway` starts; a reload that changes
them says so in the log.

### Numbers

`BenchmarkPasswordLogin` (`internal/authn/server`) signs in through
the hosted pages with the default parameters: the sign-in page, the form
post (lockout check, user lookup, argon2id, session) and the redirect
with a session cookie. CI holds `serial` under 500 ms, the median of five
runs, and prints the rest, with `BenchmarkMatches` and what
`tune-passwords` finds on the runner, in the Benchmark limits step.
`BenchmarkMatches` (`internal/authn/password`) checks one password
against each kind of stored hash. The runner is the CI runner (an AMD
EPYC 7763, 4 vCPUs); the Xeon is a 4-core 2.8 GHz Xeon, with
`-benchtime 4s` for the sign-ins (in shorter runs `parallel` loses some
of its rate to starting and stopping its goroutines):

| | runner | Xeon | memory |
|---|---|---|---|
| sign-in, one at a time (`serial`) | in CI's log | 354 ms | 67 MB |
| refused sign-in, unknown name, paced (`refused`) | in CI's log | 388 ms | 67 MB |
| sign-ins, all cores busy (`parallel`) | in CI's log | 9.3 a second | 67 MB each |
| argon2id, default (64 MiB, t=7, p=1) | 265 ms | 355 ms | 67 MB |
| argon2id, 64 MiB, t=5, p=1 | 194 ms | 237 ms | 67 MB |
| argon2id, RFC 9106 second option (64 MiB, t=3, p=4) | 49 ms | 46 ms | 67 MB |
| argon2id, OWASP lowest (19 MiB, t=2, p=1) | 21 ms | 28 ms | 20 MB |
| bcrypt, cost 10 | 65 ms | 66 ms | 5 KB |
| bcrypt, cost 12 | 259 ms | 265 ms | 5 KB |
| scrypt, passlib default (ln=16, r=8, p=1) | 160 ms | 163 ms | 67 MB |
| PBKDF2-SHA256, 1,000,000 rounds (Django 5.2) | 186 ms | 470 ms | 1 KB |

Each CI run prints the runner's sign-in rows. Before the default
moved to 7 passes, at 5, a sign-in took 191 ms on the runner (`serial`),
a refusal 200 ms, and it served 11 sign-ins a second with every core
busy.
Nearly all of a sign-in is the hash: the page, the form, the lockout
counters, the directory reads and the session together take a
millisecond or two. A refusal takes a little longer than a success,
because it waits for the pace of the slowest kind of hash checked in
the tenant ([above](#signing-in-with-a-password)), which is the mean plus
four deviations.

## Password policy

Every password chosen for a user (through the admin API and
[registration](#registration) now, and through reset when it comes) is held to its tenant's password
policy before it is hashed. The policy follows NIST SP 800-63B (5.1.1.2):
a length range, no composition rules (no required digits or symbols, which
NIST advises against), and refusal of passwords that are known or
guessable. The gateway's policy is `passwords.policy`, and a tenant can
have its own through `PUT /admin/tenants/{tenant}/password-policy`:

```json
"passwords": {
  "policy": {"min_length": 15, "max_length": 64, "history": 5}
}
```

| Member | Default | Rule |
| ------ | ------- | ---- |
| `min_length` | 8 | The fewest characters, at most 256. NIST's floor for any password is 8, and 15 where the password is the only factor. |
| `max_length` | 128 | The most characters, 64 to 256: NIST asks that at least 64 be allowed. |
| `history` | 0 (off) | How many of the user's passwords, the current one included, a new one may not repeat; at most 24. 1 refuses only the current password. |

Length is counted in Unicode code points, so `ü` and `🔑` are one
character each and spaces count. Every policy also refuses a password that
is the user's username, email address or the part of the address before
the `@`, ignoring case, and, when `passwords.breach` names a source
([below](#breached-passwords)), one found in breached password data.

A password is checked in order of cost, and the first rule it breaks is
the refusal: length (`password_too_short`, `password_too_long`), the
user's names (`password_matches_user`), the breach data
(`password_breached`), then history (`password_reused`). Each answers 400
with that code and a message saying what the policy asks for, and is
audited as `authn.directory_request_rejected` with it as the reason.
Neither the answer nor the record holds the password. A create whose
password is refused leaves no user behind.

History keeps the hashes of a user's earlier passwords, the current one's
included, in the directory next to the password, never the passwords: a
user's password history holds at most `history` - 1 hashes besides the
current one, and is trimmed at its next change when the policy lowers it.
A removed password's hash goes into the history too, and deleting the
user deletes it. Checking a new password against the history costs one
hash check per remembered password (about 250 ms each with the default
argon2id parameters), so a history of 5 adds about a second to a password
change, and nothing to a sign-in. An imported hash from another system
counts in the history like any other, whatever its format.

A tenant's own policy replaces the gateway's whole; one that leaves a
member out takes that member's default, not the gateway's. Changing a
policy applies to passwords set from then on: passwords already set stay
valid. `passwords.policy` and `passwords.breach` are read when the gateway
starts; a reload that changes either says it applies on restart.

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
  malformed data). `allow` (the default) lets it through and the gateway
  logs a warning; `refuse` refuses it, so no password
  is accepted unchecked, at the cost of password changes failing while the
  source is down.

For a deployment that must not reach the internet, download the corpus
once and point `file` or `dir` at it. The file form is one 40 GB file and
needs no tooling to search; the directory form is a million small files
and is what an incremental update tool keeps fresh.
