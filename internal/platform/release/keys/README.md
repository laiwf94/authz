# Release verification keys

Each `*.pub` file here is a minisign public key that authz releases are
signed with. They are built into the binary (`release.TrustedKeys`), and
`authz verify-release` uses them when no `-key` is given.

A maintainer adds a key before the first tag signed with it:

1. `go run ./cmd/authz-release keygen -out release-YYYY` writes
   `release-YYYY.key` (mode 0600, the secret) and `release-YYYY.pub`.
2. The whole of `release-YYYY.key` becomes the repository secret
   `AUTHZ_RELEASE_SIGNING_KEY`, and the file is deleted.
3. `release-YYYY.pub` is committed here.

To rotate, add the new key here, release once so the new binary trusts
both, then switch the secret and remove the old key file once no
supported release is signed with it. docs/OPERATIONS.md has the details.
