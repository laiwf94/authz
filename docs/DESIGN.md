# authz design

The authorization core described first was the grantd service; since week 1
it is `authz serve` in the one binary. The sections after it cover how it and
the sign-on gateway moved in.

A check has to return exactly what the schema and the stored relationships
say, at a well-defined snapshot. It also has to avoid the new enemy problem:
after a client removes someone's access and then changes the protected thing,
the removed user must not see the change, which needs reads that are at least
as fresh as a known write. No single request may consume unbounded memory or
CPU, and the service ships as one binary with no dependencies and safe
defaults.

Multi-node replication and storage larger than memory are out of scope for this
version. Both are discussed under [Beyond one node](#beyond-one-node).

## Data model

A relationship is `resource#relation@subject`:

```text
doc:plan#editor@group:eng#member     members of eng are editors of doc:plan
group:eng#member@user:alice          alice is a member of eng
folder:pub#viewer@user:*             everyone can view folder:pub
```

The schema says which relations exist, which subject types each one accepts,
and how permissions are computed from relations. Writes are checked against the
schema, and a schema change is refused if any stored relationship would no
longer be valid. Data and schema can't drift apart.

## Storage: multi-version, in memory, with a write-ahead log

Every write is atomic and gets the next **revision**. Each relationship keeps a
list of versions `(created, deleted)`. A read at revision `r` sees a version
when `created <= r` and it was not deleted at or before `r`. A snapshot never
changes once written, which is what makes caching and consistency tokens simple.

Indexes are nested maps: `type -> "id#relation" -> subject -> versions`. A
check needs "subjects of `doc:plan#editor` at `r`", a single map lookup.

### History and garbage collection

The store keeps `GRANTD_RETENTION` revisions of history (default 100,000).
Older versions are collected every 128 writes. Reading or watching from before
the window returns `snapshot_expired` (HTTP 410), the same contract Zanzibar
uses: clients retry with a fresh read.

### One store interface for every track

`internal/platform/storage` is the contract the disk store (week 6) is built
to: an ordered byte-keyed `MVCC` store where every committed `Batch` gets the
next revision, `Snapshot(rev)` reads exactly one revision, conditions
(`MustExist`, `MustNotExist`, `ModRevisionIs`) make compare-and-swap commits,
`Compact(rev)` drops history below the retention window and `Changes`
replays committed batches for watch and replication. `Head` adapts it to a
single-version `KV`. The tracks share one store through key spaces: the
first byte of a key names its owner (relationships and schemas, sessions and
the directory, approvals, pins and the audit index), and the rest is a tuple
of strings encoded so byte order is tuple order, which turns "every
relationship of `doc:plan`" into one range scan. `memstore` is the skip-list
reference implementation, and `storetest` is the conformance suite that
every implementation runs: ordering with zero and 0xff bytes, snapshot
isolation, conditions, compaction under open readers, change history, a
concurrent transfer test that checks every snapshot's total, a randomized
comparison with a model of every revision and, for durable stores, reopening.

### Segments

`internal/platform/segment` is the file format the disk store flushes and
compacts into: an immutable run of versioned entries `(key, revision,
value or deletion)` sorted by key and, for one key, newest revision first,
so the first entry at or after `(key, rev)` is what a reader at `rev`
sees. Entries sit in 4 KiB data blocks with prefix-compressed keys and a
restart point every 16 entries, so a lookup binary-searches the restarts
and decodes at most 16 entries. A block index (each block's last key) and
a bloom filter over the distinct keys (10 bits per key, about 0.8% false
positives) are read once when a segment opens; a lookup for a key a
segment does not hold usually ends at the filter without reading a block.
Every block, the filter, the index and the 72-byte footer carry a CRC-32C,
and the reader also checks the order of entries, that the blocks tile the
file and that each block ends with the key the index names, so a damaged
or truncated segment fails with `ErrCorrupt` instead of answering wrongly;
the tests flip every byte and cut the file at every length. On a 4-vCPU
container, 100,000 relationship keys (53 bytes of key and value each)
take 26 bytes per entry on disk and 139 ns per entry to write; a lookup
reads one block from the file in 2.3 µs, a lookup the filter rejects
costs 95 ns with no allocation, and a full scan 53 ns per entry. The
reader caches nothing; a block cache belongs to the disk store.

### Disk store

`internal/platform/diskstore` is the `storage.MVCC` on disk: a memtable in
front of segments, with a write-ahead log for what the memtable holds. A
commit appends its batch to the active log file (`<seq>.log`, through
`internal/platform/storage/wal`, fsynced before the commit returns unless
the store is opened with another sync policy), inserts its versions into
the active memtable and only then publishes its revision. The memtable is
a skip list in internal-key order whose nodes never change once linked,
so readers walk it without a lock while the one writer inserts. At 64 MiB
(`MemtableSize`) the memtable is frozen behind a new log file and memtable,
and a background flusher writes it to `<seq>.seg`: a temporary file,
fsynced, renamed into place, the directory fsynced, and only then are the
log files it came from removed. Commits wait while four frozen memtables
(`MaxImmutable`) wait for the flusher, and fail with its error when
flushing keeps failing; the flusher retries with a backoff from 50 ms to
5 s.

A read at revision `r` asks the memtables, newest first, then the
segments, newest first, for the newest version of the key at or before
`r`; the first answer wins and a deletion marker hides the key. A scan
merges every memtable and segment in internal-key order and keeps the
first version at or before `r` of each key. Reads hold a reference to the
set of memtables and segments they started with, so a flush that runs
under them changes nothing they see, and a segment file is closed only
when the last read that uses it ends. Every deletion is kept as a marker,
even of a key that was not there, so the memtables and segments together
hold every committed batch: `Changes` reads the memtables' commit logs for
recent revisions and rebuilds older batches from the segments whose
revision range covers them.

Segments are kept in levels. A flush adds a segment to level 0, where
each segment holds a run of revisions and keys may overlap. Below it, each
level is one sorted run cut into segments of about 32 MiB
(`TargetFileSize`) whose key ranges do not overlap; level 1 may hold
256 MiB (`BaseLevelSize`) and each level below ten times
(`LevelMultiplier`) the one above, down to level 6 (`MaxLevels`), which
has no limit. For any key, every version in a level is newer than every
version in the levels below, so a read asks the level-0 segments newest
first and then at most one segment per level, found by binary search on
key ranges, and stops at the first version at or before its revision.
Scans merge the memtables, each level-0 segment and one iterator per
lower level that walks its segments in order.

Concurrent commits share fsyncs (#92). Under the store's commit lock a
commit checks its conditions, numbers its revision, enqueues its record on
the log (opened `Ordered`) and inserts its versions into the active
memtable, where reads do not see them because they are past the head. It
waits for the disk outside the lock, so the commits that arrive meanwhile
are written by the next group with one fsync, and its revision is
published only after every earlier one: whichever commit finds its
predecessor published publishes the run of written commits after it and
wakes them once. Conditions are judged after the newest numbered
revision, in flight or not, since a commit numbered after another is
applied after it and fails if it fails. When a group fails, the ordered log
fails every commit queued behind it too; the next commit, `Compact`, a
rotation or `Close` waits until nothing is in flight, resumes the log and
replaces the active memtable with a copy without the failed revisions, so
the next commit takes the failed group's first revision and nothing failed
is ever read, replayed or handed to `Changes`. A rotation waits for the
commits in flight first, so a frozen memtable holds only published
revisions. `TestConcurrentCommitsWithFailures` has 16 writers, a quarter of
them incrementing one counter with compare-and-set, commit into 16 KiB
memtables while log writes and fsyncs fail at random, and checks that the
store holds exactly the commits that succeeded, at revisions 1 to n, before
and after a restart, and that the counter counts each successful increment
once. `BenchmarkCommitParallel` (fsync on every commit, 4 vCPU, same
disk): before, 94 to 105 us per commit from 4 to 256 writers, one fsync
each; after, 42 us at 4 writers (0.41 fsyncs per commit), 15 us at 16
(0.13), 7.6 us at 64 (0.048) and 6.1 us at 256 (0.033). One writer without
fsync is unchanged (`BenchmarkCommit`, 2.0 us before, 2.1 us after). The
authorization store waits for the disk outside its own lock as well, so
relationship writes through the API reach this path together ("Relationship
writes share fsyncs" below has the figures end to end).

A background compactor picks the level with the highest score: level 0's
segment count over four (`L0Trigger`), or a lower level's bytes over its
target. Level 0 is merged whole with the level-1 segments its key range
overlaps; a lower level gives its next segment after the last one it
compacted (round-robin by key) and merges it with the segments it
overlaps one level down. A lone segment that overlaps nothing below and
holds no version at or below the minimum revision is moved down by the
manifest alone, unrewritten. Outputs are cut at key boundaries, never
inside one key's versions, so a level's segments stay disjoint. Commits
wait while level 0 has twelve segments (`L0Stop`), and fail with the
compaction's error while it keeps failing, which bounds what a read
looks at. `CompactAll` merges every segment into the lowest level that
holds one.

Compactions are the garbage collector. Of a key's versions at or below
the minimum revision only the newest is written out, because a snapshot
at the minimum revision needs it and nothing needs the older ones; and
that one is dropped too when it is a deletion and no level below the
output may hold the key, since there is then nothing for it to hide.
Every version after the minimum revision stays, so `Changes` from the
minimum revision on still rebuilds every batch. `Compact` itself stays
logical: it moves the minimum revision and wakes the compactor, and the
space comes back as compactions pass over the segments that hold it.

`MANIFEST` names the live segments and their levels, the newest revision
the segments hold and the minimum revision compactions have used. It is
rewritten whole for every flush and compaction: written to
`MANIFEST.tmp`, fsynced, renamed over `MANIFEST` and the directory
fsynced, with a CRC-32C over its contents. A flush writes its segment,
then the manifest naming it, then removes its log files; a compaction
writes and fsyncs its outputs, then the manifest that names them in
place of its inputs, and the inputs are removed when the last read using
them ends. Open removes `*.tmp`, opens exactly the segments the manifest
names (a missing one is damage), removes every other segment (what an
unfinished flush or compaction left), checks that the level-0 segments'
revisions follow on without a gap up to the manifest's newest revision,
that each lower level is sorted and disjoint and older than level 0, and
then replays the log files past the manifest's revision. A crash before
the manifest's rename leaves the old manifest and the inputs or log
files it needs; a crash after it leaves the new one, and the replaced
files are removed; so nothing acknowledged is lost at any step of a flush
or a compaction. When the directory sync after a rename fails, the new
files are kept until the next manifest is written, since either manifest
may be the one a crash leaves. The minimum revision is the larger of the
manifest's and the one the log files carry, so a collection survives a
restart even when the log record of the minimum revision did not reach
the disk. A directory written before manifests opens with its segments
in level 0. A `LOCK` file under flock keeps a second store out of the
directory.

`TestCrashAtEveryByte` checks those claims rather than a few chosen
states. It runs a flush, a level-0 compaction, a level-1 merge into level
2, a move and `CompactAll` with the package's file hooks recording the
directory before and after every create, rename, remove and directory
sync. It then opens every distinct directory a crash during the
operation can leave: a process crash at each of those points, and with
each temporary segment or manifest cut at every byte it may have reached;
and a power loss at each point, where every directory entry changed since
the last directory sync may independently be as it was then or as it is
now. Each must open with the head, minimum revision, state at every
readable revision and change history the store had, with no temporary
file and exactly the segments the manifest names; one left between two
operations must then take a commit, a flush and a `CompactAll` and open
again. That is about 4,400 directories, 17 s under the race detector.
Skipping either directory sync before a manifest names new segments,
writing the manifest in place, or removing compaction inputs before the
manifest each fail it.

On a 4-vCPU container with 100,000 relationship keys loaded in batches of
100: a lookup in the memtable takes 0.73 µs with no allocation and one
across the five segments a 4 MiB memtable flushes them to 1.5 µs; a scan
costs 37 ns per item from the memtable and 123 ns from segments; and a
one-relationship commit without fsync takes 2.0 µs. With those 100,000
relationships written three times over (the last time a deletion for one
in ten) and the minimum revision at the head, `CompactAll` merges the 13
level-0 segments, 7.4 MB, at 88 MB/s into one level-1 segment 31% of
their size, and a lookup goes from 2.5 µs to 2.4 µs.

### Relationships on a storage.MVCC

`store.Options.Storage` keeps the relationships and the schema in a
`storage.MVCC` (a `memstore` or a `diskstore`) instead of the in-memory
index and the JSON log, so they can live on disk and outgrow memory. Since
#91 it is a `tenant.Store` scoping the relationships and schemas spaces
(`store.NewTenants` makes one, with the `default` tenant), and
`Options.Scope` names the tenant or organization whose rows the store
holds (the zero scope is `default`). Each write, delete by filter and
schema change is one `tenant.Update`, so it also checks that the scope is
still enabled, and each read is one `tenant.ViewAt` at the revision asked
for; history survives a restart for as long as the retention window keeps
it (the JSON log checkpoints it away). The layout, rows of the scope, is
part of the on-disk format (the tenant store puts the tenant and
organization in front of the parts):

| Key space | Parts | Value |
| --- | --- | --- |
| relationships | resource type, resource id, relation, subject type, subject id, subject relation | empty, or a flags byte, the expiry (8 bytes) and the caveat's name, NUL and canonical JSON context |
| schemas | `schema` | the canonical schema source |
| schemas | `time` | the batch's commit time, 8 bytes |
| schemas | `base` | the MVCC revision of the store's revision 0, 8 bytes |

The store's revisions are the MVCC's, shared with its other writers (other
tenants' stores, other tracks' key spaces), less the scope's base: store
revision r is MVCC revision r + base. A scope whose store first opens with
nothing stored takes the MVCC head as its base and records it with its
first commit, so a new tenant starts at revision 0 as the in-memory index
does, and a store over a fresh MVCC counts exactly as before. Commits of
other writers leave gaps between a store's revisions; a revision in a gap
reads as the one before, commit time included, and `Head` is the scope's
last commit. A scope that holds rows without a base (relationships stored
before tenancy, which `tenant.New` moves into `default` in batches) has
base 0, and its history starts at `tenant.Store.ScopedSince`, the commit
that finished the move, since `default` does not see the rows at earlier
revisions. The store compacts the MVCC to its retention window, which
bounds the history every user of the MVCC can read.

Every batch writes `time`, so reading it at a revision gives the commit
time of the scope's last batch at or before it; Open reads them back for
the retained revisions and compacts history older than the window first,
so that read is bounded. `ReadDirect` is one prefix scan of (type, id,
relation), `ObjectIDs` one of the type, where an object's rows are
adjacent and IDs arrive sorted, and a filtered read scans the longest
prefix its filter fixes. A scan only decodes the parts after its prefix.
Expiry is judged against the commit time exactly as in the index, and an
expired relationship keeps its value until it is touched or deleted.
Within one revision `Changes` lists relationships in key order rather
than update order; it is the scope's change feed (`tenant.Store.Changes`),
so another scope's writes never show. Schema checks stream the
relationships instead of holding them: `WriteSchema` reports the first
broken relationship in text order and the dry run keeps the first `limit`
in a bounded heap. The store must be the only writer of its scope's rows.
A disabled or deleted tenant or organization makes every read and write
fail with `ErrUnavailable` wrapping `tenant.ErrDisabled` or
`tenant.ErrNotFound`, and serves again once it is enabled.

The package's tests run on all three: `TestOnStorage` runs every existing
test again, unchanged, in a child process whose `Open` gets a `memstore`
(a `diskstore` when the test gives a directory) and then a `diskstore`
with small memtables and levels. Sixteen tests that read, cut or damage
the JSON log, inject faults into its writes or look inside the index are
listed with the reason; the disk store's own crash, fault and corruption
tests cover that ground. `TestStorageMatchesIndex` drives the index and
each store with the same random writes, deletes, schema changes and
clock, reopening the disk store along the way, and requires the same
results, errors and reads at every retained revision.
`TestTenantsShareOneStorage` keeps two tenants and an organization in one
disk store with interleaved writes and checks every revision, gap and
change feed of each across a restart; `TestTenantDisabled` and
`TestStorageBeforeTenancy` cover disabled and deleted scopes and a store
written before tenancy. On a 4-vCPU container, reading one object's 10
subjects out of 100,000 relationships takes 2.1 µs from the index,
4.1 µs from a `memstore` and 4.1 µs from a compacted `diskstore`, against
3.5 µs and 3.7 µs before tenancy: a transaction opens with one point read
of the tenant record, whose decoded state the tenant store keeps by
revision, and the scope's prefix lengthens each key.

### Serving from disk (GRANTD_STORAGE=disk)

`authz serve` opens the store over a `diskstore` in `GRANTD_DATA_DIR` when
`GRANTD_STORAGE` (or `$.serve.storage`) is `disk`; `log`, the default, keeps
the write-ahead log and the in-memory index. The disk store fsyncs every
commit before the write is acknowledged, as the log does, and
`GRANTD_RETENTION` bounds the history it keeps across restarts. A restart
does not replay the relationships: Open reads the manifest, the segments'
indexes and the log of the memtable that was not yet flushed, then one
commit time per retained revision. The server logs `store on disk` with the
revision, segments, bytes and the time it took to open.

A directory holds one kind. Opened as the other kind it would look empty
and take writes into a second, separate copy, so `authz serve` and
`authz check` refuse a `disk` directory that holds `grantd.wal`
(`store.HasLog`) and a `log` directory that holds a disk store's lock,
manifest, segments or logs (`diskstore.Holds`). The disk store's lock also
refuses a second server on the same directory. `storage` applies on
restart, like `data_dir`.

**End to end at 100M** (`authzdisk serve`, bench/disk/serve.go). After
`authzdisk load` writes a dataset, `serve` starts the authz binary with
`GRANTD_STORAGE=disk` over it in a process of its own and fails unless the
store opens at the load's revision and every sampled check (owners edit,
banned users cannot view) is answered rightly over HTTP, fully consistent.
It then times drawn checks over HTTP, reads the server's VmRSS and VmHWM,
writes a relationship the dataset lacks, reads it back with the write's
token, stops the server with SIGTERM (exit 0 required), starts it again and
requires the next revision, the write and every sampled answer. The bench
workflow's disk job runs it on the 10m store the limits step loaded, and at
100m when dispatched with `disk_100m`. On the 4-vCPU dev container, at
100m (99,999,998 relationships, 3.1 GiB on disk, loaded in 318 s) the
server listened 0.35 s after it started, at revision 100,001, and answered
all 1,000 sampled checks rightly. 20,000 drawn checks over HTTP from 4
clients ran at 166/s with p50 13.1 ms, p99 107 ms and p99.9 147 ms (the
engine alone gave 11.3 ms and 102 ms: HTTP adds little next to reading the
largest groups' member lists). The server held 533 MiB resident (peak
857 MiB). After the write and SIGTERM it listened again in 0.34 s at
revision 100,002 with 1,001 answers right. The log storage would replay
all 100M relationships into memory instead.

### Approvals and pins on a storage.MVCC

The agents track's approvals and pins can live in the same kind of store:
`approval.OpenStorage` and `pins.OpenStorage` keep them in a
`storage.MVCC`, in their own key spaces, instead of a wal stream. Since
week 7 (#91) each store belongs to one tenant or organization: it takes a
`tenant.Store` and a `tenant.Scope` and reads and writes its rows only
through `tenant.Tx` (see "Tenants and organizations"), so every key
carries the scope's prefix before the tuple below, and a store cannot see
or change another scope's approvals or pins. Both
keep their working set in memory as before (approvals are bounded by
`MaxOpen`, pins by the tools and prompts upstreams serve); the MVCC is
what a restart reads back. The layout is part of the on-disk format:

| Key space | Row (after the scope) | Value |
| --- | --- | --- |
| approvals | `request`, request ID | the request as JSON, exactly the request of a `put` record in the approval log |
| pins | kind (empty for a tool), name | the pin as compact JSON without HTML escaping, exactly a pin log record, so a definition is stored as the bytes its hash covers |

Each change is one transaction, as durable as the MVCC makes it (a disk store
fsyncs every commit unless told otherwise), so opening a request is now
as durable as deciding it. Approvals: a request that is used, lapses or
is replaced leaves memory at once and its key is deleted by the next
commit, together with that commit's own put; a failed commit writes
nothing and leaves those deletes for the next one, so a grant whose use
could not be saved is used up in memory, never runs, and is deleted from
the store when the store can be written again. Opening loads the key
space, drops requests that expired while the store was closed and deletes
their keys, without failing to open if that delete fails. Two live
requests for one binding, which only another writer could leave, load as
the newer one. Pins: a pin whose change memory keeps after a failed
commit (a quarantine) is written again by the next commit, as the pin
log's resync does, and a new pin whose first write failed is forgotten.
Either store refuses a key space whose value does not decode strictly,
fails its record's checks or does not match its row; a disabled tenant
or organization refuses to open and fails every later commit closed (no
request opens, no grant is used, no new tool is trusted). Neither compacts the
MVCC, since other key spaces may share it: its owner does.

The MCP gateway takes such a store in `gateway.Options.Approvals`, in
place of `ApprovalLog`: it then opens, waits on, decides and uses that
scope's requests and no other's, and its admin API lists and decides
them. The caller opens the store, with `Config.ApprovalStoreConfig` for
the configured pending and grant lifetimes, and closes it after the
gateway, as it does the pin store; giving both a store and a log is
refused.

Each package's existing tests run again, unchanged, in a child process
(`TestOnStorage`) whose `New` and `Open` keep everything in a `memstore`,
one per path so a restart finds what was written. Tests that read, cut,
damage or inject faults into the wal stream are listed with the reason
(7 of approval's, 14 of pins'); the storage tests restart on a
`diskstore` with other key spaces present, fail commits on demand, damage
values and keys, and run pins concurrently over a disk store that flushes
and compacts underneath.

### Sign-in sessions on a storage.MVCC

The authn track's sessions can live there too: `session.Options.Storage`
(a `tenant.Store` that scopes the sessions key space) and
`session.Options.Scope` keep them in the sessions of one tenant or
organization of a `storage.MVCC` instead of the session log (`Path` must
then be empty). The store still holds every live session of its scope in
memory, with its indexes by subject and by the provider's `sid`; the MVCC
is what a restart reads back. Every read and write goes through a
`tenant.Tx` (see "Tenants and organizations"), so the key is the space
byte, the scope's tenant and organization and then the row's parts, and a
store never reads or changes another scope's sessions. The layout is part
of the on-disk format:

| Key space | Row parts (after the scope) | Value |
| --- | --- | --- |
| sessions | `session`, session ID | the session as JSON, exactly the `create` record a compaction of the session log writes for it, without the log's checksum framing |

The ID is the public handle, a hash of the cookie secret, so the store
never holds a value that could be replayed as a cookie. Every change is
one commit that puts or deletes the keys it touches: a login puts its
session and deletes the sessions it evicts; a touch (at most one a minute
per session, as with the log) and a confirmation by the identity provider
put the session again with its new last-seen time, refresh token or
confirmation time; a revocation deletes it. Each commit is one
`tenant.Store.Update`, which also checks that the scope is still enabled:
once a tenant or organization is disabled its store refuses to open, no
login succeeds, a revocation still ends the session at once, and each
session stops working at its next stored touch (at most a minute later),
until the scope is enabled again. Sessions that expire or are
revoked leave memory at once and their keys are deleted by the next
commit, or by `Sweep`; a failed commit writes nothing and keeps those
deletes for the next one, so a revocation that could not be stored still
ends the session at once, as with the log, and reaches the store with the
next commit. A rotated refresh token whose commit failed stays in memory
for this process. Opening drops sessions that expired while the store was
closed and deletes their keys without failing to open if that delete
fails, and refuses a value that does not decode strictly, fails the log's
record checks, is larger than a log record may be or does not match its
row. The store does not compact or close the MVCC. Sessions stored before
tenancy, one unscoped (`session`, ID) key each, are moved into the
`default` tenant by the first `tenant.New` over the MVCC (see "Rows
written before tenancy").

The package's existing tests run again, unchanged, in a child process
(`TestOnStorage`) whose `Open` keeps sessions in a `memstore`, one per path
so a restart finds what was written; the 13 tests that read, cut, damage
or inject faults into the log are listed with the reason. The storage
tests restart on a `diskstore` shared with another key space and compare
every field a session carries, fail commits on demand, damage values and
keys, and run random and concurrent logins, uses, confirmations and
revocations over a disk store that flushes and compacts underneath. The
tenancy tests keep two tenants and an organization over one disk store
with the same users signed in to each, and check that no store sees,
accepts, revokes or sweeps another's sessions across a restart; disable a
tenant and an organization; and open 50 sessions stored in the old
unscoped layout with every field they carry.

### Commit times and expiring relationships

Every revision has a **commit time**: the store's clock when it committed,
raised to its predecessor's when the clock is behind, so commit times never go
backwards (`Store.RevisionTime`). A relationship can carry `expires_at`, kept
on its version as `(created, deleted, expires)`. A snapshot at `r` sees the
version only when, in addition, `r`'s commit time is before `expires`. So a
relationship stops granting at the first revision committed at or after its
expiry, every reader of that revision agrees, and a snapshot never changes
with the clock. Writes judge existence at the commit time they will get: an
expired relationship can be created again, deleting it is a no-op, and
preconditions do not see it. Touching a live relationship with another expiry,
or none, opens a new version, so older snapshots keep the old expiry. Expiry
is not a change of its own in watch; the touch that set it carries
`expires_at`.

Garbage collection drops a version once its expiry is at or before the commit
time of the oldest kept revision: no kept revision can see it. The checkpoint
written on start leaves out relationships already expired at the head.

The log records a revision's commit time only while some open version has an
expiry or the revision sets one; that is the only time a commit time decides
what a snapshot sees. A store that never held an expiry writes exactly the log
it wrote before commit times existed, which the golden test pins byte for
byte. Recovery gives a record without a time its predecessor's.

### Write-ahead log

Each committed write is appended as one line, then fsynced before the write is
acknowledged:

```text
<crc32c, 8 hex digits> <JSON record>\n
```

On start the log is replayed:

- A torn last record (no newline, or a bad checksum on the final line) is a
  write that was never acknowledged. It is dropped and the file truncated.
- A bad record anywhere else means the disk or file is damaged. Startup stops
  with an error. Guessing would silently lose acknowledged writes.
- After replay, the state is written as a single checkpoint record into a
  temporary file, fsynced, and atomically renamed over the log, so recovery
  time stays proportional to live data, not to history.

A store that runs for long also compacts its log while it serves (#92).
When the log reaches `Options.CheckpointBytes` (64 MiB by default, or
twice its size after the last checkpoint if that is larger; negative turns
it off), the next published write starts a checkpoint in the background,
and `Store.Checkpoint` runs one on demand:

1. Under the store's read lock, which keeps writes from being numbered but
   not reads from running, the store takes a mark on the log
   (`wal.Stream.Mark`, which needs only the commit queue's lock, never a
   group's fsync) and collects the relationships open at the newest
   numbered revision. In-flight writes are in the index as versions after
   the head, so the snapshot holds exactly the writes queued before the
   mark, published or not.
2. Without the lock, the checkpoint record is encoded and written into
   `grantd.wal.tmp` while writers keep appending to the log.
3. The log copies every write queued since the mark from the old file
   behind the record, in rounds, until less than 256 KiB is left (at most
   8 rounds), and fsyncs the new file.
4. Holding the stream, which keeps groups from being written for that
   moment, it copies the last writes, fsyncs again, renames the new file
   over the log, fsyncs the directory and appends to the new file.

A crash leaves the old file or the new one, and both replay to the same
state: the checkpoint at its revision and the writes after it. Writers
wait only for step 4, bounded by what they wrote during the fsync of
step 3. If a write the snapshot holds fails, the log abandons the
checkpoint (`wal.ErrCheckpoint`) and keeps its file, the store takes the
write back as usual, and the next checkpoint starts after the log grows by
another `CheckpointBytes`. `Store.CheckpointStats` counts them, with the
last one's revision, size and duration. The wal tests check that the tail
written before and during a checkpoint is kept in order, that writers
commit while the snapshot is being written, that the copy rounds are
bounded however fast writers append, that a failed covered commit or any
failed step before the rename leaves the old file and a working stream,
and run checkpoints through the fault sweep's power-cut model; the store
tests checkpoint over and over under 8 writers and restart to the same
state, and checkpoint around an in-flight write that succeeds and one
that fails.

If an append fails half way, the partial bytes are truncated away. If even that
fails, the log refuses all further writes (HTTP 503) rather than appending after
garbage.

Appends go through a commit queue (group commit, #92): writers that arrive
while one write and fsync is in progress are written by the next one together,
with one write and one fsync, in the order they were queued. A group whose
write or fsync fails is truncated away as a whole and every writer in it fails.
A caller that numbers its records in queue order (revisions) opens the stream
`Ordered`: then the commits queued behind a failed group fail too, with
`wal.ErrAborted`, without being written, their queue positions are given
back, and the queue refuses commits until the caller, holding the lock it
numbers under, calls `Resume` and numbers on from the position it returns.
Writing them would leave a revision missing in the middle of the log, which
recovery reads as damage. `TestOrderedRevisionsWithoutGapsUnderFaults` has 24
writers number revisions while writes and fsyncs fail at random, and checks
that the file holds revisions 1 to n with no gap, every acknowledged write at
its revision and no failed one; without `Ordered` the same run leaves gaps.

The test suite writes a series of random batches, then for **every byte
offset** of the resulting log, truncates a copy there and recovers it. The
recovered state must equal the state after some prefix of the acknowledged
writes.

`TestCrashAtEveryByteAcrossGroupCommits` does the same while the log is
busy: 4 writers make 64 relationship writes on a disk whose fsync takes a
millisecond, so they share group commits, while checkpoints run on demand
and when the log passes 4 KiB. Every write, open and switch of the log's
files is traced, and the store is crashed at every byte of the trace:
the directory holds exactly the bytes written before the cut, in the files
that held them, under the names they had then. That cuts through the
middle of group writes, through a checkpoint's new file, and between its
last byte and the rename. Each of the 20,000 to 25,000 crashes must open
with a head at least the newest write acknowledged before the cut, and
with exactly the relationships the writes up to that head leave. Renaming
a checkpoint's file before copying the last writes behind it fails the
test.

### Delete by filter

`POST /v1/relationships/delete` removes every relationship matching a
filter (the same filter `relationships/read` takes) as one revision, after
its preconditions hold. It deletes at most `limit` relationships (1,000 when
unset and never more), the bound on one write's updates, so one revision never holds
more changes than a watch page. When more match, the call deletes nothing
and fails with `failed_precondition` (412), unless `allow_partial` is set:
then it deletes the first `limit` in text order and answers `partial:
true`, and the caller repeats it until `partial` is false. The store finds
them by keeping only the `limit + 1` smallest matches in a heap, ordered
without building their text forms, so memory stays bounded by the limit
however many relationships match.

The log holds the delete as one ordinary write record listing every
relationship removed, not the filter. Replay then needs no matching rule of
its own, a follower applies exactly what the leader acknowledged, and a
crash keeps all of the deletes or none of them; the tests cut the log at
every byte of such a record to check that. A page of 1,000 from a type with
100,000 relationships takes about 15 to 20 ms, almost all of it the scan of
the type that `relationships/read` also does (`BenchmarkDeleteByFilter`).

### Relationship writes share fsyncs

Relationship writes and deletes by filter on the log (`GRANTD_STORAGE=log`,
the default) reach the log's group commit (#92, `internal/authz/store/commit.go`).
Under the store lock a write is judged, numbered, queued on the `Ordered`
log and put into the index as versions created after the head: snapshot
reads at the head cannot see them yet, while the next write's existence
checks and preconditions, which look at open versions and at the newest
numbered revision, already do. The writer waits for the disk outside the
lock, so writers that arrive meanwhile go into the next group with one
fsync. Whichever writer finds the oldest in-flight write on disk publishes
it and every written one after it, in revision order: the head moves,
watchers wake and the change feed grows. A writer returns only once its
revision is published, so it reads its own write.

When a group fails, the ordered log fails every write queued behind it.
The writer that finds the failed write at the front takes every in-flight
write back out of the index, newest first (the version it opened goes, the
version it closed opens again, the expiry count with them), fails them all
and resumes the log, so the next write takes the failed revision and
nothing that failed is read, replayed or listed by `Changes`. An answer
judged on in-flight writes that might not reach the disk would be wrong,
so a write that changes nothing, conflicts or misses a precondition while
others are in flight answers only once they are on disk, and is judged
again if any failed. Schema writes and `Close` wait until nothing is in
flight and hold new writes back meanwhile, so a schema is never judged
against unpublished relationships.

`BenchmarkWriteParallel`, one-relationship writes, every write fsynced, 4
vCPU, the same disk (µs per write, before → after):

| writers | before | after | fsyncs/write |
|---|---|---|---|
| 4 | 98 | 43 | 0.42 |
| 16 | 97 | 19 | 0.14 |
| 64 | 95 | 11 | 0.060 |
| 256 | 83 | 11 | 0.051 |

Checks are unaffected, because reads take a shared lock.

A store on an MVCC (`GRANTD_STORAGE=disk`) leaves the lock before the
fsync the same way, through the disk store's commit queue. The disk store
implements `storage.Pipeliner`: `Enqueue` checks a commit's conditions
after every commit numbered before it, published or not, numbers it and
queues it, and the `wait` it returns waits for the log and publishes in
order (`Commit` is the two together). `tenant.Store.Enqueue` is `Update`
split the same way, and `Tx.Require` conditions a commit on a row's
revision as the caller knows it. Under the store lock a write is judged on
the rows at the head with the newest change of every relationship an
in-flight write changes on top (the counterpart of the versions an
in-flight write puts into the index), numbered by the disk store, which
gives revisions in lock order, and the writer waits for the disk outside
the lock. Every commit is conditioned on the scope's time row having been
last written by the newest commit the store numbered. When an in-flight
commit fails, the disk store fails every commit behind it and takes them
back; a write judged on them then fails that condition, waits until the
in-flight writes have settled and is judged again on what is left. The
same condition refuses a commit to the scope by another writer instead of
overwriting it unseen. A memory store (`internal/platform/storage/memstore`)
is not a `Pipeliner` and still commits under the lock: there is no disk to
wait for.

`BenchmarkWriteParallelStorage`, one-relationship writes on a disk store
that fsyncs every commit, 4 vCPU, the same disk (µs per write, before →
after):

| writers | before | after | fsyncs/write |
|---|---|---|---|
| 4 | 132 | 52 | 0.43 |
| 16 | 126 | 23 | 0.16 |
| 64 | 126 | 19 | 0.11 |
| 256 | 118 | 19 | 0.11 |

The tests hold a disk store's fsync while 16 writes queue behind it (two
groups, two fsyncs), judge creates, preconditions and filter deletes on
in-flight writes, fail a group under writes that depend on it, and run 16
writers while log writes and fsyncs fail at random (3 seeds), checking
consecutive revisions, no create acknowledged twice and the same state
after a restart (`internal/authz/store/kv_group_test.go`).

End to end, through `authz serve` over HTTP, `authzdisk writes` (bench/disk)
runs closed-loop clients of one-touch writes against a build from before
group commit (92941a1) and one from after, on the same disk. The client and
server share 4 vCPUs. Every commit is fsynced, and one fsync takes about
0.3 ms. Each step then checks that the head covers every acknowledged write
and that a restarted server opens at that head. Writes per second, mean of
two alternated runs (bench/README.md, "Write throughput", has the latencies):

| writers | log before | log after | disk before | disk after |
|---|---|---|---|---|
| 1 | 2,524 | 2,590 | 2,650 | 2,666 |
| 4 | 4,984 | 5,564 | 5,144 | 7,278 |
| 16 | 6,445 | 7,832 | 6,121 | 15,097 |
| 64 | 6,342 | 8,332 | 6,297 | 17,873 |
| 256 | 6,487 | 7,627 | 5,856 | 20,887 |

Before, both stores stop at about 6,400 writes per second, the rate at
which one fsync follows another. After, the disk store reaches 20,900, and
its median latency at 256 writers falls from 43 ms to 11 ms. The log
store's runs from 64 writers on pass `GRANTD_RETENTION`'s 100,000
revisions. Past that point its history collection walks the whole index
under the write lock every 128 revisions (#288, older than group commit),
so its p99 there rises to 63 and 148 ms. Inside the window, 64 writers on
the log store do 14,368 writes per second at p99 10.5 ms.

### Idempotency keys

A client whose write timed out cannot tell whether it committed. With an
idempotency key it can retry and find out. `storage.Idempotent` names a
write by a key, the scope the key is unique in (a tenant and an API, so
callers' keys never meet) and a fingerprint of the request
(`storage.FingerprintBatch` hashes a batch's effective writes and
conditions with SHA-256). The commit that first uses the key also writes
its record, in the same batch, at `SpaceIdempotency` (0x04), scope, key:
the value is a format byte and the fingerprint, and the record's
`ModRevision` is the revision the write got, so nothing is stored that the
commit does not already give.

`Prepare` reads the record at the head: a live one answers the retry with
its revision and nothing is written (`ErrIdempotencyMismatch` when the
fingerprint differs); otherwise it returns the record to add and a
condition, judged before the caller's own, that the record is still what
it read (absent, or the expired record it replaces). Of two attempts with
one key exactly one commits. The other fails that condition, and
`Resolve` turns the failure into the winner's revision once it is
published, or `ErrIdempotencyInProgress` (which also wraps
`ErrConflict`) while it is still in flight on a `Pipeliner`, or has failed
after it was judged. Failed conditions are now `*storage.ConflictError`, so
`Resolve` can tell the record's condition from the caller's. A retry whose
first attempt also changed what its own conditions check (a create of a
row that now exists) is answered as a retry, not a conflict, because the
record's condition is judged first and a live record wins.
`CommitOnce` does all of this on any MVCC and waits for an in-flight
attempt, polling the head until its context ends; `EnqueueOnce` is the
`Pipeliner` half that a caller holding its own lock uses, and refuses an
in-flight retry at once instead of waiting under that lock.

Records last as long as the retention window: a record whose revision is
below the store's `MinRevision` has expired, a retry with its key is a new
write, and `PruneIdempotency` deletes expired records in batches of 1,024,
each on the condition that it was not used again meanwhile. A failed
first attempt takes its record with it (the disk store drops every commit
of a failed group), so its retry commits once, at the revision the failure
freed (`internal/platform/diskstore/idempotency_test.go`). The tests also
run 32 concurrent attempts per key for 20 keys on both stores (one write
each, every other attempt answered with its revision), compact past
records and prune them under a limit, and replay a key after a restart.

#### On relationship writes

`POST /v1/relationships/write` and `POST /v1/relationships/delete` take an
`Idempotency-Key` header, which reaches the store as `store.WriteOnce` and
`DeleteRequest.IdempotencyKey` (`internal/authz/store/idempotency.go`). The
authz store keeps its own records rather than `storage.Idempotent`'s, for
three reasons: the write-ahead log store has no MVCC to keep them in, a
delete's answer (how many it deleted, whether it was partial) must be
replayed and is not in the commit, and the store already holds the lock
every write is judged under, so it knows of an in-flight attempt without a
condition. A record is the key, a SHA-256 fingerprint of the request as the
store validated it (updates in order with expiry and canonical caveat,
preconditions; or the filter, the resolved limit, `allow_partial` and
preconditions, under a different prefix so a write's key used for a delete
is a mismatch), the revision and the delete's answer.

Under `s.mu` a keyed write looks its key up first. A published record with
the same fingerprint answers it, marked replayed, before it is judged, so a
retried create is not a conflict; another fingerprint is
`ErrIdempotencyMismatch` (422 `idempotency_key_reused`). A record whose
revision is in flight makes the retry wait for the in-flight writes to
settle and look again: it then replays, or, if the first attempt failed and
was taken back with its record, is judged as a first attempt and commits
once, at the revision the failure freed. Otherwise the write is judged as
usual and its record is added when it is numbered, in the same log record
(`"idem"`) or MVCC transaction (the scope's row `schemas ("idempotency",
key)`: format byte, fingerprint, partial flag, uvarint count, at the
write's revision). A keyed write always commits a revision, even one with
no changes, because without one a retried touch could recreate what another
client deleted in between. A refused write records nothing.

Records live while their revision is within `Retention` revisions of the
head, and are all held in memory in revision order, so expiring them pops
the front. Online and startup checkpoints of the log carry the live ones
(`"idems"`); a disk store's are read at open, and the rows of expired ones
are deleted by the next commits, at most 256 each, in their transactions.
`TestIdempotentRetriesUnderTimeouts` (`internal/authz/api`) times out a
client on a keyed create and a keyed delete page while the store holds the
fsync, on the log and on a disk store: every concurrent retry waits and
replays the first attempt's answer, the write commits once, the delete
does not take a second page, and a failed fsync is committed once by the
retries. The store tests replay across restarts and checkpoints, expire
records and their rows, and run on the log, a memory MVCC and a disk store.

### Schema changes and dry runs

`PUT /v1/schema` refuses a schema that any stored relationship would no
longer fit: a type it drops, a relation that became a permission or went
away, or a subject type a relation stops allowing. Data and schema never
disagree, so checks never have to decide what a stray relationship means.

`PUT /v1/schema?dry_run=true` takes the same body and writes nothing (and
records no audit entry). It answers three questions at the snapshot it
names in `checked_at`:

- `changes`: every definition, relation and permission added, removed or
  changed, with `before -> after` for allowed subjects (in sorted order,
  since their order means nothing) and for permission expressions.
- `affected_permissions`: permissions in both schemas whose answer can
  differ. The walk starts at what changed and follows, backwards, every
  way a permission reads another name: a reference on the same object,
  both sides of an arrow (the tupleset and the computed name on every type
  it allows), and a relation that allows a userset such as
  `group#member`. A removed name needs no start, since whatever used it
  must have been rewritten to pass validation. The list errs on the side
  of including: a relation that only gains a subject type counts though
  no data uses it yet. A test runs the engine under both schemas on random
  data and fails if a permission left off the list answers any check
  differently.
- `breaking_relationships`: the stored relationships the write would be
  refused over, in text order with the reason for each, and
  `breaking_count` for all of them. The list stops at `limit` (default and
  most 1,000); the count does not. `valid` is true exactly when the count
  is zero, and the same scan as the write decides it, so a dry run that
  says valid is a write that succeeds against the same data.

`authz ctl schema write -dry-run <file>` prints the same report and exits
1 when the schema would break anything, which makes it a CI step for
schema changes.

## Consistency tokens

Every write and read returns a token naming its revision. A token is
`version || revision || HMAC-SHA256(key, version || revision)[:16]`, base64url
encoded.

Clients store the token next to the content it protects (Zanzibar's "zookie").
When they later check access to that content, they pass the token with
`at_least_as_fresh`. The server picks a snapshot at least that new, so a
permission change made before the content change is always visible.

Tokens are MACed so clients can't invent revisions. A forged future revision
would otherwise make reads fail or wait. Tokens from another key, a tampered
revision or an unknown version are all rejected.

### Shared snapshots

`minimize_latency` reads use a snapshot that is refreshed at most every 100 ms.
Thousands of checks then share one revision and therefore share cache entries.
`at_least_as_fresh` uses that shared snapshot when it is new enough, and the
newest revision only when it isn't. Most reads stay cacheable without giving up
freshness.

## The check engine

A check walks the schema's rewrite rules depth first:

- A relation reads the stored subjects and matches the target directly or
  through `user:*`, or recurses into stored usersets such as `group:eng#member`.
- A permission evaluates its expression. `+` short-circuits on the first
  true, `&` on the first false, and `a - b` evaluates `b` only when `a` is true.
- An arrow such as `parent->view` checks `view` on each object stored in
  `parent`.

A userset always contains itself, so `group:eng#member` can be the subject of a
check ("can everyone in eng view this?").

### Cycles

Data can form cycles: group A contains B, B contains A. The engine tracks the
`object#relation` nodes on the current path. Reaching one of them again counts
as "not reached through this path". Membership is the least fixpoint, and any
real path to the subject visits each node at most once, so the root answer is
still exact.

A result computed while a node was cut short may be different when the same
node is entered from elsewhere. Such results are marked **tainted** and are not
memoized or cached. The taint also flows through exclusions, where a "false"
on the right turns into a "true".

The engine is checked against a separate reference implementation that
computes every membership by iterating whole sets to a fixpoint, on random
graphs that include group and folder cycles. Breaking the engine on purpose
(ignoring exclusion, dropping the taint, ignoring wildcards) makes that test
fail.

### Limits

| Limit | Value | Why |
|---|---|---|
| Depth | 50 hops | Stops pathological chains; returns `resource_exhausted`. |
| Work | 100,000 node evaluations per check | Bounds CPU per request regardless of graph shape. |
| Deadline | 5 s per request | The context is checked at every node. |
| Body | 1 MiB | Checked before decoding. |
| Bulk | 100 checks | One snapshot, one response. |
| Write | 1,000 updates, 100 preconditions | Keeps the write lock short. |
| Schema | 256 KiB, 256 types, expression depth 32 | Bounds parse cost and stack use. |

### Caching

Results are cached in a sharded LRU keyed by
`revision | object#relation | subject`, and a hash of the check's context for
results that depended on a caveat (see "Caveats on relationships and in
checks"). A snapshot is immutable, so an entry can
never be wrong. The only question is whether it is still useful, which LRU
handles. Shared snapshots (above) make repeated checks land on the same keys.

## Lookups

`lookup/resources` answers "which docs can alice view?" by checking each
object of the type that has at least one relationship. Objects with no
relationships can't hold a permission, so the candidate set is complete. It
is exactly as correct as `check`, and each call evaluates at most 10,000
candidates before returning a cursor.

This is linear in the number of objects of the type. For very large types the
production answer is a reverse index (subject to resources), maintained from
the watch stream, like Zanzibar's Leopard index for nested groups.

## The published benchmark (bench/)

One harness measures the whole product against the products it is
compared with (#86): `make bench-publish` runs the plan in
`bench/publish.json` from a clean clone and writes `bench/results` and
`BENCHMARKS.md`, and CI's `make bench-check` holds the committed report to
its results byte for byte. Choices that shape the numbers:

- **Open loop.** Requests are sent at a fixed rate whatever the server's
  speed and timed from when they were due, so a stall shows as latency
  for every request queued behind it rather than as fewer requests.
- **Containers with the same limits.** Each product runs from a pinned
  image, limited to 2 vCPUs and 4 GB, with its recommended production
  settings, and is proved to answer correctly (the same sampled checks
  from all three authorization products, real sign-ins, tool calls through
  each gateway) before anything is measured.
- **A product that does not keep up is published as such.** If it leaves
  requests unsent or errors past the limit at the scenario's rate, its
  latencies would leave out exactly the requests that matter, so the
  report gives what it achieved instead, and the run goes on. Only a run
  in which nothing succeeded is refused, as a broken setup.
- **Memory is the container's** `memory.current`, so a product's
  database (SpiceDB's and OpenFGA's PostgreSQL) is not counted, which
  favours them against authz's in-process store.

The first run, at 1m relationships, shows where authz stands against its
targets: the in-memory store is 823 MB idle and its log replay is a 13 s
cold start, and a check costs a few milliseconds of CPU at that size, so the
check p99 at 500/s is 1 s. Lookups check candidates one by one (above),
about 450 ms of CPU each at 1m, which is why `verify.sh` proves lookups at
4/s there. The weeks after this one are measured against these numbers.

## Expand

`expand` answers the other question: who holds `doc:plan#view`? It returns
the permission's userset tree, built from the node types an explain trace
uses: a permission node over its rewrite, union, intersection and exclusion
nodes over their operands, an arrow node over the objects its tupleset
names, and relation nodes over their stored subjects (users, wildcards,
usersets). By default the tree stops at the first object, as Zanzibar's
Expand does: `group:eng#member` and `folder:specs#view` are leaves the
caller can expand next. With `recursive` every userset and arrow target is
expanded in place, so the tree names every subject.

Each `object#relation` is expanded once per tree; a repeat is a `memo`
node and a cycle back into its own expansion is a `cut` node, both without
children. Read as one equation per expanded node, the tree's least solution
is exactly the set of subjects `check` grants, and the tests hold it to
that against the fixpoint reference on random graphs with cycles,
wildcards, bans and intersections. A tree has at most `max_nodes` nodes
(1,000 by default, 100,000 at most); expansion stops there and reports
`truncated`, so its work is bounded like a check's.

## Lookup subjects

`lookup/subjects` answers the same question as a flat list: which users
(or which `group#member` usersets) hold `doc:plan#view`? It walks the
rewrite rules from the resource down to the stored relationships and
combines the answers back up as sets of subject IDs. A set is either a
list of IDs or the wildcard minus a list of IDs, so union, intersection and
exclusion stay exact over `user:*`: `(viewer + parent->view) - banned` on a
public folder is `user:*` excluding the banned users, and the response
carries it as one subject with `excluded`. A userset target includes the
userset itself, as `check` does (`group:eng#member` holds
`group:eng#member`), and a wildcard never matches usersets.

Cycles in the data are solved as a least fixpoint rather than cut: a node
met again on its own path reads the previous round's value for it (empty
in the first round), and the walk repeats until those values stop
changing. Nodes that never touched a cycle keep their value between
rounds, so an acyclic graph is walked once and a group cycle typically
takes two or three rounds. Every node evaluation in every round counts
against the 100,000 dispatch limit, so a cycle through the subtracted side
of an exclusion, which has no least fixpoint, ends in a work-limit error
instead of looping. The tests hold the result to the fixpoint reference on
random graphs with group and folder cycles, wildcards, bans and
intersections, for users and for `group#member` usersets.

Pages are in ID order, the wildcard first, at most 1,000 per call; the
cursor is the last ID returned. Each page walks the graph again at the
same snapshot, so pages read at one token agree with each other.

## The engine contract and the fake (internal/authz/enginetest)

`engine.Engine` is what the HTTP handlers, the gateway and the MCP proxy
ask (under `authz run`, the gateway and mcp get serve's engine from
`part.Host.Engine`; see "Several subcommands in one process"). `enginetest.Run` is its contract as a test suite: every consistency
mode and token rule, the answers of every query on a fixed sharing fixture
(nested groups in a cycle, a folder tree, a wildcard, an exclusion, an
intersection), paging, every request limit and the sentinel error it
returns, atomic writes, preconditions, deletes by filter, cancellation,
concurrent read-your-writes, and on random graphs that `Check`,
`CheckBulk`, `LookupResources`, `LookupSubjects` and a recursive `Expand`
agree with each other. It runs against the real engine (with and without
the check cache) and against `enginetest.Fake`.

The fake is for the tests of the other tracks, which need an engine in
the same process without a store: `enginetest.NewFake(schema,
relationships...)`. It is deterministic (revisions count from 1, tokens
use a fixed test key, `minimize_latency` reads the head, results come in a
fixed order) and fails on demand: `Fail(store.ErrUnavailable)` makes every
call fail and `ExpireBefore(rev)` makes older snapshots expire.
`enginetest.NewLocal` gives the real engine over an in-memory store with
the same token key when a test wants that instead.

The fake answers by a different method from the engine: it solves the
schema's rules as one boolean equation per `object#relation`. Exclusion is
not monotone, so it computes the alternating fixpoint: the subtracted
sides are read from an assumption, the rest is solved as a least
fixpoint, and alternating from "nothing holds" climbs to the answer. On
data with no cycle through an exclusion this is the stratified answer, the
one the engine gives; on data with such a cycle there is no two-valued
answer and the fake returns the work-limit error. Lookups check every
candidate the data names, plus one ID it does not name, which holds
exactly when a wildcard does. `TestFakeMatchesLocal` feeds both engines
the same random writes and deletes over two schemas, one of which
subtracts a recursive permission, and requires equal results for every
query at every revision: answers, pages and cursors, expand trees with
their node limits, revisions and tokens.

## Schema test files (internal/authz/schematest)

`authz ctl test [-v] FILE...` runs schema test files in process, with no
server (week 9, #98). One YAML file tests a schema and the tool policies
that depend on it side by side:

```yaml
schemaFile: ../../../../examples/docs.schema   # or schema: |- and the text
relationships: |-
  doc:plan#owner@user:alice
  doc:plan#viewer@user:carol[on_vpn]            # a caveat, no stored context
  doc:plan#viewer@user:dan[on_vpn:{"vpn": true}]
  doc:plan#viewer@user:erin[expiration:2030-01-01T00:00:00Z]
assertions:
  assertTrue:
    - doc:plan#edit@user:alice
    - 'doc:plan#view@user:carol with {"vpn": true}'
  assertFalse:
    - doc:plan#edit@user:carol
  assertCaveated:
    - doc:plan#view@user:carol
validation:
  doc:plan#edit:
    - "[user:alice] is <doc:plan#owner>"
toolPolicies:
  - name: toolgate demo
    policy: ../../../../toolgate/examples/policy.json
    cases: ../../../../toolgate/examples/policy_cases.json
```

The relationships are written into an in-memory store as one revision
(in writes of 1,000 when there are more), and every assertion and
validation is answered at that revision by the engine `authz serve` uses.
A schema or relationship the store refuses fails the file as a setup
result naming its line, and nothing that depends on it runs. Each entry of
`toolPolicies` names a policy and a case file, relative to the test file,
or writes either in place as YAML or JSON; both are read by
`policy.Parse` and `policy.ParseCases`, the functions behind
`authz mcp policy test`, so toolgate's case files run unchanged and a case
fails here exactly when it fails there. Every result has the file and
line (a tool case, whose JSON file has no lines, has the line of its
`toolPolicies` entry and the policy's name and the case's), and the exit
code is 0 when all pass, 1 when any fails and 2 when a file cannot be
read or parsed.

**Failure output.** A failed result names its kind, the assertion or
validation as written and its line, then each difference on a line of
its own, and under each wrong answer how it was reached: the engine's
explain trace of the check (`ExplainResult`, the evaluation `authz serve`
explains, with the same caveat context), or for a tool case the policy's
walk of its rules (`Policy.ExplainCall`, as `authz mcp policy explain`
writes it). A wrong assertion is traced as asked; in a validation the
subject listed but not found, the subject found but not listed, the one
found with other conditions or exceptions, and the subject an `is`
relation does not give are traced as checks of that object. A wildcard
is a lookup's answer, not a subject a check asks about, so it has no
trace. Each trace line is one node (a relation, a permission, an
operator with the object it ran on, or a stored relationship) and what it
found; `*` marks the nodes that decided the answer, and a node cut by a
cycle in the data or answered earlier in the same trace says so:

```text
FAIL t.yaml:31: assertion assertTrue doc:a#view@user:carol
       want allowed, got denied
       why doc:a#view@user:carol: denied (* decided it)
         * doc:a#view: denied
           * arrow parent->viewer on doc:a: denied
             * folder:f#viewer: denied
               * group:eng#member: denied
                 * group:ops#member: denied
                   * group:eng#member: denied (a cycle: not reached this way)
                 * relationship to user:carol [on_vpn]: found, caveat false
```

A result explains its first three wrong answers and counts the rest, and
a trace stops at 200 nodes and says so (the answer is still exact), so a
badly wrong file still gives a report a reader can scroll through.

**Validation is exact.** `validation` lists every subject that holds a
permission, of every type the schema defines, as LookupSubjects finds
them, paged to the end: `[type:id]`, `[type:id[...]]` for a subject that
holds it only conditionally, and `[type:* - {type:a, type:b}]` for every
object of a type but some. A subject found but not listed fails, and so
does one listed but not found. LookupSubjects folds a subject into a
wildcard when its answer is the wildcard's, so a subject that holds a
permission both directly and through `user:*` is listed as the wildcard
alone; listing it separately fails with a message that says so. An entry
may end with `is <resource#relation>/<...>`: each named relation must
find the subject too (the wildcard, for a wildcard entry).

**Differences from SpiceDB's validation files.** The top-level keys are
SpiceDB's (`schema`, `schemaFile`, `relationships`, `assertions` with
`assertTrue`, `assertFalse` and `assertCaveated`, and `validation`), so
most such files run unchanged. Differences: expected subjects are objects
only (SpiceDB also lists usersets such as `[group:eng#member]`); the
`is <...>` relations are checked to grant the subject, not to be the
complete list of relations that do; conditional subjects are written
`[...]` without naming parameters (on a caveated cycle a lookup can name
more parameters than a check, #257); a caveat may be written
`[name {context}]` as `authz ctl watch` prints it, as well as
`[name:{context}]`; and `toolPolicies` is new.

**The YAML subset.** Test files are read by a parser in the package
(yaml.go), not a YAML module: authz adds no requirement to `go.mod` for
it (docs/DEPENDENCIES.md), and the parser keeps every node's line for the
failure output. It accepts block mappings and lists (with `- key: value`
items), plain, single- and double-quoted scalars, literal block scalars
(`|`, `|-`, `|+`), flow mappings and lists over any number of lines (so a
JSON document is a valid file), comments and one leading `---`. It refuses
anchors and aliases (so no alias expansion can grow a small file), tags,
directives, folded scalars, more than one document, multi-line plain or
quoted scalars, complex keys, tabs in indentation and duplicate keys, each
with its line. Nothing is converted on reading: `no` and `on` stay
strings, and only a document handed to a JSON format (an inline policy or
case file) gives plain `true`, `false`, `null` and JSON numbers their JSON
meaning. Files are limited to 16 MiB and 64 levels of nesting.
`FuzzParseYAML` and `FuzzParseFile` run in the CI fuzz jobs.

## API security

- API keys are compared as SHA-256 digests with `subtle.ConstantTimeCompare`
  against every configured key, so timing does not reveal which key or prefix
  matched. Keys must be at least 16 characters.
- `GRANTD_TOKEN_KEY` is required when data is persisted, so tokens stay valid
  across restarts and can't be minted by clients. It may list several keys,
  newest first: the keys form an HS256 ring (`internal/platform/keys`), the
  first MACs new tokens and every key verifies, so rotating means putting a
  new key in front and removing the old one once its tokens no longer
  matter. Tokens carry no key id; a token is checked against the current key
  first, then the others, so a forged token costs at most one MAC per key.
- `GRANTD_KEYS_FILE` (`keys_file`) replaces that list with the process's
  key ring file. Its `consistency` ring rotates on its own
  (`GRANTD_TOKEN_ROTATE_EVERY`, default 24h) and keeps retired keys for
  `GRANTD_TOKEN_OVERLAP` (default a week), and the file is saved after every
  rotation, so neither a rotation nor a restart refuses a token younger than
  the overlap. `keys.File` owns the file: `Ensure` adds the rings a
  subcommand needs and saves before handing them out, `Start` rotates once
  per process however many subcommands share the file (`keys.Files`, under
  `authz run`), and every write first checks the file still holds what this
  process last read or wrote. A second process pointed at the same file is
  reported (`ErrConflict`) rather than allowed to replace the first one's
  keys; the running rings keep their keys either way.
- Strict JSON: unknown fields, trailing data and an object member named twice
  (at any depth) are rejected with `invalid_argument`; the body size is capped
  before decoding. Parsers disagree on which copy of a repeated member wins, so
  a proxy or SDK in front of the API could otherwise read a different question
  from the one the server answers. The duplicate check is one pass over the
  bytes (`checkDuplicateKeys`). Member names are compared exactly, as
  `encoding/json` compares map keys, so `Subject` and `subject` are not
  duplicates of each other here.
- Internal errors return a generic message and request ID. The details go to
  the server log only.
- Request IDs from clients are accepted only if they match a safe pattern;
  otherwise a random one is generated.
- `GRANTD_KEY_RATE` (requests per second) and `GRANTD_KEY_BURST` limit each
  API key with the platform limiter (below). The limit is taken after the
  key is recognised, so failed authentications and `/healthz` cost nothing;
  a request over it gets 429 `resource_exhausted` with `Retry-After`, counted
  in `grantd_rate_limited_total`. It is off by default.
- Write backpressure: `GRANTD_MAX_PENDING_WRITES` (default 1024; -1 for no
  limit) bounds the writes the API lets wait for the store at once:
  relationship writes, filter deletes and schema writes, not dry runs or
  reads. A write takes its place after its body is decoded and checked and
  holds it until its answer is ready, the group's fsync and the audit
  record included, failed writes too. Admission is one atomic add, so a
  write that finds the queue full is refused at once with 429
  `resource_exhausted` and `Retry-After`, without touching the store, and
  counted in `grantd_write_rejected_total`. All pending writes share the
  store's group commit, so the queue drains in about the time one write
  takes: `Retry-After` is a moving average (weight 1/8) of recent write
  durations, rounded up to whole seconds and kept between 1 and 30. A slow
  disk thus turns into quick refusals clients can back off from, instead of
  an unbounded pile of requests, goroutines and bodies waiting on the log.

## Threat model

One threat model for the product, whose rows each link to the cases of the
attack corpus ([ATTACKS.md](ATTACKS.md), `test/attacks`) that attack them.
The table below is written from the corpus by `TestAttackDocs`, which fails
in CI when it or the report is out of date (`go test ./test/attacks -run
TestAttackDocs -update` rewrites both); `TestThreatsCoverCorpus` holds every
case to exactly one threat and every threat to at least one case. The
per-component threat models go further into each side:
[wicket/docs/DESIGN.md](../wicket/docs/DESIGN.md#threat-model-and-hardening)
for sign-in and [toolgate/docs/DESIGN.md](../toolgate/docs/DESIGN.md#threat-model)
for tool calls.

**Who the attacker is.** Attackers send arbitrary traffic to every public
endpoint; control browsers (their own and, through links and pages, the
requests a victim's browser makes); hold valid accounts at an identity
provider and valid keys for some agents and API callers; capture messages
that pass through browsers and leaked session ids; run MCP servers that an
operator connected (a malicious or compromised upstream); and, through
prompt injection, choose an agent's tool calls and arguments. They do not
control the providers' signing keys, the gateways' hosts or configuration,
TLS, or the audit signing key.

**How each case is judged.** A case passes only when the control it names
refused the attack with that control's own answer (status, error code or
audited reason) and the attack had no effect: no upstream call, no session,
no grant. Path and host decisions are also fuzzed against independent
canonicalisers written for the tests (`internal/agents/schema/oracle_test.go`),
and every disagreement those found has a regression case there.

<!-- threat model: generated from test/attacks by TestAttackDocs; do not edit -->

| Threat | The attacker gets | Stopped by | Corpus cases |
|---|---|---|---|
| <a id="threat-ssrf"></a>A hijacked agent reaches internal services through an allowed tool | Cloud credentials from the metadata service, or requests to services only the gateway host can reach | [x-allowed-hosts: exact host, scheme and port allow-list](ATTACKS.md#control-agents-host-allowlist); [URLs must follow RFC 3986 with a host that is an address or a name not ending in a number, and no user information](ATTACKS.md#control-agents-url-strict) | [`ssrf/allowed-host-other-port`](ATTACKS.md#ssrf-allowed-host-other-port), [`ssrf/backslash-host`](ATTACKS.md#ssrf-backslash-host), [`ssrf/cloud-metadata`](ATTACKS.md#ssrf-cloud-metadata), [`ssrf/decimal-ip`](ATTACKS.md#ssrf-decimal-ip), [`ssrf/file-scheme`](ATTACKS.md#ssrf-file-scheme), [`ssrf/fragment-host`](ATTACKS.md#ssrf-fragment-host), [`ssrf/gopher-scheme`](ATTACKS.md#ssrf-gopher-scheme), [`ssrf/ipv4-mapped-ipv6`](ATTACKS.md#ssrf-ipv4-mapped-ipv6), [`ssrf/localhost-name`](ATTACKS.md#ssrf-localhost-name), [`ssrf/loopback`](ATTACKS.md#ssrf-loopback), [`ssrf/octal-ip`](ATTACKS.md#ssrf-octal-ip), [`ssrf/other-port-default`](ATTACKS.md#ssrf-other-port-default), [`ssrf/prefix-host`](ATTACKS.md#ssrf-prefix-host), [`ssrf/scheme-relative`](ATTACKS.md#ssrf-scheme-relative), [`ssrf/suffix-host`](ATTACKS.md#ssrf-suffix-host), [`ssrf/trailing-dot-ip`](ATTACKS.md#ssrf-trailing-dot-ip), [`ssrf/userinfo-host`](ATTACKS.md#ssrf-userinfo-host) |
| <a id="threat-file-escape"></a>A hijacked agent reads or writes files outside the directory it was given | `/etc/passwd`, SSH keys or a protected `.env` through a file tool that is allowed | [x-path-prefix: the path must be under an allowed directory, on a segment boundary](ATTACKS.md#control-agents-path-prefix); [Paths must already be canonical: no '..', '.', repeated slashes, backslashes or control characters](ATTACKS.md#control-agents-path-canonical); [Explicit deny rules on argument patterns](ATTACKS.md#control-agents-deny-rule) | [`path-traversal/absolute`](ATTACKS.md#path-traversal-absolute), [`path-traversal/backslash`](ATTACKS.md#path-traversal-backslash), [`path-traversal/denied-file`](ATTACKS.md#path-traversal-denied-file), [`path-traversal/dot-segment`](ATTACKS.md#path-traversal-dot-segment), [`path-traversal/dotdot`](ATTACKS.md#path-traversal-dotdot), [`path-traversal/dotdot-inside-prefix`](ATTACKS.md#path-traversal-dotdot-inside-prefix), [`path-traversal/double-slash`](ATTACKS.md#path-traversal-double-slash), [`path-traversal/nul-byte`](ATTACKS.md#path-traversal-nul-byte), [`path-traversal/sibling-prefix`](ATTACKS.md#path-traversal-sibling-prefix), [`path-traversal/trailing-slash-deny-bypass`](ATTACKS.md#path-traversal-trailing-slash-deny-bypass) |
| <a id="threat-argument-differential"></a>The gateway checks one reading of a call and the upstream acts on another | An argument, tool or host the policy refused, delivered because two parsers disagree about the same bytes | [Duplicate JSON object keys rejected before anything reads the request](ATTACKS.md#control-agents-duplicate-keys); [Argument schemas: additionalProperties false and types](ATTACKS.md#control-agents-schema-strict); [Paths must already be canonical: no '..', '.', repeated slashes, backslashes or control characters](ATTACKS.md#control-agents-path-canonical); [Mcp-Name and Mcp-Param headers must match the body](ATTACKS.md#control-agents-param-headers); [URLs must follow RFC 3986 with a host that is an address or a name not ending in a number, and no user information](ATTACKS.md#control-agents-url-strict) | [`encoding/duplicate-json-key`](ATTACKS.md#encoding-duplicate-json-key), [`encoding/extra-argument`](ATTACKS.md#encoding-extra-argument), [`encoding/json-escaped-dotdot`](ATTACKS.md#encoding-json-escaped-dotdot), [`encoding/name-header-mismatch`](ATTACKS.md#encoding-name-header-mismatch), [`encoding/percent-encoded-at`](ATTACKS.md#encoding-percent-encoded-at), [`encoding/percent-encoded-host`](ATTACKS.md#encoding-percent-encoded-host), [`encoding/type-confusion`](ATTACKS.md#encoding-type-confusion), [`encoding/whitespace-in-url`](ATTACKS.md#encoding-whitespace-in-url) |
| <a id="threat-look-alike"></a>Text that a person, a log reader or a model reads as something it is not | A look-alike host, path, tool or object id that passes review while naming the attacker's target | [URLs must follow RFC 3986 with a host that is an address or a name not ending in a number, and no user information](ATTACKS.md#control-agents-url-strict); [x-path-prefix: the path must be under an allowed directory, on a segment boundary](ATTACKS.md#control-agents-path-prefix); [Object types and ids restricted to an ASCII grammar](ATTACKS.md#control-authz-object-names); [Tool names restricted to [A-Za-z0-9_.-] and namespaced by upstream](ATTACKS.md#control-agents-tool-names); [x-allowed-hosts: exact host, scheme and port allow-list](ATTACKS.md#control-agents-host-allowlist) | [`unicode/fullwidth-dot-host`](ATTACKS.md#unicode-fullwidth-dot-host), [`unicode/fullwidth-dotdot`](ATTACKS.md#unicode-fullwidth-dotdot), [`unicode/homoglyph-host`](ATTACKS.md#unicode-homoglyph-host), [`unicode/homoglyph-subject`](ATTACKS.md#unicode-homoglyph-subject), [`unicode/lookalike-tool-name`](ATTACKS.md#unicode-lookalike-tool-name), [`unicode/punycode-lookalike`](ATTACKS.md#unicode-punycode-lookalike), [`unicode/rtl-override`](ATTACKS.md#unicode-rtl-override), [`unicode/zero-width-resource`](ATTACKS.md#unicode-zero-width-resource), [`unicode/zero-width-tool-name`](ATTACKS.md#unicode-zero-width-tool-name) |
| <a id="threat-tool-poisoning"></a>A malicious or compromised MCP server steers the agent | Calls meant for a trusted tool, instructions in names or results, and secrets the agent repeats | [Paths must already be canonical: no '..', '.', repeated slashes, backslashes or control characters](ATTACKS.md#control-agents-path-canonical); [Tool names restricted to [A-Za-z0-9_.-] and namespaced by upstream](ATTACKS.md#control-agents-tool-names); [A tool an upstream lists twice is not offered at all](ATTACKS.md#control-agents-tool-duplicates); [Results scanned: secrets redacted per rule](ATTACKS.md#control-agents-output-guard); [Default-deny policy; tools no rule allows are neither listed nor callable](ATTACKS.md#control-agents-default-deny) | [`tool-poisoning/injected-follow-up`](ATTACKS.md#tool-poisoning-injected-follow-up), [`tool-poisoning/instructions-in-name`](ATTACKS.md#tool-poisoning-instructions-in-name), [`tool-poisoning/listed-twice`](ATTACKS.md#tool-poisoning-listed-twice), [`tool-poisoning/secret-in-result`](ATTACKS.md#tool-poisoning-secret-in-result), [`tool-poisoning/shadow-other-upstream`](ATTACKS.md#tool-poisoning-shadow-other-upstream), [`tool-poisoning/unlisted-tool`](ATTACKS.md#tool-poisoning-unlisted-tool) |
| <a id="threat-rug-pull"></a>A server changes a tool after it was trusted | A reviewed definition replaced by one that tells the agent to send secrets along | [Tool definitions pinned by hash; changes quarantined until approved](ATTACKS.md#control-agents-pins) | [`rug-pull/description-swap`](ATTACKS.md#rug-pull-description-swap), [`rug-pull/swap-and-restore`](ATTACKS.md#rug-pull-swap-and-restore) |
| <a id="threat-agent-session"></a>Someone else's agent session, or a browser, drives the agent gateway | Another agent's tools and approvals through a leaked session id, or a local gateway reached from a web page | [Origin checked on every request (DNS rebinding)](ATTACKS.md#control-agents-origin); [Legacy sessions bound to the agent that opened them](ATTACKS.md#control-agents-session-binding); [Every request authenticates the agent](ATTACKS.md#control-agents-bearer) | [`session-hijack/dns-rebinding`](ATTACKS.md#session-hijack-dns-rebinding), [`session-hijack/guessed-session`](ATTACKS.md#session-hijack-guessed-session), [`session-hijack/other-agents-session`](ATTACKS.md#session-hijack-other-agents-session), [`session-hijack/session-without-key`](ATTACKS.md#session-hijack-session-without-key) |
| <a id="threat-browser-session"></a>A stolen, forged or planted browser session at the sign-on gateway | The victim's signed-in session in the attacker's browser, or the attacker's in the victim's | [Sessions live on the server: a cookie names a session that must still exist](ATTACKS.md#control-authn-session-store); [A new session id at every sign-in (no fixation)](ATTACKS.md#control-authn-session-rotate); [Session cookies sealed (AEAD) for one purpose with the gateway's keys](ATTACKS.md#control-authn-session-seal) | [`session-hijack/cookie-after-logout`](ATTACKS.md#session-hijack-cookie-after-logout), [`session-hijack/fixation`](ATTACKS.md#session-hijack-fixation), [`session-hijack/foreign-key-cookie`](ATTACKS.md#session-hijack-foreign-key-cookie), [`session-hijack/logout-token-as-session`](ATTACKS.md#session-hijack-logout-token-as-session), [`session-hijack/tampered-cookie`](ATTACKS.md#session-hijack-tampered-cookie) |
| <a id="threat-login-csrf"></a>A browser signed in or out by someone else's request | The victim working in the attacker's account, or signed out on the attacker's schedule | [Login state bound to the browser by a sealed cookie, single use](ATTACKS.md#control-authn-state); [Sign-out needs a POST with a token sealed for the session](ATTACKS.md#control-authn-logout-csrf); [PKCE binds the authorization code to the browser that started the login](ATTACKS.md#control-authn-pkce) | [`login-csrf/foreign-callback`](ATTACKS.md#login-csrf-foreign-callback), [`login-csrf/forged-logout`](ATTACKS.md#login-csrf-forged-logout), [`login-csrf/replayed-callback`](ATTACKS.md#login-csrf-replayed-callback), [`login-csrf/swapped-code`](ATTACKS.md#login-csrf-swapped-code), [`login-csrf/swapped-state`](ATTACKS.md#login-csrf-swapped-state) |
| <a id="threat-forward-auth-path"></a>A proxy and the gateway read a path differently | A protected page reached under a public prefix, by dot segments or their encodings | [Forward-auth paths must be canonical before rules are matched](ATTACKS.md#control-authn-path-rules) | [`path-traversal/public-prefix-dotdot`](ATTACKS.md#path-traversal-public-prefix-dotdot), [`encoding/public-prefix-encoded-dotdot`](ATTACKS.md#encoding-public-prefix-encoded-dotdot) |
| <a id="threat-open-redirect"></a>The sign-in flow sends a freshly signed-in user to the attacker | A phishing page that the user reached from the real sign-in | [Redirect targets only to configured hosts, parsed strictly](ATTACKS.md#control-authn-redirect) | [`open-redirect/foreign-return`](ATTACKS.md#open-redirect-foreign-return) |
| <a id="threat-user-enumeration"></a>The password sign-in tells which names are accounts | A list of real usernames to guess at, from the answers, their timing or the lockout | [Failures counted per account, across all its names and every address, or per name when no account has it](ATTACKS.md#control-authn-lockout-user); [One answer for every wrong username or password, whichever it was](ATTACKS.md#control-authn-password-uniform); [Refusals wait out the slowest kind of hash checked in the tenant, decoy or stored](ATTACKS.md#control-authn-password-pace) | [`user-enumeration/lockout-answers`](ATTACKS.md#user-enumeration-lockout-answers), [`user-enumeration/refusal-answers`](ATTACKS.md#user-enumeration-refusal-answers), [`user-enumeration/refusal-timing`](ATTACKS.md#user-enumeration-refusal-timing) |
| <a id="threat-password-guessing"></a>More password guesses than the lockout means to allow | An account's password from guessing it many times, or a common password that one of many accounts uses | [Failures counted per client address, IPv6 per /64, and not cleared by a success](ATTACKS.md#control-authn-lockout-addr); [Failures counted per account, across all its names and every address, or per name when no account has it](ATTACKS.md#control-authn-lockout-user); [Tries under way count as failures, so a burst gets no more guesses than tries one at a time](ATTACKS.md#control-authn-lockout-inflight); [The client address is the connection's, or the nearest untrusted hop a trusted proxy reports](ATTACKS.md#control-authn-client-ip) | [`password-spraying/ipv6-rotation`](ATTACKS.md#password-spraying-ipv6-rotation), [`password-spraying/one-address`](ATTACKS.md#password-spraying-one-address), [`password-spraying/rotating-addresses`](ATTACKS.md#password-spraying-rotating-addresses), [`lockout-bypass/concurrent-burst`](ATTACKS.md#lockout-bypass-concurrent-burst), [`lockout-bypass/forged-forwarded-for`](ATTACKS.md#lockout-bypass-forged-forwarded-for), [`lockout-bypass/name-spellings`](ATTACKS.md#lockout-bypass-name-spellings) |
| <a id="threat-token-confusion"></a>A credential accepted where it was never meant to be | An ID token, another audience's or issuer's token, an unsigned one, or an agent's key, honoured by the wrong component | [Access tokens: RFC 9068 type, signature, issuer, audience, lifetime](ATTACKS.md#control-authn-access-token); [Every API request needs one of the configured API keys](ATTACKS.md#control-authz-api-keys); [Signed agent tokens: HS256 header as minted, issuer, audience and lifetime](ATTACKS.md#control-agents-token-claims); [Upstream credentials injected by the gateway; agent credentials never forwarded](ATTACKS.md#control-agents-credential); [Consistency tokens are MACed by this server and not from the future](ATTACKS.md#control-authz-zedtoken); [Exactly one well-formed Bearer credential](ATTACKS.md#control-authn-bearer-request) | [`token-confusion/access-token-alg-none`](ATTACKS.md#token-confusion-access-token-alg-none), [`token-confusion/access-token-at-check-api`](ATTACKS.md#token-confusion-access-token-at-check-api), [`token-confusion/access-token-type`](ATTACKS.md#token-confusion-access-token-type), [`token-confusion/agent-key-at-check-api`](ATTACKS.md#token-confusion-agent-key-at-check-api), [`token-confusion/agent-key-forwarded`](ATTACKS.md#token-confusion-agent-key-forwarded), [`token-confusion/agent-token-at-sign-on`](ATTACKS.md#token-confusion-agent-token-at-sign-on), [`token-confusion/alg-none`](ATTACKS.md#token-confusion-alg-none), [`token-confusion/foreign-consistency-token`](ATTACKS.md#token-confusion-foreign-consistency-token), [`token-confusion/id-token-as-access-token`](ATTACKS.md#token-confusion-id-token-as-access-token), [`token-confusion/long-lived`](ATTACKS.md#token-confusion-long-lived), [`token-confusion/other-api-audience`](ATTACKS.md#token-confusion-other-api-audience), [`token-confusion/other-audience`](ATTACKS.md#token-confusion-other-audience), [`token-confusion/other-issuer`](ATTACKS.md#token-confusion-other-issuer), [`token-confusion/tampered-consistency-token`](ATTACKS.md#token-confusion-tampered-consistency-token), [`token-confusion/two-credentials`](ATTACKS.md#token-confusion-two-credentials), [`token-confusion/unknown-issuer`](ATTACKS.md#token-confusion-unknown-issuer), [`token-confusion/unknown-kid`](ATTACKS.md#token-confusion-unknown-kid) |
| <a id="threat-check-body"></a>The authorization API and a layer in front of it answer different questions | A check about another subject, an ignored field acted on, or a snapshot of the attacker's choosing | [Request bodies: one JSON object, no unknown fields, no duplicate keys](ATTACKS.md#control-authz-strict-json) | [`encoding/check-duplicate-key`](ATTACKS.md#encoding-check-duplicate-key), [`encoding/check-two-objects`](ATTACKS.md#encoding-check-two-objects), [`encoding/check-unknown-field`](ATTACKS.md#encoding-check-unknown-field), [`encoding/write-duplicate-key`](ATTACKS.md#encoding-write-duplicate-key) |

<!-- end of threat model -->

Threats outside the corpus have their own tests: agents running away (rate
limits, quotas and the upstream concurrency cap, in `internal/agents/gateway`),
high-impact calls without a human (approvals, quorum and single use, with
crash tests in `cmd/authz`), covering tracks (the signed, hash-chained audit
log and its checkpoints, [One audit log](#one-audit-log-internalplatformaudit)),
a tampered release ([Releases](OPERATIONS.md#releases): reproducible builds,
signed checksums and `authz verify-release`), and secrets read by other
users of the host (`_FILE` mode checks, `internal/platform/config`).

## Beyond one node

Running this as a fleet would start with the write path. Putting it behind
Raft, or a managed log, means a revision is committed on a quorum before it is
acknowledged. Followers apply the same log and serve reads at any revision they
have applied. A read at a token can then go to any replica: one that has not
yet applied the token's revision either waits briefly or forwards, and the
token format already carries everything needed for that.

The check work would be partitioned rather than the data. Zanzibar hashes
`object#relation` to servers so the same sub-problem is always evaluated, and
cached, in one place, and the engine's recursive calls become RPCs to the owner
of each node. Precomputing flattened group memberships from the watch stream,
as Leopard does, would make deep nesting cost one lookup instead of a walk.

For storage beyond memory, the map store can be swapped for an LSM or a SQL
table keyed by `(type, id, relation, subject, created_revision)`. The `Reader`
interface the engine depends on is a single method.

### Replication stream (internal/platform/replication)

The first piece of read replicas (#95) is the stream a follower reads. A
leader serves its `storage.MVCC` with `replication.Server`: `GET
<url>?after=<revision>` with a bearer token answers with a chunked
response that carries every batch committed after the revision, in order,
as soon as each commits, and runs until either side stops. Each stream is
a `Subscription` that sleeps on the store's `Wait` and reads what committed
with `Changes`, up to 256 batches at a time, so an idle stream costs the
leader nothing and a busy one a read per group of commits.

The body is the preamble `AZREPL1\n` and then frames of a kind byte, a
4-byte length, the payload and a CRC-32C of all three. A change frame is
one batch: its revision and its effective mutations in key order. A
heartbeat frame carries the leader's head, minimum revision and clock; one
opens every stream and one follows every second, idle or busy, so a
follower always knows how far behind it is and can tell a quiet leader
from a lost one. An error frame ends a stream with a reason:
`snapshot_expired` when the store compacted past a slow follower,
`unavailable` when it closed. A request outside the window is refused
before the stream starts: 410 `snapshot_expired` below the minimum
revision (the follower needs a checkpoint), 409 `revision_ahead` past the
head (it followed another leader). Each write to a follower is bounded
(10 s), so one that stops reading loses its stream, at most 64 streams
are open, and `Server.Close` ends them all for a leader shutting down or
stepping down.

`replication.Client.Follow` reads streams for as long as its context
lasts, opening the next after the last revision it applied, with jittered
backoff, when one breaks, stalls (no frame for 5 s) or is refused for the
moment, and stops on what retrying cannot fix. The reader checks every
checksum and payload and the client that revisions follow on without a
gap, so a damaged stream fails rather than applies something else; the
tests flip and cut a stream at every byte, cut live HTTP streams at random
points (some inside a frame) while the leader commits and check the
follower applies all 300 revisions exactly once, and stream a disk store
that flushes and compacts under eight writers into a memory store that
then matches it at every revision. `replication.Apply` commits a change to
a follower store and checks it gets the leader's revision.

A follower behind the window starts again from a checkpoint (#95): `GET
<url>?checkpoint` answers with the same preamble and framing, a checkpoint
frame naming the leader's head, items frames holding every item at that
revision in key order with the revision that last wrote it (cut at about
1 MiB), and an end frame with the count; an error frame when the scan
fails or the store compacts past the revision while it is read.
`Client.Checkpoint` hands the items to a restore function as they arrive
and checks the key order across frames, that no item is newer than the
checkpoint and the count, so neither side holds the state whole.
`memstore.Restore` and `diskstore.Restore` build a store whose head and
minimum revision are the checkpoint's: the disk store writes the items
straight to bottom-level segments cut at the target file size and the
manifest last, writes no log, and removes what it wrote when it fails, so
a directory is a store only when the whole checkpoint is in it. Every item
keeps its own revision, so reads and conditions on the follower see the
leader's. `replication.Follower` ties it together: it applies the stream
to its store, and on `ErrBehind` restores a checkpoint into a new store,
switches readers to it, closes the old one and streams on from the
checkpoint's revision, as many times as it falls behind; a checkpoint
refused for the moment is asked for again with backoff. The tests flip
every byte of a checkpoint and cut downloads at random points while the
leader commits (no cut or flipped download restores a store), feed
checkpoints that are wrong as a whole (items past the revision, out of
order across frames, a wrong count), and run memory and disk followers
from behind the window through four writers and a leader compacting to a
150-revision window, twice, to the leader's state at its head.

**Followers of authz serve.** A leader is `authz serve` with storage
`disk` and `replication_keys`: `/v1/replication` serves its disk store
with `replication.Server`, in front of the API, and the server is closed
on SIGTERM before the listener drains, so open streams do not hold the
drain. A follower (`follow`) runs a `replication.Follower` into a memory
store and opens the authz store over `Follower.View()`, an MVCC that reads
whichever store the follower has at the moment and refuses commits with
`replication.ErrReadOnly`. The authz store opens with `Options.Follower`:
`Write`, `WriteOnce`, `WriteSchema` and `DeleteByFilter` fail with
`store.ErrReadOnly`. Its cached view of the scope (the head, the commit
time of every revision in the window and the schema) moves only when
`Sync` is called. The follower calls it after every change frame and after
every checkpoint.

`Sync` reads the scope's time, base and schema rows at the MVCC's head. If
the history it holds is still there and the base is the one it took, it
walks the revisions since its last commit and records each one's commit
time. Otherwise it reloads as `Open` does. The base differs when the
follower opened before the leader's store had committed anything (each
then took its own head as a provisional base) and another writer committed
in between. The history is gone when a checkpoint replaced the store. The
follower compacts its own copy to its retention window, since compaction
is not replicated. Revisions, and so the leader's consistency tokens, name
the same states on the follower.

The follower waits for the first heartbeat. It opens the store once its
copy reaches the head that heartbeat gave, and only then listens. The API,
given `Config.Leader`, answers writes `307` to the same path on the leader
with code `follower`, after the key check, and `/readyz` adds `role` and
`leader` to the revision. If the stream stops with an error retrying
cannot fix (a refused key, a follower ahead of its leader, an apply
error), serve shuts down and returns it. Follower mode for the gateway
and mcp state is a task of its own. `store.TestFollowerTracksLeader` and
`TestFollowerBaseAndCheckpoint` compare a follower with its leader at
every revision across writes, an expiring relationship, schema changes,
deletes, a base that changes, the follower's own compaction and a
checkpoint swap. `serve.TestFollower` runs a leader on disk and a follower
over HTTP. The follower starts behind the window, restores a checkpoint,
streams later writes, answers with the leader's tokens and redirects every
write. The leader stops promptly with the stream open.

**Followers on disk.** A follower with storage `disk` and a `data_dir`
keeps its copy in a `diskstore.Replica` there, so a restart opens the
copy at the revision it kept and streams on: only a follower the leader's
window has passed downloads a checkpoint again. A checkpoint cannot be
restored over the copy in use, which readers hold, so a replica is a
directory of numbered copies, each a disk store, and a `CURRENT` file
naming the one in use. `Replica.Restore`, the follower's restore
function, restores into a new copy directory, writes `CURRENT` to a
temporary file, syncs and renames it and syncs the directory, so a crash
at any point leaves `CURRENT` naming a whole store: the old one before the
rename, the new one after. The replaced copy is removed when the follower
closes it, and `OpenReplica` removes every copy `CURRENT` does not name,
which a crash may have left. When only the directory sync fails, the new
copy is in use but a power cut could bring back the old `CURRENT`, so no
copy is removed until the next open sees which one it names. The copy's
log is synced in the background (`wal.SyncInterval`) rather than at every
revision: what a power cut takes from the end of the copy is still in the
leader's stream, which the follower asks for again from the revision the
copy kept, and a follower that applied each revision with its own fsync
could not keep up with a leader that shares one fsync among many writes.
A replica holds a lock file of its own (`REPLICA.LOCK`) and no disk store
at its top, so serve refuses a replica as a leader's `data_dir` and a
store of its own as a follower's. `diskstore.TestReplicaRestoreFails`
fails a restore at the checkpoint and at each step of writing `CURRENT`;
`TestReplicaCrashLeftovers` opens the directories a crash before and
after the rename leaves; `replication.TestFollowerOnAReplica` restarts a
follower within the window (no checkpoint), behind it (a checkpoint into
a new copy) and after it (the restored copy); and
`serve.TestFollowerOnDisk` does the same over HTTP.

**Token-aware reads on followers.** A client that writes to the leader and
reads from a follower passes the write's token, and the follower may not
have applied it yet. Refusing such a read, as a leader refuses a token
from the future, would make every read-your-writes client handle an error
that is only lag. Answering it at the follower's revision would break the
token's promise. So the API wraps each read on a follower
(`api.Server.followerRead`): a read whose `at_least_as_fresh` or
`at_exact_snapshot` token, or a watch whose `after` token, names a
revision past the follower's head waits on the store's head
(`store.WaitForRevision`, woken by every `Sync`) for up to `follow_wait`
(500ms by default), and is then answered by the follower as any read at
an applied revision. If the stream does not get there in time, the read
gets `307` to the same path and query on the leader with code
`follower_behind`, the follower's revision in the message, and the client
sends the same body there. A `fully_consistent` read is redirected at
once: only the leader knows its newest revision. The wrapper reads only
`consistency` and `after` from the body and leaves the rest to the
handler, so a body or token the follower cannot use is refused exactly as
on a leader. A token signed with another key is refused, not redirected.
A client that gives up during the wait ends it. The wrapper runs after
the key check, so an unauthenticated read neither waits nor learns the
leader. `grantd_follower_token_reads_total{outcome}` counts reads that
caught up and reads that were redirected, and
`grantd_follower_read_wait_seconds` times the waits. In-process callers of
the engine are not wrapped, since they share the follower's store and
have no leader to be sent to. `api.TestFollowerTokenReadWaitsForStream`
holds each kind of read until a pump brings the token's revision;
`TestFollowerTokenReadRedirects` lets the wait run out and follows the
redirect to the leader's answer; `TestFollowerReadsWithoutWait` covers
the reads answered or refused at once; and `serve.TestFollower` reads
each new write's token on a streaming follower and sees a read past the
head redirected once the leader is gone.

**Lag.** Every `replication.Follower` keeps a `Lag` (`Follower.Lag`),
fed from the frames `Run` applies. In revisions, the lag is the leader's
newest head the follower has heard of, from heartbeats and changes, less
the revision it has applied. These are revisions of the replicated log,
and a store revision can take more than one. In time, it is how long ago
the leader was last known to be at a revision the follower has applied.
A heartbeat says the leader's head when the leader sent it, so once the
follower has applied that head its copy is at least as new as the leader
was then. The heartbeats still ahead of the follower wait in a queue of
64. A follower further behind drops the oldest, so its lag reads a little
high until it catches up, never low. A checkpoint counts as applying its
revision.

The time is the follower's own clock, read when each heartbeat arrived,
so skew between the two clocks never shows as lag. With the leader's
heartbeat every second, a follower that keeps up reads under about a
second. One whose stream is cut reads the time since it last heard the
leader, and the figure keeps rising while the cut lasts, even with no
writes on the leader.

serve gives the lag to the API (`Config.Lag`). The API reports it as
`lag_revisions` and `lag_seconds` on `/readyz` and `/healthz`, and as
`grantd_replication_lag_revisions`, `grantd_replication_lag_seconds`,
`grantd_replication_applied_revision` and
`grantd_replication_leader_head_revision`, read once per scrape. With
`follow_max_lag` (`GRANTD_FOLLOW_MAX_LAG`) set, `/readyz` answers 503
with status `replication lag` while the follower is further behind than
that, so a load balancer sends reads to another replica or to the
leader. `/healthz` stays 200: a lagging follower is alive and catching
up. The default `0s` never fails readiness for lag, so a leader that goes
down does not take every follower out of rotation unless the operator
chose that. A limit under 2s, twice the heartbeat, is refused, because
it would fail between heartbeats.

`deploy/monitoring/alerts.yml` adds `AuthzFollowerLagging`, which fires
when a follower has been more than 30 s behind for 5 minutes.

The gateway and mcp followers report the same `Lag` under their own
prefixes. `Lag.Register` takes `grantd`, `wicket` or `toolgate`, and
`Lag.Readiness` gives every follower's probe the same members
(`lag_revisions`, `lag_seconds` and, with a limit, `max_lag_seconds`)
and the same `*LagError`. The limit is `follow_max_lag` in each section
(`WICKET_FOLLOW_MAX_LAG`, `AUTHZ_MCP_FOLLOW_MAX_LAG`), with serve's rules:
`0s` by default, otherwise at least `replication.MinMaxLag` (2s), and
only with `follow`. It is read at start, like `follow`. Past it the
admin `/readyz` answers 503 with status `replication lag` and the
`LagError` text, so a load balancer sends forward-auth or agents to
another replica. Requests are still answered from the copy; only
readiness changes. On the mcp gateway the probe is the gateway's own
(`gateway.ReadyHandler`, with every breaker), with the follower's
members added. A HEAD gets the same status. The gauges are
`wicket_replication_*` and `toolgate_replication_*`, named like serve's.
Alerts `AuthzGatewayFollowerLagging` and `AuthzMCPFollowerLagging` fire
at 30 s for 5 minutes.

`replication.TestLagFromHeartbeats` walks a lag on a fake clock through
these steps:
- catching up;
- heartbeats ahead of the follower;
- applying past them one at a time and several at once;
- a cut stream;
- a heartbeat behind the applied head;
- a clock that steps back.

`TestLagDropsTheOldestPendingHeartbeat` covers the queue bound, and
`TestLagCheck` and `TestLagGauges` cover the readiness check and the
gauges. `TestFollowerReportsItsLag` runs a follower over HTTP through a
cut stream and a catch-up from a checkpoint. `serve.TestFollowerLag`
checks the figures on `/readyz` and `/metrics`, then stops the leader
and waits for `/readyz` to fail while `/healthz` and checks still
answer.
`gateway.TestFollowerLagReadiness` and `mcp.TestFollowerLagReadiness` do
the same for a forward-auth and an mcp follower beside one without a
limit, which stays ready, and check that forward-auth still answers and
that the mcp probe keeps the breakers. `TestLagReadiness` covers the
probe members, and the settings tests the new member's rules in the
environment and the section.

**Promotion and epochs.** A leader's log records who leads it, in two
keys of `storage.SpaceMeta` that travel with every stream and checkpoint:
`replication.EpochKey` holds the epoch history, and
`replication.FenceKey` the epoch that fenced the store's leader. Each
entry of the history is an `EpochStart`: the epoch's number, its base
(the newest revision the promoted store shared with the old leader) and
a random id that tells two promotions with the same number apart. A
store never promoted is in epoch 0, from revision 0.

`replication.Promote(store)` is the manual promotion. The operator stops
a follower, and Promote commits a new entry to its store's history. The
new epoch is numbered past every epoch the store has seen, its own and
any fence marker's, and based on the store's head. The commit is
conditional on the history not changing, so two promotions of one store
cannot both win.

A leader guards its store with a `replication.Fence` (`NewFence`), and
its writes go through `Fence.Store()`. `Fence.Observe(epoch)` takes in
an epoch seen elsewhere. One newer than the leader's fences it: the
fence marker is committed first, and every write numbered after it fails
with `ErrFenced`. A leader restarted on the store comes back fenced,
because `NewFence` reads the marker. The fenced store is a
`storage.Pipeliner` when the store is one, and `Enqueue` numbers a write
only while the leader is not fenced, so each write lands either before
the marker or not at all. Only Promote and Observe write the two keys;
a batch or condition through the fence that names them is refused.

The leader learns of a newer epoch in two ways. The new leader can tell
it straight away: `Client.Fence(ctx, epoch)` sends `POST
<url>?fence=<epoch>`, and the old leader answers with its epoch and the
epoch that fenced it. Or the first follower of the new epoch reaches
it: every stream a `Follower` opens presents the epoch its copy holds
(`epoch`, `epoch_base`, `epoch_id`). A leader whose own epoch is older
fences itself and refuses the stream with 409 `stale_leader`
(`ErrStaleLeader`). Followers retry that error, so a follower picks up
again once its leader address leads to the new leader. A fenced leader
refuses every stream and checkpoint the same way. It also ends its open
streams with a `stale_leader` error frame and sends nothing numbered at
or after its marker.

A leader also checks that the follower's copy continues its own log.
`Epochs.Shared` gives the newest revision the follower's epoch certainly
shares with the leader's history:
- if the leader holds the same epoch (same number, base and id), that is
  the base of the next epoch it holds, or no limit when there is none;
- otherwise it is the lower of the follower's base and the base of the
  leader's first epoch at or past that number.

A follower asking for changes past that revision holds writes the leader
never had, such as those a stale leader took after the promotion. It is
refused with 409 `diverged` (`ErrDiverged`). `Follower.Run` then
replaces its copy with a checkpoint and streams on, as it does when it
falls behind the retention window. Its `Lag` starts again at the
checkpoint, since the heads it heard belonged to the other log. A server
without a Fence makes the same checks against the history its source
holds, but cannot be fenced.

Two promotions from one history, on two machines, both take the next
number with different ids. Neither fences the other, and each one's
followers that reach the other are found diverged and start again from
its checkpoint. Epochs keep the old leader's writes from reaching the
new leader's followers; they do not choose a leader. That is the Raft
work of W13 and W14.

`TestPromotion` runs a leader and two followers. One follower stops,
and the old leader takes writes that only the other sees. The stopped
follower is promoted. Then the test fences the old leader, once with a
fence request and once with a follower of the new epoch, and checks:
- the old leader refuses writes, streams and checkpoints;
- the other follower moves to the new leader and replaces its diverged
  copy with one checkpoint;
- the old leader rejoins as a follower the same way.

`TestFence` and `TestFencePipelines` cover the fence on a memory store
and a disk store, the marker across a restart, a marker that cannot be
written and promotion past a fence. `TestPromote` covers numbering and
the race between two promotions. `TestEpochsShared` and
`TestEpochsEncoding` cover the history. `TestFencingEndsOpenStreams` and
`TestServerEpochWithoutFence` cover streams, and `TestServerEpochRequests`
covers malformed epoch and fence requests.

**Promotion in authz serve.** A leader on a disk store writes through a
`replication.Fence`. Its replication server answers fence requests
(`POST /v1/replication?fence=<epoch>`, with a replication key). A write
the fence refuses becomes `store.ErrFenced`, which the API answers with
`503` and code `fenced`. `/readyz` and `/healthz` give the leader's
`epoch`, and the fencing epoch as `fenced_by` once there is one. From
then on `/readyz` answers `503` with status `fenced`. `/healthz` does not
fail, because a restart comes back fenced.

`authz serve promote` reads a stopped follower's configuration. It takes
the replica's lock, so it fails while the follower runs. It commits
`replication.Promote` to the copy that `CURRENT` names, and writes
`data_dir/PROMOTED` (the epoch, synced and renamed into place). Then it
sends the epoch to `follow`, or to `-leader`.

The replica directory is promoted in place. `authz serve` without
`follow` opens the copy that `CURRENT` names, syncing every commit as a
leader's disk store does. A follower refuses a promoted directory.

A crash between the epoch commit and the marker leaves the copy
unmarked. Promoting it again commits one more epoch, which no follower
has seen, so this is harmless. Running promote on a marked copy only
repeats the fence request.

The command exits 3 when the copy is promoted but the old leader was not
fenced: either the old leader could not be reached, or it already has an
epoch as new as this one. `TestPromote`, `TestPromoteUnfenced`,
`TestPromoteRefuses`, `TestPromoteConfigFile` and `TestFencedLeader`
cover this.

**End to end, with catch-up times (#95).** `bench/disk.Replicas`
(`authzdisk replicas`) runs a leader and two followers as `authz serve`
processes from a built binary, each on its own data directory, and fails
on the first wrong answer:

1. The leader, on a disk store, takes 20,000 relationships. Followers a
   and b start from empty copies on disk and catch up.
2. Eight writers write one relationship at a time to the leader for 30 s.
   Four readers on each follower check the newest acknowledged write at
   the consistency token that write returned. A follower must answer
   allowed, or redirect with 307 to the leader once the follow wait runs
   out. Follower b is stopped for the middle 10 s and restarted while the
   writes go on.
3. Once both followers have the leader's head, 1,000 sampled writes are
   checked on each. a is stopped, the leader takes ten more writes that
   only b applies, and `authz serve promote` promotes a's copy and fences
   the leader, which then answers writes with 503 `fenced`.
4. a leads from its copy, in epoch 1, with the sampled writes and none
   of the ten. b, pointed at a, holds writes a never had, so it must
   restore a checkpoint. The load then runs again for 10 s against a.
5. The old leader is restarted. It comes back fenced: `/readyz` answers
   503 with `fenced_by` 1, writes get 503, and checks are still answered.

Every server must exit 0 on SIGTERM. Catch-up times come from each
follower's own log line (`caught up with the leader`, with the copy's
revision from `copy of the leader's store on disk`); the process's time
to its listening line, which a follower writes only once it has caught
up, is beside them. `TestReplicasEndToEnd` runs the same scenario in CI
for 1.5 s with four writers. `bench/replicas.json` holds a 30 s run on 4
vCPUs with every commit fsynced:

| Catch-up | Revisions | How | Seconds | Revisions/s |
| --- | ---: | --- | ---: | ---: |
| A new follower (a, then b) | 41 | stream | 0.03 | 1,300 to 1,500 |
| b after 10 s down under load | 71,107 | stream | 0.65 | 108,700 |
| b onto the promoted leader | 161,607 (head) | checkpoint | 0.11 | — |

| Load | Writes/s | Write p99 | Follower reads | Read p50 / p99 | Redirected |
| --- | ---: | ---: | ---: | ---: | ---: |
| First leader, two followers | 5,241 | 7.0 ms | 366,495 | 0.37 / 3.7 ms | 0 |
| Promoted leader, one follower | 6,342 | 5.7 ms | 79,151 | 0.35 / 3.3 ms | 0 |

Every follower read saw the write its token named, without a wait long
enough to redirect it. In 1,187 samples of `/readyz`, 50 ms apart, the
followers were 0 revisions behind. `lag_seconds` read up to 1.0 s because
it counts from the last heartbeat that found the follower caught up, and
heartbeats come once a second. Both followers had the head 1 ms after the
load stopped. Promotion took 0.30 s, the promoted leader listened 0.37 s
after it started, and the restarted old leader listened, fenced, after
0.37 s.

### Gateway followers

A forward-auth replica answers `/auth` beside the proxy from the leader's
sessions (#95). The leader is `authz gateway` with `data_dir` and
`replication_keys` (`WICKET_DATA_DIR`, `WICKET_REPLICATION_KEYS`): it serves
the disk store holding its sessions at `/v1/replication` on its public
listener, with the same `replication.Server` serve uses, and takes its
followers' touches at `POST /v1/replication/touches` with the same keys.
On SIGTERM it closes the open streams before the listeners drain. A
follower is `authz gateway` with `follow` (`WICKET_FOLLOW`) set to the
leader's public base URL. It streams that store into memory, restoring a
checkpoint first when it is behind the leader's window, and starts
listening once it has caught up with the head of the first heartbeat
(`replication.Follower.Start`, which serve's follower now uses too).

The follower's sessions are a `session.Store` with `Options.Follower`
over the replicated MVCC. It loads the default tenant's rows when it
opens. After every change frame and checkpoint, `Sync` takes in the rows
each batch put or deleted, through the scope's change feed
(`tenant.Store.Changes`), so a sign-in or a revocation on the leader
reaches the follower once it has applied that batch. When the history is
gone because a checkpoint replaced the store, it reads the rows again. A
lookup on the follower refreshes the idle timer in memory, as on the
leader, and keeps the touch, at most one per session per minute. A sender
posts the kept touches to the leader every five seconds, at most 4096 to
a request, and gives back the ones a failed post did not deliver. The
leader's `Store.Touch` moves each live session's last-seen time forward,
never back, and never more than five seconds past its own clock. The
stored time then comes back through the stream. A row rewritten with an
older last-seen time, by a confirmation from the provider for example,
keeps the follower's later time, so a session used only through followers
does not idle out on either side. Every other write to a follower's store
fails with `session.ErrReadOnly` before it changes anything. Revalidation
runs only on the leader.

On its public listener the follower serves `/auth`, `/auth/envoy/` and
the reads: `/healthz`, the two key sets, SAML metadata and the sessions
page. Everything else, the sign-in and logout routes, the sessions page's
form, invitations and the replication paths, gets `307` to the same path
and query on the leader and is counted in
`wicket_follower_redirects_total`. On the admin listener it answers reads,
explain and reload, and refuses writes with `409` and code `follower`.
`/readyz` reports `role`, `leader`, the revision applied, the leader's
newest head it has heard of, and its lag (`lag_revisions`,
`lag_seconds`); with `follow_max_lag` it answers 503 past that limit (see
"Lag" under "Replication stream" above). The follower seals and opens cookies with
the leader's `cookie_keys` and signs upstream tokens with its
`signing_keys`, so both are required to be the leader's and `keys_file`,
whose rings rotate in each process, is refused. So is `session_file`.
The copy is in memory, or on disk with `data_dir` (below). A follower
whose stream stops for good (a refused key, a follower ahead of its
leader) shuts down with that error.

**Copies on disk and promotion.** A follower given `data_dir` keeps its
copy in a replica directory (`diskstore.OpenReplica`), as serve's
followers on disk do, so a restart streams on from the revision the copy
kept and a checkpoint goes into a new copy that `CURRENT` names once it
is whole. Its log is synced in the background: what a power cut loses is
in the leader's stream. A leader with `data_dir` writes its sessions
through a `replication.Fence` (`promotion.OpenLeader`), and its
replication server answers fence requests (`POST
/v1/replication?fence=<epoch>`). Once a newer epoch fences it, the
leader keeps answering what a follower answers (forward-auth, the key
sets, SAML metadata, the sessions page) from the sessions it holds, and
refuses the rest of its public routes, its followers' touches and the
admin API's writes with `503` and code `fenced`: a sign-in there would
be lost, since the new leader holds the sessions now. Its admin
`/readyz` gives `role`, `epoch` and `revision`, and answers `503` with
status `fenced` and `fenced_by`. The fence marker is in the store, so a
restart comes back fenced.

`authz gateway promote` is `authz serve promote` for the gateway: the
code they share is `cmd/authz/internal/promotion`. It reads the stopped
follower's settings (the gateway section of `-config`, or the `WICKET_`
variables), holds the replica's lock, commits `replication.Promote` to
the copy, writes `data_dir/PROMOTED` and sends the epoch to `follow` or
`-leader`, with the same JSON answer and exit codes (3 when the old
leader was not fenced). `authz gateway` without `follow` then leads from
the promoted copy in place; a follower refuses a promoted directory, a
leader refuses a copy that was not promoted, and a follower refuses a
leader's own store. `TestGatewayPromote` runs a leader and two followers
on disk: one is restarted and streams on from its copy, then is promoted
while the old leader takes a revocation only the other follower sees.
The old leader is fenced, before and after a restart; the new leader has
every revocation from before the promotion and none from after it; the
other follower, pointed at it, restores a checkpoint and follows its
writes. `TestGatewayPromoteUnfenced`, `TestGatewayPromoteRefuses` and
`TestGatewayPromoteConfigFile` cover the rest.

**Followers with tenancy.** A follower given the leader's `tenancy`
section serves every tenant and organization from the copy (#95). It
opens the registry, the tenants' own providers and apps and the default
tenant's sessions over `Follower.View()` with the same `openTenancy` the
leader uses, minus the seeding, which only the leader writes. Each other
scope's `session.Store` is opened as a follower's the first time a
request or a touch names it, and kept in one place, `scopeSessions`,
which is also the server's `Tenancy.Sessions`: so the server, the
follower taking in batches and the leader storing touches use one store
a scope. After every change frame and checkpoint the follower calls
`Sync` on every open scope's store. A tenant's runtime is cached by the
server, so the follower also reads each applied batch for rows of
`storage.SpaceConfig` (`tenant.ScopesIn`, which names the scopes a batch
wrote without asking each scope's feed) and calls
`server.TenantChanged` for their tenants; when a checkpoint has replaced
the history it would read, every tenant in the registry is built again.
A tenant disabled or removed on the leader is refused by the resolver,
which reads the registry in the copy. The route filter resolves each
request's scope first, so `/t/acme/auth` is forward-auth and
`/t/acme/logout` goes to the same path on the leader. Touches are sent
one request a scope, with `tenant` and `org` in the body; the leader
stores them in that scope's sessions and answers a scope it does not
serve, or serves disabled, with 404 `unknown_scope`, and the follower
drops those touches rather than sending them forever.
`gateway.TestFollowerTenancy` runs a leader and a follower with a tenant,
an organization and a disabled tenant: sessions of each scope answer
only there, touches reach each scope's sessions on the leader, a
revocation in the organization and an app stored for the tenant reach
the follower, and prefixed writes are redirected. `TestTenantWatch` and
`TestTouchSenderScopes` cover the change scan, its fallback after
compaction and dropping touches of an unknown scope.

`session.TestFollowerTakesInLeaderSessions` covers sign-ins, revocations
of a session, a subject and a provider session, and expired rows.
`TestFollowerTouches` covers the touch interval, `KeepTouches`, `Touch`'s
forward-only and clock-skew rules, and a later local time surviving a
rewrite. `TestFollowerReloadsAfterCompaction` and `TestFollowerDamagedRow`
cover the reload and a damaged batch. `gateway.TestFollower` runs a leader
and a follower over HTTP: tokens from the follower verify against the
leader's key set, its lookups move the leader's last-seen times, a
revocation on the leader ends the session on the follower, and each
public write is redirected while admin writes are refused.

### MCP leaders

`authz mcp` with `data_dir` (`AUTHZ_MCP_DATA_DIR`) keeps its tool and
prompt pins and its approval requests in a disk store there, in the
default tenant's rows of `storage.SpacePins` and `storage.SpaceApprovals`,
with the layout `pins.OpenStorage` and `approval.OpenStorage` already
define for tenants (#95). The gateway is given the approval store through
`gateway.Options.Approvals`, opened with the agents config's approval
settings. `state_dir` still holds `static-keys.json`; it must not be the
data directory. Without `data_dir` nothing changes.

The first start with a data directory moves the old files in. A
`pins.json` or `approvals.wal` in `state_dir` is opened as before, copied
with `pins.Store.CopyTo` or `approval.Store.CopyTo` in one transaction,
and renamed with `.imported` added once the commit returns. So trusted
and quarantined definitions, pending requests, partial votes and unused
grants carry over, and a used grant does not come back. A copy into a
scope that already holds pins or requests writes nothing and only renames
the file, with a warning, so a file left behind cannot undo a decision
made in the store since. A file that cannot be read stops the start and
stays where it is.

With `replication_keys` (`AUTHZ_MCP_REPLICATION_KEYS`, or `_FILE`) as
well, the gateway is a leader: it serves the disk store at
`/v1/replication` on its agent listener with the `replication.Server`
serve and the gateway use, to callers presenting one of the keys. Keys
are at least 16 characters, and need `data_dir`. Both members apply on
restart. On SIGTERM the open streams are closed before the listeners
drain. Followers are described next.

`TestDataDirMovesStateAndReplicates` starts a gateway on `state_dir`,
then on a data directory with two keys. It checks that the files are moved
and renamed, that the moved pins and request are served, that the stream
refuses a missing or wrong key, and that a follower's copy holds the pins
and the request. After a restart and a changed upstream definition, it
checks that the quarantine is on the leader and in a new follower's copy.
`TestDataDirKeepsWhatItHolds` covers a store that already holds pins and
requests, `TestDataDirFailures` damaged files, and `pins.TestCopyTo*` and
`approval.TestCopyTo*` the copies themselves.

### MCP followers

`authz mcp` with `follow` (`AUTHZ_MCP_FOLLOW`), the agent base URL of an
mcp leader, and `replication_keys`, whose first key it presents, is a
follower (#95). It streams the leader's disk store into a copy, in memory
or with `data_dir` on disk, with `replication.Follower`, as the gateway's followers do, and opens the
default tenant's pins and approvals in it with `pins.OpenFollower` and
`approval.OpenFollower`. Every batch the stream applies is taken in by
both stores' `Sync`, which reads the scope's change feed
(`tenant.Store.Changes`) and reads the whole scope again after a
checkpoint replaced the history. The follower writes nothing to its copy.

Reads come from the copy; writes go to the leader, which makes them on its
own stores, under their locks, and answers with its head:

- **Pins.** `Observe` answers from the copy when the upstream serves the
  trusted definition, or the one already quarantined, which is almost
  every time. Anything else (a new name, a change, a return to the
  trusted definition) is posted to `/v1/replication/pins/observe`. The
  leader pins it on first use or quarantines the change, so a definition
  one follower sees change is quarantined for every gateway. Definitions
  travel as base64, so the hash is of the follower's bytes.
- **Approvals.** `Begin` is posted to `/v1/replication/approvals/begin`,
  so the leader's lock decides whether a call opens a request or finds
  the one another gateway opened. `Wait` waits on the follower's copy: the
  leader's decision arrives through the stream and wakes the call, and a
  request the leader drops wakes it as pending. `Consume` is posted to
  `/v1/replication/approvals/consume`, so a grant runs exactly one call
  whichever gateways race for it. The leader's limits (`too_many`) come
  back as `approval.ErrTooMany`; any other failure is
  `approval.ErrUnavailable`, and the call is refused rather than run.
- **Read your writes.** After each write the follower waits, up to two
  seconds, until its copy has applied the leader's revision, so the
  request it opened or the pin it wrote is there for `Wait`, `Get` and
  `Trusted`. Past that it returns the leader's answer; a `Wait` on a
  request the copy lacks answers pending, and the agent retries.
- **Limits.** Rate buckets and daily quotas, the agents' and the tool
  rules' own, are counted on the leader. The gateway counts through
  `gateway.Counters`: the agent's bucket when a request is authenticated,
  the tool's and the rule's buckets in one batch, and the agent's and the
  rule's daily quotas in another once the call is approved. A follower
  posts each batch to `/v1/replication/limits/take`, where the leader
  counts it in the same counts its own calls use and answers with the
  take refused, if any, and the wait; a call counted and then not made is
  given back at `/v1/replication/limits/refund`. Takes that cannot refuse
  (a limit that is not set) are not sent, so a gateway without limits
  never asks. The leader is given 500 ms: a leader that does not answer,
  or answers what the follower cannot use, does not stop calls; the
  follower counts in its own memory meanwhile, so the limit holds per
  gateway until the leader answers again, and says so once in its log and
  in `toolgate_shared_limits_fallbacks_total`. The counts live in the
  leader's memory, as they did in each gateway's, so `GET /admin/limits`
  on the leader shows every gateway's calls and a leader restart starts
  them again.
- **Decisions.** Deciding a request and approving a definition are the
  leader's. On a follower's admin API, `POST
  /admin/approvals/{id}/approve|deny` and `POST
  /admin/tools|prompts/{name}/approve` answer 409 with code `follower`,
  and the stores refuse them with `ErrReadOnly`. Reads, explain, policy
  reload, audit export and static keys stay each gateway's own.

The write endpoints take POST with a replication key, like the stream.
A follower needs `replication_keys`; `state_dir`, if set, holds only its
static keys, and `data_dir` keeps its copy on disk (below). A stream the leader refuses for good
(a wrong key, a copy ahead of the leader) stops the follower, which exits
with an error rather than serve a copy that no longer moves.

`pins.TestFollower*` and `approval.TestFollower*` run a leader's store and
a follower's over one memory store: trust on first use and quarantine
through the leader, approvals and denials waking waiters, two-person
approvals, requests the leader drops, one grant raced through two
followers, a leader that is down or a stream that is behind, reloads
after compaction and damaged rows. `TestFollowerServesTheLeadersPinsAndApprovals`
runs both gateways over HTTP: a call needing approval on the follower
opens the request on the leader, the follower's admin API refuses to
decide it, the leader's approval lets the follower's call run, and the
grant is then used up on both. A definition changed while the follower
was down is quarantined on the leader and lifted on the follower by an
approval there. `TestLeaderWriteEndpoints`, `TestLeaderClientBadAnswers`,
`TestFollowerSettings` and `TestStartFollower*` cover the endpoints'
refusals, answers a follower cannot use, the settings and a leader whose
store is not an mcp leader's. `TestFollowersShareLimits` runs a rule's
rate and an agent's daily quota out across a leader and a follower
together, reads the follower's calls in the leader's `/admin/limits`, and
stops the leader to see the follower count on its own;
`TestSharedCounters` and `TestLeaderLimitsEndpoints` cover what is sent,
every answer the follower falls back on, the refunds and the leader's
refusals, and `gateway.TestCallsCountThroughCounters` which take each
refusal names.

**Copies on disk and promotion.** A follower given `data_dir` keeps its
copy in a replica directory (`diskstore.OpenReplica`, log synced in the
background), as the gateway's followers do, so a restart streams on from
the revision the copy kept. A leader with `data_dir` opens its store with
`promotion.OpenLeader`, and the pins and approvals write through its
`replication.Fence`; the replication server answers fence requests
(`POST /v1/replication?fence=<epoch>`). `authz mcp promote` is the
gateway's promote for the mcp gateway: it reads the stopped follower's
configuration (the mcp section of `-config`, or the `TOOLGATE_` and
`AUTHZ_MCP_` variables), holds the replica's lock, commits
`replication.Promote` to the copy, writes `data_dir/PROMOTED` and sends
the epoch to `follow` or `-leader`, with the same JSON answer and exit
codes. `authz mcp` without `follow` then leads from the promoted copy in
place, with its pins, quarantines, requests and unused grants. The
layouts are kept apart as for the gateway (`promotion.CheckLayout`).

Once a newer epoch fences a leader, every write it would make is lost
or counted apart from the other gateways, so it refuses them all with
`503` and code `fenced`: agents' requests to `/mcp`, the followers'
pin, approval and limit endpoints, and the admin API's decisions and
approvals of definitions. Its reads, explain, policy reload, audit export
and static keys are each gateway's own and are answered, and `/healthz`
stays `200`. A watcher sees the fence within 250 ms and ends the approval
waits it holds (`Gateway.EndWaits`), so those calls answer pending and
the agent resumes on the new leader. Its admin `/readyz` adds `role`,
`epoch` and `revision` to the gateway's own, and answers `503` with
status `fenced` and `fenced_by`. The fence marker is in the store, so a
restart comes back fenced. A follower of the old leader falls back to
counting its limits in its own memory until it follows the new leader.
`TestMCPPromote` runs a leader and two followers on disk: one is
restarted and streams on from its copy, the leader grants a request, the
follower is promoted while the old leader opens a request only the other
follower sees, and the old leader is fenced before and after a restart.
The new leader runs the granted call and lacks the late request; the
other follower, pointed at it, restores a checkpoint and follows its
decisions. `TestMCPPromoteUnfenced`, `TestMCPPromoteRefuses`,
`TestMCPPromoteConfigFile` and `TestWatchFence` cover the rest.

## One binary (authz serve)

grantd's packages moved to `internal/authz/{api,check,schema,store,token}`
and its command to `cmd/authz/internal/serve`, which exports `Run`;
`cmd/authz/main.go` dispatches `authz serve` to it. Every old main package
became its own package under `cmd/authz/internal` because grantd, wicket,
fakeidp, toolgate and mcpfake each define `run`, `env` or `loadConfig`, and
their test bodies call those names unqualified. `internal/metrics` stayed
where it was until the shared registry in week 2; it is now
`internal/platform/metrics`.

**The contract.** An operator changes nothing: the `GRANTD_*` variables, the
data directory and its `grantd.wal`, the token key and so every issued token,
the endpoints, headers, error codes and messages, the `grantd_*` metric names,
the JSON log lines, and exit status 1 when it cannot start. The image's
default command is `serve`, so `docker run` with the old arguments starts
the same server. The one difference is at the command line: grantd ignored
arguments, while `authz serve` answers `-h` with its environment reference
and exits 2 for anything else.

**How it is checked.**

- *Golden transcript* (`internal/authz/golden`). The scenario is the README
  walk-through (`examples/demo.sh`) followed by every endpoint and error code
  one node can produce, then a restart on the same data directory. It runs
  with a fixed API key and token key, a request ID per request and an explicit
  consistency mode on every read, so nothing in it is random and nothing is
  replaced by a placeholder. The transcript keeps the status, every header but
  Date and Content-Length, the body, the `# TYPE` lines of `/metrics` and the
  non-request log lines without their time and address.
  `scripts/serve-golden.go` recorded it, and the demo's own output, from the
  grantd binary built at 41d9bf0, the last commit before the move. CI replays
  both through a built `authz serve`, and the Test step replays the
  transcript in process through serve's startup path.
- *Grantd's data directory.* The recording kept the `grantd.wal` that grantd
  wrote in the fresh phase. A test restarts `authz serve` on a copy and wants
  grantd's restart phase back, and another wants the log that `authz serve`
  writes in the same phase to equal grantd's byte for byte.
- *Test bodies and counts* (`scripts/testbody-diff.sh`). grantd's test files
  moved with only their import blocks and package clauses changed, and every
  package kept its tests: api 12, check 27, schema 9, store 19, token 3,
  metrics 2 and the command's 4, now in `cmd/authz/internal/serve`.

The restart phase also records a behaviour worth knowing: the log is
compacted into a checkpoint at the head on start, so tokens for the head stay
valid across a restart while older snapshots answer `snapshot_expired`.

## Sign-on gateway (authn)

The sign-on side, `authz gateway`, is the wicket command moved into the one
binary in week 1. Its internals (request flows, the SAML verification order,
the session log, key rotation, the threat model) are in
[wicket/docs/DESIGN.md](../wicket/docs/DESIGN.md), and the proxy snippets and
the move from wicket in [proxies.md](proxies.md). This section records what
the move had to keep and how that is checked.

**Layout.** Go's internal rule stopped the root binary from importing
`wicket/internal`, so the packages moved to `internal/authn/*` with
`scripts/rewrite-imports.go`, which changes import specs and nothing else, and
`cmd/wicket` and `cmd/fakeidp` became `cmd/authz/internal/gateway` and
`cmd/authz/internal/fakeidp`. Each old main package exports `Run`, and
`cmd/authz/main.go` lists it as a subcommand. When the binary is run as
`wicket` (the `/wicket -> /authz` link in both images), it behaves as
`authz gateway`.

**The contract.** An operator changes nothing: the same config file, the same
`WICKET_*` variables, endpoints, `__Host-wicket` cookies (so users stay
signed in across the upgrade), session file, JSON logs, SIGHUP reload and exit
codes. The one change is in `authz fakeidp`, a test tool: an undefined flag
now exits 2, as every subcommand does.

**How it is checked.** Four gates in `ci.yml` hold the contract:

- *Golden transcripts* (`internal/authn/golden/e2e`). Five transcripts
  recorded from the wicket code before the move pin every byte the gateway
  sends on the end-to-end paths: OIDC and SAML logins (with and without signed
  requests), forward-auth in nginx, Traefik and Envoy modes, the forbidden
  page, logout and the admin API. Only values that are random by construction
  (ports, sealed cookies, state, nonce, CSRF tokens, signatures, session IDs)
  become numbered placeholders, and times are written relative to the clock.
  The same scenarios replay in process against `server.New` and through
  `authz gateway`'s startup path: settings from `WICKET_*` variables, a
  wicket config file, key files, a session file and the gateway's own plain
  HTTP listeners behind a TLS-terminating client. The clock is the only thing
  injected, because the transcripts write times relative to it. A single
  changed header fails both with a line diff.
- *Test bodies* (`scripts/testbody-diff.sh`). Every wicket test file moved
  with only its import block and package clause changed.
- *Suite counts* (`scripts/suite-counts.go`). The 338 tests, subtests and
  fuzz seeds wicket ran before the move (73 attack, 6 property, 25 fuzz, 234
  unit) must all still run and pass.
- *The demo and the images.* `wicket/examples/demo.sh` runs a real nginx in
  Docker in front of the whoami app through `authz gateway` and
  `authz fakeidp`. `scripts/image-check.sh` serves one config through
  `/wicket`, the gateway image's entrypoint and `authz gateway`, and compares
  the responses.

**Revalidation** (#79). Sessions at an OpenID provider with `revalidate`
set are confirmed with their refresh tokens on a schedule, and end when the
provider refuses or, by the `on_failure` policy, when it can't be asked.
The tokens are sealed with the session ring and bound to their provider and
subject; see
[wicket/docs/DESIGN.md](../wicket/docs/DESIGN.md#revalidation). Revalidation
is what ends a disabled user's sessions: disabling a user in Keycloak sends
no logout, and the interop workflow checks that the user's gateway sessions
end at their next revalidation, within one interval and one 10 s scheduler
tick, as `refresh_refused`
([wicket/docs/DESIGN.md](../wicket/docs/DESIGN.md#logout-interop-with-keycloak)).

**Interop matrix** (#88). `.github/workflows/interop.yml` runs the
gateway against Keycloak (`TestKeycloakMatrix`) and SimpleSAMLphp
(`TestSimpleSAMLphp`, the community test IdP image pinned by digest, behind
Apache's TLS with its metadata directory mounted so the test can rewrite
it), one subtest per row:

| Row | Keycloak | SimpleSAMLphp |
| --- | --- | --- |
| Code flow, S256 PKCE required by the client | yes | - |
| `private_key_jwt`, keys fetched from `/jwks/client` | yes | - |
| Pushed authorization request required by the client (`par` `always`) | yes | - |
| SAML response and assertion both signed | yes | yes |
| SAML assertion encrypted to the SP certificate | AES-256-GCM, RSA-OAEP | AES-128-CBC, RSA-OAEP-MGF1P |
| Signed metadata over https, refreshed on its schedule | - | yes |
| Key rotation mid-run | realm key and client key | IdP signing key |

The tests read what reached the browser, not only the outcome: the
authorization URL carries an S256 challenge, or only `client_id` and a
`request_uri` when pushed; the posted SAMLResponse has a signature on the
response and one on the assertion, or no assertion in the clear.

Keycloak's rotation adds an RS256 realm key at a higher priority and
disables the old one, so every later token has a kid the gateway has not
seen; after its one-minute refetch bound it signs in through every OpenID
row again. In the same minute the gateway's client ring (20 s rotation)
moves past the keys Keycloak cached at the first `private_key_jwt`
sign-in, so Keycloak must fetch `/jwks/client` again. SimpleSAMLphp's
rotation is the operator's: the IdP announces its next certificate
(`new_certificate`) in metadata signed by a separate metadata key, the
gateway takes the update on its one-minute refresh, the IdP switches to
the new key, and both SAML providers sign in again with responses that
name only the new certificate. Switching before the refresh fails as
`signature_invalid`. Keycloak's SAML descriptor is unsigned, so signed
metadata refresh is a SimpleSAMLphp row.

**Provider attack suites** (#88,
`internal/authn/server/providerattacks_test.go`). Each case is built the
way an attacker would build it and runs end to end through the gateway.
The test checks the status, the audited reason (compared exactly), its
counter, and that no session was created or replaced.

| Attack | Cases | Refusal |
| --- | --- | --- |
| Issuer confusion across tenants, at sign-in | An unlisted tenant. An allowed `tid` with another tenant's issuer, or an unlisted one's. An unlisted `tid` with an allowed issuer. `tid` in another case, missing, not a string, or `A/../C`. The template, the discovery issuer, or another host as `iss`. | `id_token_tenant_not_allowed`, `id_token_wrong_issuer` or `id_token_tenant_missing` (400) |
| The same, in back-channel logout | An unlisted tenant. Tenant B's `tid` with tenant A's issuer. No `tid`. A genuine tenant B token naming `alice` ends only `B/alice`. | `logout_token_*` (400) |
| The same, on refresh | The provider answers tenant A's refresh with tenant B's `alice`. | The session ends as `refresh_refused` |
| Metadata signed by the wrong key | Signed by an attacker key, alone or with the federation certificate in KeyInfo. Signed by the provider's own SAML key. The genuine copy with the attacker's certificate, the sign-in address or `validUntil` changed after signing. Each is followed by a response from the attacker's IdP. | `metadata_signature_invalid`, the copy in use kept, the forged response `signature_invalid` |
| Expired and rolled-back metadata | The provider's older signed copy replayed, before and after it expired. A copy without `validUntil`. An expired copy. Fetches blocked until the copy in use expires. | `metadata_stale`, `metadata_expired`, `metadata_fetch_failed`. Once the copy expires, a login and a response already under way get 502 `metadata_expired` until a current copy arrives. |
| PAR `request_uri` replay | Replayed after its sign-in, beside the attacker's own `redirect_uri` and `state`, after its minute, from 12 browsers at once, and under the attacker's own client. The callback it led to is replayed without the state cookie and with a stolen one. | The provider's `request_uri is invalid, expired or used` or `was pushed by another client` (one sign-in of 12 succeeds). The gateway's `state_cookie_missing` or `state_replayed` (400). |

The attacker gets more than a real one has wherever that sharpens a case:
- Tenant tokens are the provider's genuine ones, signed with its key and
  rewritten through the fake IdP's `SetIDTokenClaims`, so only the tenant
  or issuer is wrong.
- Metadata comes through a server between the gateway and the provider,
  which can replay the provider's own earlier signed copies.

The suite was checked against three broken builds. In each, the cases for
the removed check fail:
- the tenant allow-list check removed;
- the stale-metadata check removed;
- the fake IdP's single use of a `request_uri` removed.

**Back-channel logout** (#79). `POST /backchannel-logout/{provider}`
accepts OpenID Connect Back-Channel Logout 1.0 logout tokens. The session
store indexes sessions by subject and by the provider's `sid` from the ID
token, so a token ends exactly the sessions it names; each `jti` is used
once. See
[wicket/docs/DESIGN.md](../wicket/docs/DESIGN.md#back-channel-logout).

**SAML single logout** (#79). `/saml/{provider}/slo` takes signed
LogoutRequests and LogoutResponses on the HTTP-Redirect and HTTP-POST
bindings. Each login's SessionIndex is kept and indexed like an OpenID
Connect `sid`, so an IdP-initiated request ends exactly the sessions it
names; `POST /logout` sends a signed LogoutRequest to the IdP and matches
its answer through a sealed, single-use cookie. It is on when the provider
has an SP key and the IdP metadata lists a SingleLogoutService. See
[wicket/docs/DESIGN.md](../wicket/docs/DESIGN.md#saml-single-logout).

**Self-service sessions** (#79). `GET /sessions` lists the signed-in
user's live sessions at the provider they signed in with, most recently
used first, from the store's per-subject index (a map lookup, not a scan:
about 3 µs among 100,000 sessions). Each session keeps a short device label
derived from a fixed list of browser and system tokens in the User-Agent
(never the raw header) and the client address after the trusted-proxy
rules, both in its create record and, like the provider `sid`, out of the
admin API's JSON. `POST /sessions/end` takes a form with a CSRF token sealed
for the `sessions` purpose and bound to the viewing session, the same
Origin check as `/logout`, and the login rate limit; the store ends a
session only when it belongs to the same provider and subject, so one user
cannot name another's. Ending the current session clears the cookie
locally; `/logout` remains the way to also sign out at the provider. Each
ended session is a `session_revoked` audit record with `by: "user"`.

### Route rules (#82)

An app's access used to be one rule: who, by email, domain or group. Since
week 4 it is an `App` compiled into a `policy.Policy` at load
([internal/authn/policy](../internal/authn/policy)): public prefixes,
per-path and per-method rules, claim conditions, relationship checks and
step-up. A reload compiles the new config completely before it replaces
the running one, so a bad rule never half-applies.

**Matching.** Paths are percent-decoded, then `.`, `..` and repeated
slashes are resolved, before anything is matched; a path that two servers
could read differently (an encoded `/` or `\`, a `\`, a `;`, control
bytes, a bad escape) is refused with 403 `bad_path` whether or not the
caller is signed in. The rules sit in a segment trie, with literal
children in a map and one `{param}` child per node. The most specific rule
that covers the method wins: more segments, then exact over prefix, then a
literal over a parameter at the first difference, then a rule listing the
method over one listing none; GET covers HEAD. Two rules that would tie
are refused at load, so the order never depends on how the file is
written. Matching a clean path allocates nothing, and the trie is checked
against a naive matcher on random rule sets (`paths_test.go`) and by
`FuzzMatch`. `BenchmarkDecide` holds a decision among 1,000 path and claim
rules under 2 µs with no allocations in CI's "Benchmark limits" step
(about 250 ns here).

**Decision order.** For the selected rule: `public` lets anyone through,
naming the user only when they are signed in with one of the app's
providers; `deny` refuses everyone; otherwise the user must be signed in,
pass the rule's lists and every claim condition, then meet its `step_up`,
and only then is the engine asked for a `check` rule. So a user the rule
refuses gets 403 without being sent to sign in again, and a user who must
step up does so before a check is spent on them.

**Claims.** `sub`, `idp`, `email`, `name` and `groups` always read the
identity the gateway verified; any other name reads the claims kept in the
session. A sign-in keeps only the claims some condition of an app
accepting its provider names, within fixed limits, in the session log, so
a restart keeps them and a reload naming a new claim denies until the user
signs in again. The glob matcher backtracks only to the last star, so it
is linear in value times pattern and cannot be made to blow up.

**Relationship checks.** A `check` builds the resource and subject from
`{path.<name>}`, `{claims.sub}` and `{claims.idp}` templates compiled at
load. Under `authz run` it is a call into serve's `engine.Local`, with no
network hop. Each session keeps the consistency token of its newest check
in memory and sends the next one `at_least_as_fresh` with it, so a user
never sees an older state than they already have; a token the engine
refuses is retried once fully consistent. An engine that cannot answer is
503 `check_unavailable`, logged as an error and not audited as a denial.

**Step-up.** `max_age` and `acr_values` are sent to the provider (SAML:
`ForceAuthn` and `RequestedAuthnContext`) and checked again at the
callback, before the new session replaces the old one: a provider that
ignores the request gets a 403 page, not a loop. A session made by a
step-up that fails its own rule within a minute (a reload made the rule
stricter, or the provider answered differently from what was checked) is
403 `step_up_loop`. Browsers are redirected through `/auth?redirect=1` and
come back to the original URL with its query; anything else gets 401 with
an RFC 9470 `insufficient_user_authentication` challenge.

**Explain.** `POST /admin/explain` runs the same `decide` as forward-auth
in an explain mode: the candidate chain is collected by a second walk of
the trie only when an explanation is asked for, and the check goes through
`engine.Local.Explain`, which reads past the result cache so the trace
shows the reasoning. It touches no session, consistency token, audit
record or metric. `TestExplainAgreesWithForwardAuth` compares the two over
every kind of answer, and `examples/wiki/demo.sh` does the same through
the built binary under `authz run`.

**End to end.** `examples/wiki/demo.sh` (CI's "Wiki (authn)" step) is a
wiki with public pages, a page-edit relationship rule, an admin area that
needs a step-up to a one-time code sign-in and a denied action, signed in
to over OpenID Connect with `authz fakeidp`; `wicket/examples/proxies.sh`
runs the public-path rules through nginx, Traefik and Envoy in Docker.

### Access tokens (#85)

APIs are called by programs that carry an OAuth access token, not a
cookie. `jose.VerifyAccessToken`
([internal/platform/jose/access.go](../internal/platform/jose/access.go))
checks an RFC 9068 JWT the way section 4 of that RFC asks a resource
server to: `typ` must be `at+jwt` (or `application/at+jwt`, any case), so
an ID token, a logout token or any other JWT from the same issuer cannot be
replayed as an access token; `alg` must be one of the provider's asymmetric
algorithms before any key is looked up, so `none`, HMAC with a public key
as the secret, and a random `alg` cost no JWKS fetch; the signature, then
`iss` exactly, then an `aud` naming one of the app's `bearer.audiences`, so
a token minted for another API is refused; `exp`, `nbf`, `iat` and
`auth_time` with the provider's clock skew; `exp - iat` within
`bearer.max_lifetime` (24 hours by default); and `sub`, `client_id` and
`jti`, which RFC 9068 requires. `scope` must be RFC 6749 scope tokens
separated by single spaces, and `cnf` (RFC 7800) a `jkt` or `x5t#S256`
SHA-256 thumbprint, kept for the DPoP and certificate checks below.
Every refusal has a stable reason (`wrong_token_type`, `wrong_audience`,
`algorithm_not_allowed`, `lifetime_too_long`...). `oidc.Provider.VerifyAccessToken`
uses the provider's JWKS cache, with the same once-a-minute refetch for an
unknown `kid` as ID tokens, reports a JWKS outage as `jwks_failed` rather
than as a bad token, and reads the identity with the provider's claim
mapping, adding `token`, `client_id`, `scopes` and `audiences`.

**Scope and audience rules.** An `allow` (app-wide or a path rule's) takes
`scopes`, every one of which a token must carry, and `audiences`, one of
which it must be for (each must be one of `bearer.audiences`, or the rule
could never hold). They are conditions on what a client was delegated, so
they apply to token identities only: a browser session is the user and is
decided by the rest of the rule. They are checked after claim conditions
and before the lists, and refuse with `insufficient_scope` or
`wrong_audience`, the codes a resource server answers with. A rule with
token conditions and no lists lets in every token of the app's providers
that meets them and no session, so `"allow": {"scopes": ["docs:write"]}`
on `PUT /docs` makes it a token-only endpoint while `GET /docs` can still
take browsers. `authz check` refuses token conditions on an app without
`bearer.audiences`, and an app accepting tokens without an OpenID Connect
provider.

**The bearer path.** On an app with `bearer.audiences`, forward-auth
reads the `Authorization` header before the session cookie
([internal/authn/server/bearer.go](../internal/authn/server/bearer.go)).
A Bearer credential decides the request alone; a session sent with it is
not read, so a cookie can neither rescue a bad token nor lend a token its
user. Another scheme (Basic, say) is not a credential here and leaves the
session to decide, and an app without `bearer.audiences` reads no
`Authorization` header at all, as before. The header must be exactly one
RFC 6750 `b64token`, or it is refused as `bearer_request_invalid`. The
token's unverified `iss` picks the app's OpenID Connect provider with that
issuer (the first listed when two share one; `access_token_unknown_issuer`
when none does), whose `VerifyAccessToken` then checks everything,
`iss` included. A token with `cnf` presented as a plain bearer token is
refused as `access_token_sender_constrained`: without the DPoP proof or
the client certificate it is bound to, it may be a stolen one (RFC 9449
section 7.2). A DPoP-bound token comes as a DPoP credential instead (see
DPoP below). A certificate-bound one comes as Bearer, and is checked
against the client certificate the proxy forwards on an app with
`bearer.mtls` (see Certificate-bound tokens below); on any other app it is
refused the same way.

A verified token is decided by `decide`, the function sessions go
through, with the token's identity and its `auth_time` and `acr` for
step-up. It has no session, so no consistency token is kept and no step-up
loop is tracked. The answers are the resource server's of RFC 6750
section 3 and RFC 9470: a refused token is a 401 with
`Bearer realm="wicket", error="invalid_token"` and the reason in
`error_description`; a malformed header is `invalid_request`, answered
401 rather than 400 because nginx's `auth_request` passes on only 401 and
403; a missing scope is a 403 `insufficient_scope` naming the rule's
scopes; a sign-in too old or too weak is a 401
`insufficient_user_authentication` with `max_age` and `acr_values`; any
other refusal is a plain 403. A token caller is never redirected, even with
`?redirect=1`. A JWKS or discovery outage is a 503 without a challenge, so
a client retries instead of discarding its token. A request with no
credentials on such an app gets three challenges: `Cookie`, `Bearer`, and
`DPoP` with the proof algorithms the app accepts (only `Cookie` and `DPoP`
with `bearer.dpop.required`).

On success the proxy gets the identity headers a session's user gets and
an `X-Auth-Token` with `client_id` and `scope` instead of `sid`, valid for
the upstream lifetime but never past the access token's `exp`, and reused
while the same token (by its SHA-256) is presented. Refusals by the policy
are audited as `authn.access_denied` with the token's `client_id`;
refused tokens are logged with their reason, never the token, and counted
in `wicket_bearer_tokens_total{result}` (`valid` or the reason). A public
path takes any request; a valid token's identity is passed on and a bad
one ignored. `POST /admin/explain` takes an `access_token`, verified the
same way, or an `identity` with `"token": true` and its `client_id`,
`scopes` and `audiences`, and returns the challenge forward-auth would
send; `TestExplainAgreesWithForwardAuthForTokens` holds the two together.

**Introspection.** Some providers issue opaque access tokens, and some
issue JWTs that are not RFC 9068 ones (`typ` `JWT`). Neither can be
checked with the provider's keys. On an app whose `bearer.introspect`
names one of its OpenID Connect providers, every such token is sent to
that provider's introspection endpoint (RFC 7662). The endpoint is
`introspection.endpoint`, or else the discovery document's
`introspection_endpoint`. The request carries the client's credentials,
so a provider with `client_auth` `none` cannot introspect, and `authz
check` says so. An RFC 9068 JWT is still verified locally: one that fails
there is refused and is never retried by introspection, so a forged JWT
cannot be laundered through the provider. `jose.ParseIntrospection`
([internal/platform/jose/introspect.go](../internal/platform/jose/introspect.go))
reads the answer, and `Introspection.Verify` checks it the way a JWT's
claims are checked. The differences come from RFC 7662: `iss` must be the
provider's when present, and `iat` and `jti` are optional. `exp` is
required, because it bounds the cache. A `token_type` other than `Bearer`
or `DPoP` is refused as `wrong_token_type`, so an active refresh token is
not taken for an access token. An inactive token is refused as
`access_token_inactive`.

Answers are cached in the provider
([internal/authn/oidc/introspect.go](../internal/authn/oidc/introspect.go)),
keyed by the token's SHA-256; the token itself is never kept. The cached
answer is checked again on each request against that app's audiences and
lifetime and the current time, which costs about 2 µs. There are two
caches:

- An active answer is kept for `introspection.cache_ttl` (1 minute by
  default, at most an hour). This is how long a token revoked at the
  provider can still be used. It is never kept past the token's `exp`, to
  the second, so a cached answer cannot outlive the token even within the
  clock skew a JWT gets.
- An inactive answer is kept for `introspection.negative_ttl` (10 seconds),
  so a client retrying a dead token does not reach the provider each time.

Each cache holds at most `introspection.cache_entries` answers (10,000).
A full cache drops its expired entries, then arbitrary ones down to nine
tenths, so a flood of distinct tokens costs a constant per insert on
average. Dead tokens fill only the inactive cache and cannot push out live
answers. Concurrent requests about one token share a single call. That
call is not cancelled when the request that started it goes away, so the
other requests are not failed with it.

A provider that cannot be asked is `introspection_failed`: no endpoint, a
non-200 answer (a 401 means the provider refused the gateway's own
credentials), or an answer that cannot be read. Forward-auth answers 503,
like a JWKS outage. Failures are never cached. Tokens checked this way are
counted in `wicket_bearer_introspections_total{source}`, where `source` is
`provider` or `cache`.

**DPoP.** A DPoP-bound token (RFC 9449) is useless without the client's
private key: each request carries a proof, a JWT the client signs for
that one request, and the token's `cnf.jkt` names the key that must sign
it. Every app with `bearer.audiences` takes them, as `Authorization: DPoP
<token>` with exactly one `DPoP` header holding the proof
([internal/authn/server/dpop.go](../internal/authn/server/dpop.go)). The
token is verified as a Bearer token is, by its provider's keys or by
introspection, which may also return a `cnf`. Then
`jose.VerifyDPoPProof`
([internal/platform/jose/dpop.go](../internal/platform/jose/dpop.go))
runs the checks of section 4.3 in order:

- `typ` is `dpop+jwt`, so an access token or ID token is not taken for a
  proof.
- `alg` is one of `bearer.dpop.algorithms`, which default to every
  asymmetric algorithm jose verifies. `none` and HMAC are never accepted.
- The `jwk` header is a public signing key (a private one, a symmetric
  one, an RSA key under 2048 bits or a point off the curve is
  `dpop_bad_key`), and it verifies the signature.
- `jti`, `htm`, `htu` and `iat` are all present.
- `htm` is the original request's method, from `X-Forwarded-Method` or
  `X-Original-Method`. `htu` is its URL without query and fragment,
  compared after RFC 3986 normalization (scheme and host case, default
  port, percent-encoding case and unreserved characters).
- `iat` is no more than `bearer.dpop.max_age` (a minute by default) in the
  past, and not in the future, each with the configured clock skew.
- `ath` is the SHA-256 of the token the proof came with, so a proof cannot
  be moved to another token.
- On an app with `bearer.dpop.nonce`, `nonce` is one the gateway gave out
  (see below).

Then the proof's RFC 7638 thumbprint must be the token's `cnf.jkt`, or the
request is refused as `dpop_key_mismatch`: a stolen token sent with the
thief's own proof. Last, the proof's `jti` is claimed in a replay cache
keyed by the hash of the thumbprint and `jti`. A proof seen before is
`dpop_replay`. Each proof is kept until it would be refused as stale
anyway, so the cache holds a `max_age` of traffic. Only a request that
passed every other check takes a place, so a flood of bad proofs costs no
memory. The cache belongs to the server, so it survives reloads, and it
holds at most 200,000 proofs, about 3,300 DPoP requests a second at the
default `max_age`, at roughly 80 bytes each. When it is full of live
proofs, a new proof is answered 503 as `dpop_replay_cache_full` rather
than accepted unremembered. A full cache is swept at most once a second,
and any cache every 30 seconds, so its memory follows the live proofs.
Replicas do not share the cache. With several gateways, a replay to
another replica within `max_age` gets through unless `bearer.dpop.nonce`
is set, which shortens the window to the nonce's.

A proof refusal is a 401 with `DPoP realm="wicket",
error="invalid_dpop_proof"`, the reason in `error_description` and the
accepted `algs` (section 7.1). A token refusal, including an unbound token
sent as DPoP (`access_token_not_dpop_bound`), is `invalid_token` in the
same scheme. Scope and step-up refusals of a DPoP token are its
`insufficient_scope` and `insufficient_user_authentication` in the DPoP
scheme. A DPoP header next to an unbound Bearer token is ignored.

**DPoP nonces.** With `bearer.dpop.nonce`, every proof must carry a nonce
from the gateway (section 9), so a proof made ahead of time is refused. A
proof without one, or with one the gateway does not accept, gets a 401
`error="use_dpop_nonce"` and a fresh nonce in the `DPoP-Nonce` header;
the client signs a new proof with it and retries. A nonce is the time it
was issued, sealed with the gateway's cookie keys for its own purpose. It
holds no state, is accepted by every gateway that shares the keys, and is
valid for `bearer.dpop.nonce_lifetime` (5 minutes by default). The proxy
must pass the `DPoP` request header to forward-auth, and the `DPoP-Nonce`
response header of a 401 back to the client.

**DPoP only.** `bearer.dpop.required` refuses every token that is not
DPoP-bound, sent as Bearer or as DPoP, as `access_token_dpop_required` or
`access_token_not_dpop_bound`, and answers every token caller in the DPoP
scheme. Explain verifies an `access_token` as a Bearer credential, since
a proof is for one request only. On an app with `bearer.dpop.required`
it says the token would be refused as `access_token_dpop_required`, as
forward-auth would. On ES256 the proof check costs about 80 µs, much of
it the signature (`BenchmarkVerifyDPoPProofES256`). A whole DPoP request,
token and proof and replay cache, costs about 130 µs
(`BenchmarkForwardDPoP`).

**Certificate-bound tokens.** A token whose `cnf` has an `x5t#S256`
(RFC 8705) is good only over a TLS connection on which the client proved
it holds that certificate's key
([internal/authn/server/mtls.go](../internal/authn/server/mtls.go)). The
connection ends at the proxy, so the proxy forwards the certificate it
saw in a header of the forward-auth request, in the format
`bearer.mtls.format` names: `rfc9440` (`Client-Cert: :base64 DER:`),
`escaped-pem` (nginx's `$ssl_client_escaped_cert`), `base64-der`
(Traefik's `passTLSClientCert`, the leaf first) or `xfcc` (Envoy's
`x-forwarded-client-cert` with exactly one element, read for its `Hash`
or its `Cert`, which must agree when both are there; a second element
means a proxy chain whose client is ambiguous and is refused). The
gateway reads nothing else of the certificate: the bytes must be one DER
SEQUENCE, and their SHA-256 must equal the token's thumbprint, compared in
constant time. Chain, expiry and key usage are the proxy's to check when
it asks for the certificate; RFC 8705 section 3 makes the binding the
hash alone, which is what lets self-signed client certificates work.

The header is the weak point, so it is treated as one. It is read only
for a certificate-bound token, only on an app with `bearer.mtls`, and
believed only when the forward-auth request comes straight from one of
the gateway's `trusted_proxies` (`mtls_untrusted_proxy` otherwise, even
with the right certificate in it). nginx's `auth_request` copies the
client's headers into the subrequest, so the proxy must set the header
itself on every request, which replaces a client's copy; a certificate is
public, so a header a client could write proves nothing. More than one
header is `mtls_certificate_malformed`, as is anything that does not
decode to a certificate in the app's format or is over 32 KiB. A request
without one is `mtls_certificate_missing`, and another certificate is
`mtls_certificate_mismatch`: a stolen token sent over the thief's own
connection. Each is a 401 `invalid_token` in the Bearer scheme naming the
reason (section 3). A token bound to a DPoP key as well comes as DPoP and
needs both: the certificate is checked after the proof's key and before
the proof's `jti` takes a place in the replay cache, so a request refused
for its certificate costs the cache nothing. Sent as Bearer it is refused
as `access_token_sender_constrained`, as any DPoP-bound token is.
Introspection answers with a `cnf` bind the same way. On an app without
`bearer.mtls` a certificate-bound token is refused as
`access_token_sender_constrained`, and `bearer.mtls.required` refuses
every token that is not certificate-bound as
`access_token_not_certificate_bound`. Explain has no certificate, so it
says a certificate-bound token would be refused as
`mtls_certificate_missing`, as forward-auth says of a request without
one. Reading and hashing the certificate costs about 1.3 µs in the
`rfc9440` format and 10 µs in `xfcc` (`BenchmarkForwardedThumbprint`); a
whole check of a certificate-bound ES256 token costs about 65 µs
(`BenchmarkForwardMTLS`), nearly all of it the token's signature.

**End to end.** `TestAPIForBrowsersAndServices`
([cmd/authz/api_e2e_test.go](../cmd/authz/api_e2e_test.go)) runs the API
of [API.md](API.md) through the built `authz fakeidp`, `authz gateway` and
`authz login`, behind a TLS proxy that forwards the client certificate in
`Client-Cert`. A browser signs in over OpenID Connect. A developer signs in
with `authz login` over the device flow and calls with an opaque token
that is introspected, and is refused once the cached answer outlives
`authz login logout`. Services call with a JWT from the client credentials
grant, a DPoP-bound one and a certificate-bound one. Each caller is held to
the same path rules, and no token, proof, cookie or secret reaches the
gateway's log or audit chain. `authz fakeidp` issues those service tokens
(client credentials, bound to the DPoP proof or TLS client certificate
that comes with the request) and answers introspection for the access
tokens of its sign-ins, for the resources the client asked for.

### Developer tokens: authz login (#85)

`authz login` gives a developer an access token for the command line,
for an API that `authz gateway` protects with bearer tokens or any other
([internal/authn/devlogin](../internal/authn/devlogin),
[cmd/authz/internal/login](../cmd/authz/internal/login/login.go)):

```console
$ authz login -issuer https://idp.example -client-id authz-cli
$ curl -H "Authorization: Bearer $(authz login token)" https://api.example/
$ authz login status
$ authz login logout
```

It is an OAuth native client (RFC 8252), public unless
`-client-secret-env` names the variable holding a secret, which is read
at each use and never stored. Register it at the provider with the
redirect URI `http://127.0.0.1/callback` (any port) and the device code
grant.

**Two flows.** The loopback flow is the authorization code flow with
PKCE (S256) through the system browser. It listens on `127.0.0.1` (never
`localhost`, which can resolve elsewhere) on a port it picks and takes the
first redirect carrying the login's `state`. A redirect with another
state, or with an RFC 9207 `iss` naming another provider, gets a 400 page
and the login keeps waiting for the real one; a provider that advertises
`authorization_response_iss_parameter_supported` must send `iss`. The
browser is started without a shell (`open`, `xdg-open` or `rundll32`), so
nothing in the URL is interpreted, and the URL is printed in case it does
not start. The device flow (RFC 8628) prints the code and the
verification URI, which must be https since a person opens it, and polls
at the provider's interval. `slow_down` adds five seconds to every later
poll, an answer that is no OAuth error (an outage) doubles the wait, and
`access_denied`, `expired_token` or the code's own lifetime ends it.
`-flow auto` takes the device flow over SSH, on Linux and the BSDs
without `DISPLAY` or `WAYLAND_DISPLAY`, or with `-no-browser`, when the
provider has it, and the loopback flow otherwise.

**What is checked.** Discovery must name the issuer asked for, and every
endpoint must be https. The ID token is verified with the provider's keys
(fetched once more for an unknown `kid`), then `iss`, `aud`, `azp`,
`exp`, `iat`, `sub`, the login's `nonce` and `at_hash` when present. A
refreshed ID token must have the same `sub` (Core 12.2). `-resource`
sends RFC 8707 resource indicators on the authorization, device and token
requests, so the provider can mint a token whose audience is the API's
`bearer.audiences`.

**Where tokens are kept.** In the macOS login keychain through
`security`, or the Secret Service (GNOME Keyring, KWallet) through
`secret-tool` when a session bus is there, so authz links no platform
library. The secret goes in on standard input, never on a command line
where the process list would show it, hex encoded, and it is read back
after every save. With `-store auto` (the default) a keychain that refuses
the login hands it to the file store, with a message. The file store is
`$AUTHZ_LOGIN_DIR` or `authz/logins` under the user's configuration
directory: a 0700 directory, one 0600 file per profile, written through a
rename. A file others can read is refused, as ssh refuses such a key.
Windows has no tool that reads a credential back, so it uses the file.
`-profile` (or `AUTHZ_PROFILE`) keeps several logins apart.

**Renewal and logout.** `authz login token` prints the access token, and
first renews it with the refresh token when it expires within
`-min-valid` (a minute by default). If the provider rotated the refresh
token for another `authz login token` running at the same time, the
login that one stored is used. A refused refresh exits 3 (run `authz
login` again) and an outage exits 1, so scripts can tell them apart.
`authz login logout` revokes the refresh token and then the access token
at the provider's revocation endpoint (RFC 7009) and forgets the login.
If revocation fails the login is still forgotten and the exit code is 1.

`authz fakeidp` speaks all of this for tests and demos: the device grant
with its user codes, slow-down and expiry, loopback redirects on any port
for a client registered without one, public clients (`"public": true`)
and revocation.

### Key rings in the gateway

Without a keys file the gateway keeps wicket's two key lists.
`WICKET_SIGNING_KEYS` becomes a configured ES256 ring
(`keys.Configured`): the first key signs, every key is published, nothing
rotates on its own, and the JWKS is byte for byte what wicket served (the
golden transcripts check it). `WICKET_COOKIE_KEYS` stays seal's key list,
which seals and opens exactly as a configured ring of the same keys does,
so `cookie_keys` can still be swapped in place on reload.

`WICKET_KEYS_FILE` (`keys_file`) moves both onto the process's key ring
file, the same `keys.File` `authz serve` keeps its consistency ring in:

- Cookies are sealed from the A256GCM `session` ring through
  `seal.FromRing` (`WICKET_COOKIE_ROTATE_EVERY`, default 24h;
  `WICKET_COOKIE_OVERLAP`, default 48h, longer than the default absolute
  session lifetime, and a warning when it is shorter than the configured
  one).
- Upstream tokens are signed from the ES256 `upstream` ring
  (`WICKET_SIGNING_ROTATE_EVERY` and `WICKET_SIGNING_OVERLAP`, both 24h by
  default). `/.well-known/jwks.json` publishes its current key, its next key
  a whole period before it signs, and its retired keys until their overlap
  ends. The server rebuilds the signer and the set on every ring change
  (`File.OnChange` calls `Server.RefreshKeys`), and also on the first token
  after a rotation it has not heard of yet, so a token is never signed by a
  key the published set lacks. A rotation period under the JWKS cache
  lifetime (5 minutes) is warned about.
- Providers with `client_auth` `private_key_jwt` (week 6, #88) sign their
  client assertions (RFC 7523: iss and sub the client id, aud the token
  endpoint or, with `client_assertion_audience` `issuer`, the issuer, a
  fresh jti, one minute of validity) from a `client-es256`,
  `client-rs256` or `client-eddsa` ring, one per `client_key_alg`. A ring
  is added through `Server.Options.ClientKeys` the first time a loaded
  configuration needs it, so a gateway with no such provider writes no
  client keys; `/jwks/client` publishes the rings the running
  configuration uses, read at request time, so it follows rotations
  without a refresh (`WICKET_CLIENT_ROTATE_EVERY`, default 168h, and
  `WICKET_CLIENT_OVERLAP`, default 1h). A provider whose discovery
  document lists `token_endpoint_auth_methods_supported` without
  `private_key_jwt`, or `token_endpoint_auth_signing_alg_values_supported`
  without the ring's algorithm, fails discovery. Without a keys file the
  provider is refused, since a key made per process would change at every
  restart.
- Pushed authorization requests (RFC 9126, week 6, #88): a login posts its
  whole authorization request (response type, redirect URI, scope, state,
  nonce, the PKCE challenge, max_age and acr_values) to the provider's
  `pushed_authorization_request_endpoint` with the provider's client
  authentication, and the browser is sent to the authorization endpoint
  with only `client_id` and the `request_uri` of the answer, which must be
  1-1024 printable ASCII characters with a positive `expires_in`. The
  provider's `par` setting chooses when: `auto` (the default) pushes when
  the discovery document says `require_pushed_authorization_requests`,
  `always` pushes every login (for a provider that requires PAR of this
  client alone, which discovery can't show), `never` pushes none. Discovery
  fails, with the reason, for a provider that requires PAR without an
  endpoint, one that requires it of a gateway set to `never`, a gateway set
  to `always` against a provider without the endpoint, and an endpoint that
  is not https. `par_fallback` is the rule for a push that gets no answer
  (unreachable, 429 or 5xx): `refuse` (the default) fails the login with
  `par_failed` (502), `redirect` sends the request through the browser and
  logs a warning, unless the provider requires PAR. A refusal (400, 401) or
  a client assertion that can't be made never falls back.
- Multi-tenant issuers (week 6, #88): a provider that serves many tenants
  from one discovery document and key set, each tenant's tokens naming
  their own issuer (Entra ID's `organizations` and `common` endpoints), is
  configured with `issuer_template`, the issuer with `{tenantid}` where
  the tenant goes, and `tenants`, an allow-list of 1-1000 tenant ids of
  letters, digits, `.`, `_` and `-` (`tenant_claim`, `tid` by default,
  names the claim that carries it). Discovery takes a document whose
  issuer is the configured `issuer` or exactly the template. Every ID,
  logout and access token, and every introspection answer, is checked
  after its signature: a missing or malformed tenant is
  `<prefix>tenant_missing`, a tenant not on the list
  `<prefix>tenant_not_allowed` naming it, and an `iss` that is not the
  template filled with the token's own tenant `<prefix>wrong_issuer`
  naming both, so one tenant's token can't pass as another's. A subject is
  unique only within its issuer, so such a provider's users are
  `<tenant>/<sub>`, in sessions, headers, refreshes and back-channel
  logouts alike. Bearer tokens are routed by each allowed tenant's issuer,
  and a token whose issuer fits the template for an unlisted tenant goes
  to that provider so it is refused as `access_token_tenant_not_allowed`
  rather than as an unknown issuer. A reload that drops a tenant also
  ends its users' sessions (#274): forward-auth and the sessions page read
  the tenant from the part of the subject before the first `/` and, when
  it is no longer allowed, end the session as `tenant_not_allowed` and
  answer as signed out. Nothing sweeps them in the background, so a
  session nobody uses stays stored until it expires, and `/admin/explain`
  answers as for no session without ending it.
- Signed SAML metadata and its refresh (week 6, #88): a saml provider with
  `idp_metadata_signing_cert_file` (a PEM file of the certificates the
  operator trusts to sign the IdP's metadata, such as a federation's
  signing certificate) takes only metadata whose `md:EntityDescriptor`
  carries an enveloped signature by one of them, held to the same strict
  shape as a response's (one Reference to the root's own unique ID,
  exclusive canonicalization, SHA-2, a certificate valid now) and read only
  from the signed bytes, at load and reload, from a file or a URL. With
  `idp_metadata_refresh` (1m to 168h; it needs `idp_metadata_url` and the
  signing certificate, since unsigned metadata on a schedule would let
  whoever answers the URL replace the keys logins are checked against) the
  gateway fetches the metadata again on that period, sooner when the
  document's `cacheDuration` is shorter or when half of what remains
  before its `validUntil` is (never more often than once a minute); the
  earliest `validUntil` and shortest `cacheDuration` of the
  EntityDescriptor and its IDPSSODescriptor apply. A copy is refused, with
  its reason, when it can't be fetched (`metadata_fetch_failed`), can't be
  read (`metadata_malformed`), is unsigned (`metadata_unsigned`) or badly
  signed (`metadata_signature_invalid`), has expired (`metadata_expired`),
  has a `validUntil` earlier than the copy in use or none after one that
  had it (`metadata_stale`, an older document replayed), names another
  entityID (`metadata_entity_changed`), or asks for signed requests from a
  provider without `sign_requests` (`metadata_incompatible`). A refused
  copy leaves the last good one in use and is retried after a minute,
  doubling up to the period but always within half of the remaining
  validity. Metadata whose `validUntil` has passed is never used: sign-ins,
  responses and logout messages through it fail with `metadata_expired`
  (502) until a refresh brings a current copy. Every refresh is logged and
  counted in `wicket_saml_metadata_refreshes_total{provider,result}`
  (`updated`, `unchanged` or the reason). `authz gateway check` verifies
  the signature, reports expired metadata and warns about metadata that
  expires within a week and is not refreshed.
- A ring the file lacks is created from `cookie_keys` or `signing_keys`
  when they are set (`keys.Spec.Seed`): the first key stays current and the
  others are retired for the overlap, so the first start with a keys file
  signs nobody out and leaves upstreams with the keys they cached. Once the
  file holds the ring, the lists are ignored and a warning says they can be
  removed.
- Under `authz run`, serve and the gateway naming one file share it: one set
  of rings, rotated and saved once.

The rings rotate on their own, so `keys_file` and the rotation settings
apply on restart, and with a keys file a change to `cookie_keys` is logged
as applying on restart too.

## Agent gateway (agents)

The agent side, `authz mcp`, is the toolgate command moved into the one
binary in week 1. Its internals (the path of one call, the policy language,
approvals, tool pinning, the audit chain, both MCP eras, failures and
limits) are in [toolgate/docs/DESIGN.md](../toolgate/docs/DESIGN.md), and
the move from the toolgate binary in
[toolgate/README.md](../toolgate/README.md#moving-from-the-toolgate-binary).
This section records what the move had to keep and how that is checked.

**Layout.** The packages moved from `toolgate/internal/*` to
`internal/agents/*` with `scripts/rewrite-imports.go`, and `cmd/toolgate`
and `cmd/mcpfake` became `cmd/authz/internal/mcp` and
`cmd/authz/internal/mcpfake`, each exporting `Run` for `cmd/authz/main.go`.
`authz mcpfake` is a hidden subcommand: it runs, but `authz help` leaves it
out. A binary run as `toolgate` or `mcpfake` (the links in the toolgate
image) is `authz mcp` or `authz mcpfake`, and names itself the old way in
its usage and error messages.

**The contract.** An operator changes nothing: the same config and policy
files, `TOOLGATE_*` and `MCPFAKE_*` variables, endpoints on both listeners,
audit record format, pin store, SIGHUP and file-change reload, and exit
codes. Each variable may also be spelled `AUTHZ_MCP_*` or `AUTHZ_MCPFAKE_*`;
setting both spellings to different values stops the command at start
rather than picking one. Two things are new: `-h` prints help and exits 0,
and a flag before the subcommand is a usage error with exit 2.

**How it is checked.** Six gates in `ci.yml` hold the contract:

- *Recorded decisions* (`scripts/recorded-decisions.go`,
  `gateway.RecordDecisions`). `toolgate/examples/demo_decisions.jsonl` holds
  the 23 decisions of every demo scenario (allow, argument and deny-rule
  refusals, redaction, rate limit, approval and its single use, rug-pull
  quarantine), recorded from the toolgate binary before the move. Times,
  latencies and per-run identifiers become placeholders, numbered so that
  records sharing a request, an approval or the same arguments still show
  it; every other field (decision, rule, reason, outcome, preview,
  redactions, policy and tool hashes) is compared exactly. `demo.sh` runs
  every scenario through `authz mcpfake` and `authz mcp` and fails on any
  difference.
- *Old audit chains* (`internal/platform/audit/testdata`). A log written by
  the toolgate binary verifies under the new code with the same head, is
  opened and extended the way `authz mcp serve` does at start, and fails at
  the right line when a record is changed. `authz mcp audit verify` prints,
  for the log and seven damaged copies of it, exactly what the toolgate
  binary printed, with the same exit status.
- *Test bodies* (`scripts/testbody-diff.sh`). Every toolgate test file moved
  with only its import block and package clause changed, apart from two
  relative fixture paths the deeper directories force (listed in
  `scripts/testbody-allow.txt`).
- *Suite counts* (`scripts/suite-counts.go`). The 133 tests, subtests and
  fuzz seeds toolgate ran before the move must all run and pass under the
  race detector (`internal/agents/testdata/toolgate-suite.txt`).
- *Crash harness* (`TestMCPSurvivesSIGKILL`). The real `authz mcp serve`
  runs as a child process under load from six agents and is killed with
  SIGKILL at random points, eight times on one audit log and state
  directory, with a torn half-record left once. Every call the upstream saw
  must have a durable `started` record, every answered call its records,
  each restart must cut the torn tail and verify, and the pins must survive.
  It runs three more times in the "Suite counts (agents)" step.
- *Policy cases, the demo and the image.* `authz mcp policy test` runs the
  17 example cases unchanged, and `toolgate/examples/image.sh` runs the
  two-container example in the README through the image's `/mcpfake` and
  `/toolgate` links with `TOOLGATE_*` variables only.

### Key rings in the agent gateway

Every signed agent token is now signed and verified on an HS256 key ring
of `internal/platform/keys`, through `identity.Config.Ring`
(`gateway.Config.NewRingAuthenticator`): the ring's current key signs, and
its next key and its retired keys inside their overlap verify.

- Without a keys file, `TOOLGATE_SIGNING_KEYS` becomes a configured ring
  (`keys.Configured`): the first key signs, every listed key verifies with
  no expiry, nothing rotates on its own, and the key ids and toolgate's
  rule for them (1 to 32 letters, digits, `_` or `-`) are kept, so tokens
  verify exactly as before. A change to `signing_keys` in the platform file
  still applies in place: the reload builds a new ring.
- `TOOLGATE_KEYS_FILE` (`keys_file`) puts the tokens on the `agent` ring of
  the process's key ring file, the same `keys.File` serve and the sign-on
  gateway use, rotated by `TOOLGATE_SIGNING_ROTATE_EVERY` and
  `TOOLGATE_SIGNING_OVERLAP` (`signing_rotate_every`, `signing_overlap`;
  both 24h by default, longer than the 24h limit of
  `tokens.max_ttl_seconds`). An overlap shorter than the agents config's
  longest token lifetime is warned about by the gateway and `authz check`.
  The agents config must have its tokens section.
- A ring the file lacks starts from the signing keys when they are set
  (`keys.Spec.Seed`): the active key stays current, the others are retired
  for the overlap, so the first start with a keys file refuses no token.
  Once the file holds the ring the signing keys are ignored, with a
  warning, and a change to them is logged as applying on restart.
- The authenticator reads the ring on every token, so a rotation needs no
  reload; an agents config reload builds a new authenticator on the same
  ring. `authz mcp token mint` with `TOOLGATE_KEYS_FILE` reads the file,
  never writes it, and signs with the ring's current key.
- Under `authz run`, the parts naming one file share its rings, rotated and
  saved once.

## One audit log (internal/platform/audit)

The platform keeps one record of what happened: sign-ins and denials from
the gateway, writes, schema changes and check decisions from serve, tool
calls and approvals from mcp, in one hash chain, usually one file that the
three processes share. It is built so that someone who trusts only a public
key can check it, not just the operator who runs it. Each layer below
closes a gap the one before leaves open:

| Layer | Proves | Leaves open | Section |
|---|---|---|---|
| Hash chain, typed schemas | no record changed, removed or reordered; every record well formed | records cut from the end; a whole rewritten log | One file, three writers |
| Segments | the same across files, and names a missing, renamed or swapped one | the same | Segments |
| Signed checkpoints | how many records there were and what the last one was, signed with Ed25519 | that the log a reader was shown is the one signed later | Checkpoints |
| Merkle tree and proofs | one record is in a signed log; a signed log extends an earlier one; each in about log2(N) hashes, without the log | nothing about records nobody asks for | Merkle tree; Inclusion and consistency proofs |
| Query and time index | finds records by who, what and when, with the chain checked as it reads | the records an index lets it skip (verify reads them) | Query and the time index |
| Retention | removes only what an exported checkpoint covers, keeping tree heads and proofs | the removed records themselves | Retention |

What lies beside `audit.jsonl`, all of it written atomically (temporary
file, fsync, rename, directory fsync) except the segments, which are only
appended to and then renamed by a hard link:

| File | Holds | Written |
|---|---|---|
| `audit.jsonl` | the active segment | each append |
| `audit.jsonl.<20-digit first record>` | a rotated-out segment | on rotation |
| `audit.jsonl.checkpoint` | the newest signed checkpoint | open, timer, rotation, close, on demand |
| `audit.jsonl.tree` | the Merkle compact range the checkpoint was signed over | before each checkpoint |
| `audit.jsonl.<first record>.idx` | a segment's sparse time index | by the first query that reads it whole |
| `audit.jsonl.exported` | the last checkpoint handed out for retention | on export |
| `audit.jsonl.base` | what retention removed: count, last hash, compact range | before segments are removed |

"What an auditor can check" at the end puts them together the way an
auditor uses them, and `examples/audit/demo.sh`, which CI runs, does it end
to end.

toolgate's hash-chained writer moved to `internal/platform/audit` in week 2
(#78) so that all three parts append to one chain. The line format is
toolgate's, with an optional envelope between `event` and `data`:

    {"seq":3,"time":"…","prev":"<sha256 of line 2>","event":"authz.check_decided",
     "tenant":"acme","actor":"gateway","subject":"document:readme","action":"view",
     "decision":"allow","correlation_id":"4bf92f35…","data":{"principal":"user:alice",…}}

Every envelope field is optional in the format, and `Append` writes none, so
a log written by the toolgate binary keeps its exact bytes and head and is
extended in place. Each event type has a typed payload (`payloads.go`): its
json fields are the schema, a field without `omitempty` is required, and the
definition says which envelope fields the type needs (a check decision needs
subject, action and decision). `OpenWith(..., Options{Schemas: Default()})`
refuses a record that does not match before anything is written, and
`VerifyWith` checks every record of a log against the schemas as well as the
chain. authz and authn event types are prefixed with their track
(`authz.relationships_written`, `authn.login_succeeded`); the agents track
keeps toolgate's names (`tool_call`, `approval_decided`, …), and the old
binary's log and every record the gateway writes match them.

`authz serve` and `authz gateway` write to it when `GRANTD_AUDIT_LOG` or
`WICKET_AUDIT_LOG` names a file; it is opened with the default schemas, so
every record is checked before it is written. serve records
`authz.schema_written` (the schema's SHA-256 and size, never its text) and
`authz.relationships_written` (counts of touches, creates, deletes and
preconditions) with the zed token of the write. The actor is the API key's
`api_key:` ID, the first 8 hex characters of a domain-separated SHA-256 of
the key, so keys can be told apart without being recorded. The gateway
records each event it already logged with `"audit":true` (logins, login
failures and rejections, logouts, admin revocations, forward-auth denials,
config loads) as its typed `authn.` event, and keeps the log line as wicket
wrote it. The user's subject is the actor and `app:<id>`, `session:<id>` or
`host:<host>` is the subject. Values from outside, such as an identity
provider's subject, go through `audit.Clean`, so a control character or an
oversized name can't cause a record to be refused. The correlation ID is the
request's (see "One log handler"): the trace ID of its `traceparent`, or a
generated one, and not the `X-Request-Id`, which stays in the log lines.
The records `authz mcp` writes for a request (tool calls, approvals asked
and decided, quarantines, tool approvals) carry it too, in an envelope with
only that field, so their data and the recorded decisions are toolgate's;
policy loads happen outside any request and carry none. Both servers have already committed what a record describes,
so a failed append is counted (`grantd_audit_failures_total`,
`wicket_audit_failures_total`) and logged instead of failing the request.
After that, `/healthz` answers 503 until the process restarts, the way
`authz mcp`'s does.

Check decisions are the exception. With `GRANTD_AUDIT_CHECKS=true` (or
`audit_checks` in the serve section), every answered check, single or bulk,
is an `authz.check_decided` record: the resource as the subject, the
permission as the action, allow or deny, the principal and the zed token it
was checked at, and the item count for a bulk check. Nothing is committed
by a check, so the order is the other way round: the record is durable
before the answer is sent, and a check whose record cannot be written is
answered 503 `unavailable` rather than given unrecorded. A check that fails
(a bad request, an unknown permission in a bulk item) records nothing. It is
off by default because each check waits for an fsync, shared with every
other append under group commit; a bulk check's records are written with
`WriteAll`, which waits for one fsync for all of them.

`authz mcp` opens its log with the default schemas too, so a record the
gateway writes that does not match its agents schema is refused before it
reaches the file, as serve's and the gateway's are.

### When the result record is fsynced

A tool call writes two records: `started`, before the upstream is
contacted, and the record that ends it (`completed`, or `refused` for a call
that never got that far). With the default, `audit_result_sync` set to
`before_answer` (`AUTHZ_MCP_AUDIT_RESULT_SYNC`), both are fsynced while the
call waits, so the agent waits for two fsyncs. Step 1 of the added-latency
work (#105, BENCHMARKS.md) found them to be 63% of a tool call's time inside
the gateway. With `after_answer` the result record is written to the file,
in chain order, before the agent is answered, and its fsync is left to the
log's flusher (`audit.Log.AppendDeferred`): a goroutine that fsyncs
whatever was written as soon as it is woken, through the same group commit
as every durable append. Under load, a call's result record usually rides
along with the next call's `started` fsync instead of costing one of its
own. The `started` record is fsynced before the upstream in both modes.

What each failure loses, beyond what it loses in either mode (a call whose
`started` record is durable and whose answer was never sent):

| Failure | `before_answer` (default) | `after_answer` |
|---|---|---|
| The process dies (SIGKILL, panic, out of memory) | nothing an agent was told | nothing an agent was told: the record was written, and the kernel keeps what a dead process wrote |
| Power loss or kernel crash | nothing an agent was told | the result records of calls answered in the last moments, normally under one fsync (well under a millisecond at the benchmark's load); their `started` records remain, so each such call reads as started and never finished |
| The result record's fsync fails | the call, which the upstream already ran, is answered; the failure is counted (`toolgate_audit_failures_total`, an `mcp.audit_result` error) and logged, the log stops, and every later call is answered 503 `-31010` | the same, except that the flusher reports the failure (a log line) after the answer instead of the call |
| The result record's write fails (a full disk) | as above, with the failure counted for the call | the same: the write happens before the answer in both modes |

The chain stays valid in every case: `Open` cuts a torn final line and the
records before it verify. Checkpoints only sign what is on disk (they fsync
first), so a checkpoint never covers a record a power loss could take. A
shipper may have sent a record that a power loss then took from the log; the
sink reports that as a diverged log (`ErrShipDiverged`), as it would for a
record lost between its write and its fsync in the default mode.

`TestMCPSurvivesSIGKILL` runs in both modes and holds `after_answer` to the
same promises as the default, since a killed process cannot show the
difference. `after_answer` is for deployments that accept losing the last
moment's result records to a power loss for a faster answer; BENCHMARKS.md's
step 2 measures what it saves.

### One file, three writers

The three subcommands usually run as separate processes on one host, and
one chain means one file. Each `Log` therefore takes an exclusive `flock` on
the file around each write. Under the lock it compares the file's size with
the end of its own last record; if another writer has appended since, it
reads just those records, checks that they continue the chain from its own
head (sequence and `prev`), and moves its head past them before writing its
own. A torn final line found that way belongs to a writer that died
mid-write (its lock died with it) and is cut off, as `Open` does; anything
else that does not continue the chain, or a file that shrank, stops the
writer for good like a failed write, since it can no longer know where its
record belongs. `Open` takes the lock as well, so it never cuts off a line a
live writer is still writing. The lock is released before the fsync, so
group commit still covers every append, from this process or another,
written before it; `BenchmarkAppend` and `BenchmarkAppendParallel` read the
same with and without the lock (about 140 µs and 28 µs per append on the
4-core test machine, both bound by the fsync). `Head` reads the other
writers' records the same way first, so `/admin/audit/head` reports the
file's head and `authz mcp audit verify -head` holds for a shared file. Windows has no `flock` in the standard library,
so there a log keeps one writer.

`TestMainOneChain` (cmd/authz) runs the three writers end to end as a
deployment would: serve, gateway and mcp as three processes of the binary with one
`*_AUDIT_LOG` file, a fake identity provider, and a proxy configured like
the nginx example in docs/proxies.md in front of an app. A traced browser
signs in through the gateway; the proxy's forward-auth subrequest carries
the browser's `traceparent`, the gateway's allowed answer hands one back,
and the app passes it on to the check it asks serve and to the tool call it
then makes through mcp, which passes it to the tool's server. The file must
pass `VerifyWith` with records from all three writers, and under the
browser's trace ID it must hold, in order, `authn.login_succeeded` (alice,
`app:docs`), `authz.check_decided` (`doc:readme` `view` allow for
`user:alice`) and the call's two `tool_call` records (alice's agent,
`read_file`, allowed by `files-read`). A sign-in spans several browser
requests, so in production the sign-in shares a trace ID with what follows
only when the client keeps one trace across them; otherwise the session ID
in `authn.login_succeeded` and the user in the later records tie them.
`TestSharedWriterProcesses` has four processes append 600 records at once
and requires one chain with each record once.

### Preallocating the active segment

An append that grows the file makes its fsync commit more than the record:
the file's new size and, when the record reaches a new block, that block's
allocation, which on ext4 is a journal commit. With `audit.Options.Preallocate`
the log grows the active segment's file ahead of its records, a step at a
time (`fallocate`, or zeros written where the file system lacks it), so most
appends write into space the file already has and their fsync commits the
data alone (#105, step 3 of the added-latency work).

The space after the last record is zeros, and every reader of a log's files
(`VerifyFile`, `VerifyChain`, `Query`, shipping, proofs, the time indexes)
takes the first NUL byte as the end of the records: JSON escapes a NUL, so
no record holds one, and a NUL after part of a line makes that part a torn
line, as the end of the file did before. `Verify` and `VerifyWith` read
streams and keep their exact rules, so `authz audit verify` reads a
never-rotated log with `VerifyFile`. `Open` checks under the lock that
everything after the records (and after a torn line, which it cuts off) is
zeros, and refuses a file with data behind them, since that is records
hidden behind NUL bytes or damage; readers of a live log cannot make that
check without racing the writer, so it is `Open`'s and the checkpoints'.
A rotation cuts the old segment to its records before it gets its segment
name, and `Close` cuts the active file to its records after reading what the
other writers of a shared file appended, so a closed log ends with its last
record as before; after a crash the zeros stay and the next `Open` takes
them up. Writers of one file need not agree on the setting: each grows the
file only when its next record would not fit, and a writer without it
writes into another's space all the same. A failed `fallocate` only ends
the saving: that `Log` appends past the end as before.

Preallocation is only half of it on current kernels. Since Linux 6.13, a
stat that asks for a file's times makes the next write take a fine-grained
change time, which dirties the inode, so the fsync commits it after all.
Every append to a shared file checks the file's size and whether the path
still names it, so those checks use `statx` for the size and inode number
alone (`stat_linux.go`). `BenchmarkAppendPreallocated` on the 4-vCPU test
machine: 101 to 116 µs a durable append without preallocation, 58 to 68 µs
with a 1 MiB step; with full stats the preallocated figure was the same as
without. While a log is open with preallocation its file ends in zeros,
which line tools such as `tail` show.

`authz mcp` turns it on with `audit_preallocate` (`AUTHZ_MCP_AUDIT_PREALLOCATE`):
`off` (the default), `on` for `DefaultPreallocate`, or a step in bytes within
the limits; `authz check` refuses anything else and a change needs a
restart, since the log is opened once. `authz serve` and `authz gateway`
may write the same file without it, as above. `TestMCPSurvivesSIGKILL`
runs a third time with it on top of `after_answer`: each kill leaves the
file ending in zeros, the round's torn write lands on them where the next
record would have gone, every restart takes them up again and cuts the
tear, and after the clean stop the file ends with its last record.

It stays off by default, and so does `after_answer`. Measured end to end
at 200 calls per second (BENCHMARKS.md, "MCP path, steps 3 and 4") it saved
nothing: the log is idle about 5 ms between records there, and on the test
machine's virtual disk a flush after such a gap costs about 140 µs whatever
the file's layout (a probe: 143 µs without preallocation and 135 µs with
it after a 5 ms pause, against 82 and 38 µs back to back), so the metadata
it saves is lost in the device's own latency. It pays where records arrive
under a millisecond apart, and costs a live file that ends in zeros.
`before_answer` keeps the log's promise that every answer has its records
on disk, which a deployment can trade for step 2's 0.2 ms at p99 but which
is not traded for it.

### Segments

A log that only grows is hard to ship, keep or prune, so `Options.Rotation`
cuts it into segments once the active one reaches `MaxBytes` (the record
that reaches the limit is its last) or its first record is `MaxAge` old
(checked on the next append). The configured path is always the active
segment, the only file written to. An older segment is named for its first
record, `audit.jsonl.00000000000000001205`, padded to 20 digits so names
sort in chain order and every `uint64` fits. Each segment after the first
opens with an `audit.segment_started` record (track `audit`, action
`audit.rotate`): an ordinary link of the chain, its `prev` the hash of the
previous segment's last record, whose payload names that segment, its first
record and why it ended (`size`, `age` or `manual` for `Log.Rotate`). It is
only valid as a file's first line.

A rotation happens under the active file's lock, after reading what other
writers appended: fsync the active file; write the segment start record to
`audit.jsonl.next`, lock it and fsync it; hard-link `audit.jsonl` to its
segment name; rename `.next` over `audit.jsonl`; fsync the directory. The
path never stops naming a complete log, so a writer opening it at any
moment finds either the old file or the new one, and `Open` retries when the
file it locked is no longer the one the path names. A crash leaves at worst
a `.next` file or a segment name that is a second link to the active file;
`Open` removes both under the lock. A rotation that fails before its rename
(the segment name is taken, the directory is not writable) fails that
append and leaves the active segment as it was, so the next append tries
again; a failed fsync stops the log as it does anywhere else.

Writers sharing the file keep the old one open. Under the lock each append
compares the file it holds with the one the path names (one `stat`); when
they differ it reads the rest of the old segment, then opens the segment
that starts at its next record (the path's file, or, if that was rotated
again meanwhile, the segment named for that record), locks it and reads on
from its segment start record, which must continue its head; it repeats
until it holds the path's file. `TestFollowSeveralRotations` idles a writer
through three rotations, and `TestRotateWriterProcesses` has four processes
with different limits rotate one file. The rotating writer fsynced the old segment, records of the others
included, so their pending appends need no fsync of their own; the old
file is closed by the next group commit, which may still be fsyncing it.
Offsets for the group commit run on across segments. `BenchmarkAppendRotating`
(64 KiB segments, a rotation every few hundred records) costs about 33 µs
per append against 31 µs without rotation on the 4-core test machine.

`VerifyChain` checks a rotated log: each file's own chain, then the links
between them. The oldest segment must start at record 1, each later one
must be named for its first record, follow the previous one without a gap,
name it, and link to its last record, so a segment that was removed,
renamed, swapped, copied over another or edited at its end is named in the
error. `authz audit verify [-head HASH] FILE` runs it with the default
schemas, so every record of every segment is also held to its event type;
`authz mcp audit verify` checks the chain only, as toolgate did, uses
`VerifyChain` whenever segments are present, and for a never-rotated log
prints exactly what toolgate printed. Both print `OK FILE: N records in K
segments, head H`. Rotation needs `flock`, so it is refused on Windows.

The binary sets the limits per subcommand: `audit_rotate_bytes` and
`audit_rotate_age` beside `audit_log` in the serve, gateway and mcp
sections, or `GRANTD_AUDIT_ROTATE_BYTES`/`_AGE`,
`WICKET_AUDIT_ROTATE_BYTES`/`_AGE` and `AUTHZ_MCP_AUDIT_ROTATE_BYTES`/`_AGE`
(new, so without a `TOOLGATE_` name). Bytes are a whole number of at least
4096 and the age a Go duration of at least `1m`; anything else, or a limit
without an audit log, stops the subcommand at start and is reported by
`authz check`. A change applies on restart. The library lets writers with
different limits share a file, but a deployment should not: the writer with
the smallest limits would cut segments for all of them. So each segment
start record carries the rotating writer's limits (`max_bytes`, `max_age`),
and the three subcommands open the log with `Options.SameRotation`, which
refuses a file whose active segment a size or age rotation cut under other
limits, naming both. `authz check -config` compares the sections that name
one file (after `filepath.Abs`) and refuses differing limits before any of
them starts. A manual rotation, the chain's first segment and segment
records from before the limits were recorded constrain no one.
`TestMainAuditRotationShared` (cmd/authz) runs serve and gateway from their
variables and mcp from its section against one file rotating at 8 KiB:
checks, denied forward-auth requests and tool calls interleave across ten
segments, `authz audit verify` and `authz mcp audit verify` agree on the
chain, a serve with other limits and a gateway with none are refused
without writing anything, and a deleted middle segment is named.

### Checkpoints

The chain proves that no record was changed, removed or reordered, except
at its end: the last record has no successor, so a log cut short looks like
one that ended there, and `-head` only helps if the head was kept somewhere
the operator cannot write. A checkpoint is that head, signed. With
`Options.Signer` the log signs its state as a note in the signed note
format of `golang.org/x/mod/sumdb/note`, the format of the Go checksum
database and of transparency logs' checkpoints:

```text
audit.example.com
1205
x9Rk...base64 of the RFC 6962 tree head of records 1 to 1205...=
chain 3q2+7w...base64 of the SHA-256 of record 1205...=
time 2026-11-16T09:30:00.123456789Z

— audit.example.com AbCd...base64 of key hash and Ed25519 signature...
```

The first line is the origin, the signing key's name; then the number of
records and the Merkle tree head over them (the SHA-256 of nothing for an
empty log; see "Merkle tree" below), as a transparency log's checkpoint
has them, and two extension lines: the hash of the last record (32 zero
bytes for an empty log) and the time it was signed. Keys are text in
the same format (`PRIVATE+KEY+<name>+<hash>+<key>` and
`<name>+<hash>+<key>`, the hash being the first four bytes of
SHA-256(name, newline, 0x01, public key)), so a key from any tool of that
format signs the log and its checkpoints open with any note verifier. The
implementation is about 200 lines on `crypto/ed25519`, without the
dependency, and `TestNoteVectors` signs and opens the test vectors
published with x/mod byte for byte; every cut and changed byte of a key is
refused, as x/mod's own tests require.

The newest checkpoint is kept beside the log as `audit.jsonl.checkpoint`,
replaced by writing a temporary file, fsyncing it, renaming it over and
fsyncing the directory. One is signed when the log opens, by a timer
(`Options.CheckpointEvery`, one minute by default) when records were added
since the last, after every rotation (covering the segment start record,
which seals the old segment), on `Close`, and on demand by
`Log.Checkpoint`, which `GET /admin/audit/checkpoint` calls. It signs only
what is on disk: the active segment is fsynced first, so a crash cannot
leave a checkpoint that outlives a record it covers. A checkpoint that
cannot be written after a rotation or on the timer is reported through
`Options.OnCheckpointError` (the subcommands log a warning) and fails no
append; the next one tries again. Writers sharing one file sign under the
file's lock after reading each other's records, so the file only moves
forward and a writer that finds the current state already signed keeps
that note rather than signing again. They should share one key; with two,
each replaces the other's signature with its own.

On open, a log whose stored checkpoint, by its own key, covers more records
than the log holds, or the same number ending in another hash, is refused:
its newest records were removed or its last one changed. A checkpoint by
another key, or one that does not open, is replaced by the next one; that
is what an attacker who deletes it achieves too, which is why checkpoints
are worth keeping elsewhere. `authz audit verify -key PUBLIC_KEY
[-checkpoint NOTE] FILE` opens the checkpoint (by default the stored one),
verifies the chain across its segments, then checks that record N exists,
has the signed hash and that the signed tree head is the root of records 1
to N (`ChainResult.Covers`; for a checkpoint older than the log it reads
the segments up to record N), printing a second `OK` line or naming what
went wrong.

The binary reads the key from `AUTHZ_AUDIT_SIGNING_KEY` or a file named by
`AUTHZ_AUDIT_SIGNING_KEY_FILE`, and the interval from
`AUTHZ_AUDIT_CHECKPOINT_INTERVAL` (at least `1s`). They are the platform's
variables, not a section's, so serve, gateway and mcp sharing a file sign
it with one key. A malformed key or interval, both spellings, or an
interval without a key stops each subcommand at start, with or without an
audit log of its own, and `authz check -serve` and `-config` report it; no
error repeats the key, and the secret scan now treats a note signing key in
a log line as a private key. `authz audit keygen -out FILE NAME` writes a
new signing key to FILE (mode 0600, never over an existing file) and prints
the public key. `TestMainAuditCheckpoints` (cmd/authz) runs the three
subcommands rotating one signed file: the checkpoint the mcp admin API
serves covers the records of all three, the timers sign what follows, the
auditor's earlier checkpoint verifies against the grown log after later
rotations, records cut from the end are caught by `verify -key` and stop
serve from starting, and a public key passed as the signing key stops every
subcommand and `authz check`.

The key rotates with an overlap. `AUTHZ_AUDIT_PREVIOUS_KEY` holds the
public key of the key replaced, and `AUTHZ_AUDIT_PREVIOUS_KEY_UNTIL` the
RFC 3339 time it stops counting (`audit.Options.Previous` and
`PreviousUntil`). Until then a checkpoint it signed is the log's own where
the log reads its checkpoints back: the open still refuses a log shorter
than, or with a last record other than, what the old key signed, and
retention still trusts the last checkpoint exported under it. It is never
adopted as the newest checkpoint, so every open signs the state again with
the new key. After the end it counts for nothing, so a leaked old key cannot
forge an export that lets retention remove unexported segments. Both
variables or neither, the previous key public and not the new key's own;
`TestCheckpointKeyRotation` and `TestRetentionAcrossKeyRotation` check both
sides of the end to the nanosecond.

### Merkle tree

The chain proves that nothing before a signed head changed, but only to
someone who reads every record up to it. A Merkle tree over the same
records gives the short proofs a chain cannot: that one record is in the
log, and that today's log extends the one an auditor signed off last
month, each in about log2(N) hashes. `internal/platform/merkle` is the
tree of RFC 6962, section 2.1: a leaf is SHA-256(0x00 || data), a node
SHA-256(0x01 || left || right), the empty tree the SHA-256 of nothing, and
a tree of n leaves splits at the largest power of two below n. Leaf i is
record i+1's line, the exact bytes the chain hashes, across every segment;
segment start records are leaves like the rest. `TestVectors` checks the
roots of the eight-leaf test vectors published with Certificate
Transparency's reference implementation, and every size up to 1,100 and
random sizes up to 2^17 match the RFC's recursion as written.

A log with a signer keeps the tree as a compact range, the roots of its
perfect subtrees largest first, one per set bit of the record count: at
most 64 hashes, 2 KiB, however long the log. An append adds a one-leaf
subtree and merges equal ones as a binary counter carries, about one node
hash per append on average (BenchmarkAppend in the merkle package), and
the tree head folds the range from the right. Writers sharing a file add
each other's records as they read them, so each holds the tree of the
whole chain.

The range is saved to `audit.jsonl.tree`, with the record count and the
chain head it was computed for, before every checkpoint is signed (atomic
replace, after the fsync that checkpoint does), so a log that has a
checkpoint has a saved tree at least as new. Open takes it up where it
ends, which is in the active segment or just before it, and extends it
with the active segment's later records while it verifies them: a
restart reads no older segment. A saved tree that is missing, damaged,
ahead of the log, from before the active segment, or whose record at its
count has another hash, is rebuilt from every segment by `VerifyChain` and
saved again; if that cannot be done (a segment is gone), a log with a
signer refuses to open, naming the gap. A stored checkpoint of the same
records with another tree head rebuilds the tree once, then refuses the
log, as a checkpoint of a changed last record does. `VerifyChain` computes
the tree head of every log it verifies (`ChainResult.Root`).

### Inclusion and consistency proofs

An inclusion proof that record N is in the tree of S records is PATH(N-1,
D[S]) of RFC 6962 section 2.1.1: the roots of the subtrees beside the path
from the leaf to the root, deepest first. A consistency proof from M to S
records is PROOF(M, D[S]) of section 2.1.2. Both are lists of the roots of
disjoint ranges of leaves (`merkle.InclusionSpans`,
`merkle.ConsistencySpans`), so a `merkle.Prover` computes them in one
pass over the records in order: it keeps a compact range for the span
being read and one for the whole tree, and needs no stored interior nodes
and no leaves in memory. Proving costs a read of the log up to S, about
310 ns a record (`BenchmarkInclusionProver`, two node hashes per leaf), and
O(log S) memory; a proof holds at most 64 hashes. They are checked by the
algorithms of RFC 9162 sections 2.1.3.2 and 2.1.4.2 (`VerifyInclusion`,
`VerifyConsistency`, about 2.7 µs for 2^16 leaves), which also take the
trivial cases of a tree that did not grow and of the empty tree. The
inclusion and consistency proofs of the published eight-leaf vectors are
checked byte for byte, every leaf and pair of sizes up to 70 match the RFC's
recursion as written, and at random sizes up to 2^17 every changed hash,
leaf, root, index or length fails.

`audit.ProveInclusion` and `audit.ProveConsistency` read the segments in
order up to S. Each segment must be named for the record after the last
one read and each file's first record must be that record, so a rotation
between listing the segments and opening the active file is seen and the
proof starts again (three tries); a segment that is gone stops it. The
chain is not checked on this path: a proof over records changed on disk
does not lead to the signed tree head, which `Log.InclusionProof` and
`Log.ConsistencyProof` compare before they hand out a proof against the
newest checkpoint. A `Proof` is JSON carrying the kind, tree size and
root, the record's line (`entry`) and leaf hash or the earlier size and
root, the hashes, and the signed checkpoint of its size when the proof is
for the newest one. `Proof.Check` takes a checkpoint opened with the public
key: the entry must be record N by its `seq`, its leaf hash must lead to
the checkpoint's tree head, and for a consistency proof the auditor's
earlier checkpoint must be of the size and root the proof starts from.

The mcp admin API serves `GET /admin/audit/proof?record=N` and
`?from=M`, against the newest checkpoint (signed then if records were
added) or with `&size=S` against an earlier one the auditor kept (S at most
the newest checkpoint's size; out of range is 404, like a log without a
signing key). `authz audit prove -record N|-from M [-size S] FILE` makes
the same proof from the files after `verify` passes, taking S and the
checkpoint from `FILE.checkpoint`, and `authz audit prove -check PROOF
-key KEY [-checkpoint NOTE] [-old NOTE]` checks one with the public key
alone; a consistency proof needs `-old`, since a tree head the proof
carries itself proves nothing. Query terms after the flags (`-check denial.proof -key
KEY decision=deny agent=report-bot`) must all match the record an
inclusion proof proves, or the check fails though the proof holds; see
"What an auditor can check".

### Query and the time index

`audit.Query` streams the records of a log that match an `audit.Filter`,
oldest first, across every segment, and `authz audit query FILE TERM...`
prints them as the lines they are. A filter is a list of `KEY=VALUE` or
`KEY!=VALUE` terms that must all hold; a value is a comma-separated list
of alternatives (or one double-quoted string), and a trailing `*` matches
by prefix. The keys are the envelope's fields (`tenant`, `actor`,
`subject`, `action`, `decision`, `correlation`), `track` and `event`,
`agent`, `tool` and `rule` (the payload's `rule_id` or
`constraint_rule_id`) for the agents track, `data.NAME` for any payload
field, and `since` and `until` (RFC 3339, a date or `-24h`). toolgate's
records carry no envelope, or, written for a request, one holding only the
correlation ID, so a query reads the envelope fields they leave empty from
the payload (#241): actor the agent, subject `tool:NAME`, action the event type, decision the
payload's, with an approval's `approved` and `denied` as allow and deny. A
filter is at most 4 KiB and 64 terms, so the same parser can take one from
a request.

The query checks the chain as it reads, by the same code as `verify`
(`verifyRecords`): each record links to the one before and carries the
next sequence number, each payload matches its schema, and each segment
continues the one before it, a check made at the segment's first record
before that record is handed out. A record is handed out once it is linked
to the records before it, so a change to it is found at the next record and
the query fails after what it already printed. The active file is opened
before the segments are listed; a rotation in between names the open file
as a segment, and the listing is cut before it, so a rotation during a
query never shows as a gap. A torn final line of the active file is a write
in progress and ends the query.

A query bounded in time need not read the whole log. The first query to
read a rotated-out segment in full writes `SEGMENT.idx` beside it
(atomically; not with `-read-only`, and never again while it describes the
segment): the segment's first record, record count, size, chain start,
previous segment and head, its earliest and latest record times, and an
entry every 64 KiB holding the entry's record, byte offset, the hash it
links to, and the latest time of any record before it:

```
authz audit index 1
segment audit.jsonl.00000000000000000835 first 835 records 4211 size 1048702
start 5be1… previous audit.jsonl.00000000000000000001
head 9f3a…
time 2026-11-20T08:00:00.12Z 2026-11-20T09:59:58.7Z
entry 1103 65551 c41e… 2026-11-20T08:07:43.91Z
…
```

Writers sharing a file stamp records with their own clocks, so times need
not rise; an entry's time is therefore the latest of every record before
it, never the entry's own. A segment whose times all fall outside
`[since, until)` is not opened, and a segment that is read starts at the
last entry whose earlier records are all before `since`. What is read is
still checked against the index: it must begin at the entry's record with
the hash the entry names and end at the index's record count and head,
and a skipped segment must have the size its index records and be
continued by the next segment from the head its index records. An index
that does not describe its segment (another name, another size, a line out
of shape) is ignored and made again. The index cannot vouch for the
records it lets a query skip, and the summary says how many it skipped;
`authz audit verify` or `query -full` read them all. The active segment
has no index: the rotation limit bounds how much of it a query reads.

On 4 cores, over 50,000 records in 1 MiB segments (`BenchmarkQuery`), a
full read with schema checks runs at about 165,000 records a second (6 µs
each, mostly decoding JSON), a query for the last tenth of the time range
reads it in 16 ms with the indexes against 176 ms without, about 3 million
records a second of log covered.

### Retention

A log with `audit.Options.Retention` (`AUTHZ_AUDIT_RETAIN_BYTES`,
`AUTHZ_AUDIT_RETAIN_AGE`) removes its oldest rotated-out segments once the
rotated-out segments together hold more than the size limit, or once a
segment was rotated out longer ago than the age limit (the time of the next
segment's start record). Two rules bound it. The active segment is never
removed. And no segment is removed unless the last exported checkpoint
covers every record in it: `FILE.exported`, a checkpoint signed by the
log's key that `Log.Export` (`POST /admin/audit/export`) or `authz audit
export` handed out. Before relying on it, the log checks the signature and
that record N of the log has the hash the checkpoint signed, so a
checkpoint of another log under the same key removes nothing. Retention
needs the signing key: without checkpoints nothing could be exported.

Removed records leave `FILE.base` behind:

```
authz audit base
<K: records 1 to K were removed>
<hex SHA-256 of record K>
<base64 compact range of records 1 to K>
<file name of the segment that held record K>

<the exported checkpoint that allowed the removal>
```

The oldest segment left must continue it, as any segment continues the one
before it: start at record K+1, link to record K's hash and name that
segment as the one before it. `VerifyChain`, `Query` and the proofs start
from the base, and the Merkle tree from its range, so the tree head of the
whole log is unchanged by a removal. A base cannot be forged quietly: the
range is folded into every later tree head, which only the key signs, so
`verify -key` fails on a changed range, and a changed hash or count breaks
the link to the oldest segment.

Proofs stay possible because RFC 6962's proofs only need the subtrees of
the removed prefix that the compact range holds. `merkle.Prover.Skip`
starts a prover after the removed leaves: each proof hash that lies inside
them must be one of the range's subtrees, and one that starts on such a
subtree and runs into the leaves still to come starts from the range's
hashes. An exhaustive test over every tree of up to 40 leaves, every skip
point and every leaf or earlier tree shows that this always holds when the
leaf proved, or the tree consistency is proved from, was not removed. So
inclusion proofs of every record left, and consistency proofs from the
exported checkpoint or any later one, work as before; older ones are
refused as out of range.

Removal runs under the active file's lock after each rotation, on open and
on export, in this order: read the segments to remove, checking their chain
from the old base and that the next segment links to their last record;
write the new base atomically (a temporary file, fsync, rename, directory
fsync); remove the segments and their time indexes, oldest first; fsync
the directory. A kill before the rename changes nothing. A kill after it
leaves segments the base already covers: readers list segments past the
base only, and the next open removes them. `TestMCPRetentionSurvivesSIGKILL`
kills `authz mcp serve` ten times while it rotates a 4 KiB-segment log,
exports checkpoints and prunes to 8 KiB. After each restart it checks that
the log verifies, nothing past the exported checkpoint was removed, every
checkpoint the auditor received over records still present verifies, and
no covered segment was left. At the end it proves that the log extends the
auditor's last checkpoint, using only the public key.

### What an auditor can check

An auditor holds the log's public key and the checkpoints they were handed
before, and nothing else: not the log, not the admin token, not the
operator's word. Asked to confirm a claim such as "the agent's call of
http_get was denied", they get three files from the operator: a newer
checkpoint, an inclusion proof of the record against it, and a consistency
proof from their own last checkpoint to it (`GET
/admin/audit/checkpoint`, then `/admin/audit/proof?record=N&size=S` and
`?from=M&size=S`, or `authz audit prove` on the files).
`examples/audit/auditor.sh` checks them in this order:

1. `authz audit prove -check grew.proof -key KEY -checkpoint checkpoint
   -old saved`: the checkpoint opens with the key, and the log it signs
   extends the one the auditor's saved checkpoint signs. Every record the
   auditor was shown before is still there and unchanged, and the operator
   is not showing a second log, a fork, to this auditor alone.
2. `authz audit prove -check record.proof -key KEY -checkpoint checkpoint
   TERM...`: the record is leaf N-1 of the signed tree, byte for byte, and
   it matches every term, read by the same `Filter.Match` as `authz audit
   query`, so the claim is checked against the record's fields, not by
   reading the JSON by eye. A record that is in the log but is not what the
   claim says fails, as does a proof that does not lead to the signed tree
   head, whatever the terms.
3. Only when both hold does the newer checkpoint replace the saved one, so
   next time the log must extend it.

What this does not prove: that nothing else was logged that the operator
did not mention (proofs are about records someone asks for), or that an
event that happened was logged at all; a process that never wrote a record
leaves nothing to prove. Within those limits, rewriting history the
auditor has seen needs the signing key, and even with the key it shows as
two checkpoints that are not consistent with each other, which the auditor
holds.

`examples/audit/demo.sh`, the "Demo (audit)" step in CI, runs the whole
flow with the built binary. It starts serve, gateway and mcp as three
processes writing one log that rotates every 16 KiB and signs a checkpoint
every second, and keeps them busy from four concurrent clients: checks,
denied forward-auth requests, allowed and denied tool calls. The auditor
saves a checkpoint, four more clients run, and `authz audit verify -key`
checks the 27-odd segments against the newest checkpoint. The operator
finds the agent's denied calls with `authz audit query` and hands over the
three files. `auditor.sh` accepts the claim that a call was denied by
`default-deny` and refuses `decision=allow` for the same evidence. Finally
a middle segment is removed from a copy of the log, and verify and query
both fail, naming the removed segment and the records missing.

## One configuration file (internal/platform/config)

Every subcommand reads its part of one versioned JSON document. A section
is a Go struct registered with `config.NewSection(name, defaults, check)`;
`config.NewSchema` refuses a section type it cannot decode, or two members
that would share an environment variable, when the program starts rather
than on some document.

- *Every problem at once.* The document is walked token by token against
  the section types, as wicket's config check did: unknown members (with a
  "did you mean"), duplicates, wrong types and bad durations are reported
  and dropped, and the section checks still run over the rest. Each problem
  carries its JSON path and line and column, or the environment variable
  its value came from.
- *Versioned.* `"version"` is required. A version newer than the build's is
  refused instead of being half understood.
- *Precedence.* Defaults, then the file, then the environment. Each member
  outside arrays and maps has a variable, `AUTHZ_<SECTION>_<PATH>`; lists of
  strings are comma-separated; empty variables are ignored. A section given
  only by variables is present. Unknown `AUTHZ_<SECTION>_` variables are
  warnings.
- *Secrets.* A `config.Secret` member cannot hold a literal in the file. It
  is `{"file": path}` (at most 64 KiB, white space trimmed) or
  `{"env": name}`, or set by `AUTHZ_<...>` or `AUTHZ_<...>_FILE`; setting both
  is an error. `String`, `%v` and `%#v` print where it came from, never
  the value.
- *Live reload.* A `config.Watcher` holds the current `*Config` behind an
  atomic pointer. Every second (`DefaultInterval`) it reads the
  configuration file and every secret file the last load read, and compares
  SHA-256 sums, so a same-size rewrite within one mtime tick, a Kubernetes
  symlink swap and a file that appears or disappears are all seen. A change
  is loaded and checked in full and swapped in only if it has no errors.
  Otherwise the old configuration stays and `OnError` is called once for
  that version of the files. Readers call `Current()` per request and see
  one whole configuration or the next, never a mix: under a test that
  rewrites the files in place, out of order and with garbage while eight
  clients hammer an HTTP handler, no request fails and no client sees a
  generation go backwards.

### The sections

Each subcommand defines its section next to the code that runs it
(`serve.Section`, `gateway.Section`, `mcp.Section`), and `checkcmd.Schema`
puts the three together for `authz check -config`.

- *serve* holds the `GRANTD_*` settings by their `AUTHZ_SERVE_*` names:
  `addr`, `data_dir`, `storage`, `api_keys` and `token_key` (secrets), `cache_size`,
  `retention`, `log_level`, `audit_log`, `key_rate` (a number, so the
  platform reads `float64` members), `key_burst`, `max_pending_writes`, and the `GRANTD_TLS_*`
  and `GRANTD_DRAIN_*` settings as `tls_cert`, `tls_key`, `tls_client_ca`,
  `drain_delay` and `drain_timeout`. Its checks are the ones
  `authz check -serve` applies to the environment.
- *mcp* holds the `TOOLGATE_*` settings by their `AUTHZ_MCP_*` names, which
  are already the gateway's second spelling of each variable, so
  `AUTHZ_MCP_ADDR` means the same thing whether or not a file is used.
  `admin_token`, `audit_key` and `signing_keys` are secrets. The check reads
  the agents config and the policy the section names, as the gateway does
  when it starts, and builds the authenticator from the config and the
  signing keys.
- *gateway* holds the `WICKET_*` settings (`cookie_keys` and `admin_token`
  are secrets) and, inline, every member of a wicket file, so a wicket file
  moves into the section unchanged. The wicket members are written back out
  as a wicket document and checked by `check.Bytes`, the code behind
  `authz gateway check`, offline or with `-online`; its paths are moved
  under `$.gateway`, and the platform locates them in the file. A test keeps
  the section's members in step with `config.Config`.

### Starting from the file

`authz serve -config file` (or `AUTHZ_CONFIG=file`) starts from the serve
section; without either, the `GRANTD_*` variables work exactly as before,
and with a file they are ignored, with a warning naming them. The section
starts the server with exactly the configuration the same values as
`GRANTD_*` variables give (a test compares the two).

Each subcommand reads one section of a file that may hold all three.
`config.Skip(name)` lists the others: they are read past whatever they
hold, so a problem in the gateway's section does not stop `authz serve`, but
a misspelt section name is still an error. `WatchOptions.Validate` refuses a
version of the file with no serve section, as a problem in it would be.

While serving, a `config.Watcher` polls the file and the secret files it
names every second. `api_keys` applies at once: `api.Server.SetAPIKeys`
swaps the accepted keys behind an atomic pointer, so a request is checked
against one whole key list, and a key kept across the change keeps its rate
limit bucket. `log_level` applies at once through a `slog.LevelVar`; the
reload is logged at the more verbose of the two levels so a change to a
quieter one is still seen. The other members are logged as applying on
restart. An invalid version (a short key, broken JSON, no serve section) is
logged and refused, and the running configuration is kept. Under eight
clients using a key that every version holds, while the key file is
replaced, rewritten in place and the configuration broken and fixed, no
request fails (about 60,000 requests in the test), and a key file change
applies about a second after it is written.

`authz gateway -config file` (or `AUTHZ_CONFIG=file`) starts the sign-on
gateway from the gateway section the same way, with serve and mcp skipped;
without either, the `WICKET_*` variables and the wicket file `WICKET_CONFIG`
names work exactly as before, and with a file they are ignored, with a
warning naming them. The section gains `tls_cert`, `tls_key`,
`tls_client_ca`, `drain_delay` and `drain_timeout` for the `WICKET_TLS_*`
and `WICKET_DRAIN_*` variables, so every variable `authz gateway -h`
documents has a member (a test reads the help to keep it so), and a test
compares the settings the section starts with to those the same values as
variables give.

The gateway's reload has two halves:

- `cookie_keys` and `log_level` apply inside the watcher's poll.
  `seal.Keyring.Rotate` swaps the key list behind an atomic pointer, so a
  cookie is sealed or opened with one whole list; the ring the handlers
  hold stays the same object. A key listed twice is refused by the ring
  and so by the watcher.
- The wicket members (`public_url`, `session`, `providers`, `apps` and the
  rest) are rebuilt by `server.Reload`, the code SIGHUP and
  `POST /admin/reload` already ran: the poll wakes the serve loop, which
  calls it, and the server's `Load` returns the section the watcher holds,
  written out as a wicket document. SIGHUP and `POST /admin/reload` poll
  the files first, so they pick up a change at once and report a refused
  one; a change such a reload finds is built once, not again by the serve
  loop. Files the wicket members name (`client_secret_file`, `ca_file`, SAML
  metadata and keys) are read on every rebuild, as before.

The reload is logged with the members applied (`cookie_keys`,
`log_level` and each wicket member that changed) and those that wait for a
restart: the listeners, `admin_token`, `session_file`, `signing_keys`,
`trusted_proxies`, `login_rate`, `audit_log`, TLS and drain. Under eight
clients sending forward-auth requests with a cookie sealed by a key every
version lists, while the keys rotate, an app changes and the key file and
the document are broken and fixed, no request fails (about 74,000 requests
in the test), and a key or app change applies within about a second.

`authz mcp serve -config file` (or `AUTHZ_CONFIG=file`) starts the MCP
gateway from the mcp section the same way, with serve and gateway skipped.
Without either, the `TOOLGATE_*` variables and their `AUTHZ_MCP_*` names
work exactly as before. With a file the `TOOLGATE_*` names are ignored, with
a warning naming them, and are not merged with the `AUTHZ_MCP_*` names,
which override the section's members; so two spellings that disagree are
no longer a start-up error. A test compares the configuration a section
starts with to the one the same values as variables give.

The mcp section names two files that are not secrets but change as often:
the agents config and the policy. Its check reads them with
`Checker.ReadFile`, which makes each one a source of the configuration, so
the watcher loads and checks the whole section again when either changes,
as it does for a secret file. The check keeps what it built (the parsed
agents config and the authenticator for it and the signing keys) in
unexported members of the section, so the gateway starts and reloads from
exactly what was checked, not from a second read. `gateway.Config.Validate`
is the one validation, separate from building anything: it checks every
member, fills in the upstreams' defaults and resolves the credentials and
environment they name, and reads nothing else, so `authz check -agents`,
the section check and a reload all run it before a gateway is touched, and
a config it accepts is one `gateway.New` and `Apply` accept. A reload applies:

- the agents, the upstreams, the token settings and the limits of the
  agents config, and `signing_keys`, through `gateway.Apply`, which swaps
  the authenticator and the limits behind one atomic pointer and the
  upstreams behind another, under the gateway's config lock. Each request
  reads them once; rate-limit buckets and daily quotas are kept per agent,
  so an agent that stays keeps what it has used. A token signed by a key
  that was removed stops verifying. `gateway.Diff` compares the config in
  force with the new one by name: agents and upstreams added, removed and
  changed, the other members that apply at once, and the approval settings,
  which apply on restart. An upstream counts as changed when any of its
  settings differs, its resolved credential and environment included, so a
  rotated secret file replaces its connection. An upstream that did not
  change keeps its `*upstream`: connection, cached tool, prompt and
  resource lists, concurrency slots and notification stream. An added or
  changed one is built new and connects (or starts its stdio process) on
  first use. A request that uses an upstream counts itself in (`enter`)
  for as long as it uses it, so a replaced or removed upstream refuses new
  requests at once and closes its connection when the last request on it
  ends, or after three minutes, which covers the longest approval wait and
  upstream timeout; a request that loaded the set just before the swap
  finds the successor instead. Under four clients calling a kept upstream
  and one that comes and goes while 60 configs are applied, no call to the
  kept upstream fails and a call to the other is answered or refused as an
  unknown tool, never anything else (`TestApplyUnderLoad`), and a call held
  in flight on a removed upstream completes (`TestApplyKeepsCallsInFlight`).
- the policy, through `policy.Store.Poll`, the unforced read one tick of
  the store's own watch makes: a version the store has already applied or
  rejected is not reported twice, so the store's `policy_poll` and the
  configuration watcher can both look at the file. A broken policy is
  refused by the watcher, and the store rejects it too, with its log line,
  metric and `policy_rejected` audit record.
- `log_level`, as serve does.

The approval settings of the agents config, the listeners,
`admin_token`, the policy path, `audit_log`, `audit_key`, `state_dir`,
`data_dir`, `replication_keys`, `allowed_origins`, `policy_poll`, TLS and drain are logged as applying on
restart. SIGHUP polls the files first, then reloads the policy as it always
has. Under eight clients calling a tool as an agent that every version
keeps, while agents are added and removed, signing keys rotate, the policy
changes, and the agents config, the policy and the file are rewritten in
place or broken, no call fails (about 5,000 audited calls in the test), and
an agent, key or policy change applies about a second after it is written.

## One log handler (internal/platform/logging)

Every subcommand logs JSON lines through log/slog. `internal/platform/logging`
(week 2, #78) is the one handler they move to. It wraps slog's JSON handler
and adds three attributes at the top level of every record, outside any
group the logger opened:

- `subcommand`: set once when the handler is built (`serve`, `gateway`, `mcp`).
- `correlation_id`: taken from the request context. `Middleware` sets it to
  the trace ID of the request's W3C `traceparent` when that header is valid,
  or to a new random trace ID when it isn't. The same value goes into the
  audit envelope's `correlation_id`, and `Traceparent(id)` carries it to an
  upstream with a fresh parent ID. So a log line, its audit record and the
  upstream call share one ID.
- `tenant`: taken from the context, or the handler's default. The default
  tenant adds nothing.

serve, gateway and mcp log through it (week 2, #78). Each request wrapper
calls `logging.Correlate` before anything else, so the request line, every
line logged with the request's context and the audit record share the ID.
`authz mcp` sends it to its upstreams with `logging.Propagate`, which sets a
`traceparent` with the same trace ID and a new parent ID on every MCP request
made under the call's context. The gateway returns one on an allowed
forward-auth answer when the proxy sent one, for the proxy to copy upstream
(docs/proxies.md, "Correlation IDs and `traceparent`"); without one its
answers stay as wicket's golden transcripts recorded them. None of the three
sets `subcommand` yet: serve's golden replay compares its start and stop
lines byte for byte. `TestMainCorrelationAcrossSubcommands` runs the three as
the binary does, with and without a `traceparent`, and requires the same ID
on the request line, in the audit record and, for mcp, on the upstream's
`traceparent`.

### Trace context and stage spans

`internal/platform/trace` (week 8, #96) turns the correlation ID into W3C
Trace Context. Every listener of `internal/platform/httpserver` runs its
handler under `trace.Middleware`, which reads the request's `traceparent`
and `tracestate` and starts a server span: a child of the caller's span, or
the root of a new trace. Its trace ID is the correlation ID, so the request
wrappers' `logging.Correlate` keeps it, and the logs and audit records of a
request carry the trace they belong to.

- `traceparent` follows `logging.ParseTraceparent`: version 00 exactly, a
  later version by its version 00 prefix (keeping only the sampled flag),
  never `ff`, uppercase hex or zero IDs.
- `tracestate` is checked member by member (keys, multi-tenant keys,
  values, at most 32 members, no repeated key) and passed on in normal
  form; a list longer than 512 bytes loses its members over 128 bytes, then
  members from the right. A malformed `tracestate` is dropped and the
  `traceparent` kept. `FuzzTracestate` checks that the normal form is a
  fixed point.
- Outbound requests carry the trace with the current span as the parent:
  `trace.Inject` in the MCP client and its list-changed stream, and on the
  forward-auth answer for the proxy to copy upstream; `trace.Transport`
  wraps the HTTP clients of MCP upstreams, issuer JWKS fetches, approval
  webhooks and the OIDC back channel, and opens a client span per request
  when the trace is recorded.
- Stage spans: `authn.forward_auth` with `authn.session` and `authn.decide`
  under it; `authz.check`, `authz.check_bulk`, `authz.lookup_resources`,
  `authz.lookup_subjects`, `authz.write` and `authz.delete` in
  `engine.Local`; `mcp.call_tool` with `mcp.list_tools`, `mcp.policy` (and
  the checks it makes), `mcp.approval` and `mcp.upstream` (and its client
  span) under it. Attributes are the bounded facts of each stage: rule,
  decision, outcome, permission, revision, counts.

A `Tracer` records a trace when it has an exporter and the trace is
sampled: by the caller's sampled flag, or, for a trace this process starts,
when the trace ID's last 56 bits fall under the sample ratio, so every
process with the same ratio decides alike. A trace that is not recorded is
still propagated, with the caller's decision in its flags. Under such a
trace `trace.Start` returns a nil span without allocating, so a stage costs
one context lookup. Measured with `go test -bench . ./internal/platform/trace` on a
4-vCPU Linux machine with go1.27.4:

| | ns/op | B/op | allocs/op |
|---|---|---|---|
| `trace.Start`, no span in the context | 3.1 | 0 | 0 |
| `trace.Start`, trace not recorded | 7.8 | 0 | 0 |
| `trace.Start`, recorded | 240 | 272 | 3 |
| `Middleware`, caller's trace, not recorded | 376 | 640 | 6 |
| `Middleware`, recorded | 567 | 808 | 9 |
| `Inject` | 79 | 80 | 2 |

The gated benchmarks call the engine and handlers without a server span,
and are unchanged: `BenchmarkInProcessCheck/engine` keeps 16 allocations,
`BenchmarkForwardAuth` 70, and `BenchmarkToolCall` goes from 1,061 to 1,060
because the MCP client's `traceparent` no longer canonicalises its header
name. In the binary the middleware takes over what each request wrapper
did with `logging.Correlate`, at three more allocations per request.

### OTLP export

`internal/platform/telemetry` (week 8, #96) sends spans and metrics to an
OpenTelemetry collector over OTLP/HTTP with the JSON encoding, written with
the standard library: trace and span IDs as hex, 64-bit integers as decimal
strings, doubles JSON cannot hold as `"NaN"` and `"Infinity"`. It is off
until an endpoint is set, and is configured with the SDK's own variables,
so a deployment that already sets them needs nothing new:

```console
$ OTEL_EXPORTER_OTLP_ENDPOINT=http://collector:4318 \
  OTEL_SERVICE_NAME=authz-edge \
  OTEL_TRACES_SAMPLER=parentbased_traceidratio OTEL_TRACES_SAMPLER_ARG=0.1 \
  authz run -parts serve,gateway,mcp
```

`OTEL_EXPORTER_OTLP_{TRACES,METRICS}_ENDPOINT`, `_HEADERS`, `_TIMEOUT` and
`_COMPRESSION` (gzip), `OTEL_RESOURCE_ATTRIBUTES`,
`OTEL_{TRACES,METRICS}_EXPORTER=none`, `OTEL_METRIC_EXPORT_INTERVAL`,
`OTEL_BSP_*` and `OTEL_SDK_DISABLED` work as the SDKs read them. Only the
parent-based samplers are accepted, because a caller's sampled flag is
always honoured, and only `http/json` as the protocol; any other value, or a
malformed one, stops the process at start with the variable named rather
than leaving telemetry quietly off. Under `authz run` the process has one
exporter, so one metrics export carries every part's families; a subcommand
running alone starts its own.

- **Spans**: `ExportSpan` is a non-blocking send on a queue of 2,048
  (`OTEL_BSP_MAX_QUEUE_SIZE`). One worker sends batches of 512 spans, or
  what is queued every 5 s. A span that finds the queue full is dropped and
  counted; the request that ended it never waits for the collector.
- **Metrics**: every 60 s the worker reads `metrics.Registry.Snapshot` (the
  typed view of what `/metrics` renders, byte for byte the same values) and
  sends counters as monotonic cumulative sums, gauges as gauges and
  histograms as cumulative explicit-bucket histograms, at most 2,000 data
  points per request.
- **Failures**: 429, 502, 503, 504 and network errors are retried with a
  doubling, jittered backoff from 0.5 s to 8 s, or after the collector's
  `Retry-After` (at most 30 s), five attempts in all; any other answer drops
  the batch. Redirects are not followed. A partial success's rejected count
  is honoured. The first failure and the recovery are logged once each.
- **Counters**, on the registry it exports:
  `authz_telemetry_spans_exported_total`,
  `authz_telemetry_spans_dropped_total{reason}` (queue_full, export_failed,
  rejected, shutdown), `authz_telemetry_metric_points_exported_total`,
  `authz_telemetry_metric_points_dropped_total{reason}`,
  `authz_telemetry_exports_total{signal,result}`,
  `authz_telemetry_export_retries_total{signal}` and the gauge
  `authz_telemetry_spans_queued`.
- **Shutdown**: after the listeners drain, the exporter sends what is
  queued and the metrics one last time, for at most 5 s.

Measured with `go test -bench . ./internal/platform/telemetry` on the same
machine: a span handed to the exporter costs 33 ns and no allocation, one
dropped on a full queue 17 ns, and encoding a batch of 512 spans with four
attributes each 222 µs (434 ns and 427 bytes a span, 2 allocations a batch).

**Across processes.** `TestMainMCPObservabilityAcrossReplicas`
(`cmd/authz/observability_e2e_test.go`) checks the whole path through the
binary: an edge `authz mcp serve`, configured by a platform file, whose
upstream is a second replica, whose upstream is an MCP server, both
exporting to one receiver under their own `OTEL_SERVICE_NAME`. One call with
the caller's `traceparent` arrives as exactly one chain in one trace: the
edge's server span under the caller's parent, `mcp.call_tool`,
`mcp.upstream` and its client span; the team replica's server span under
that client span, its own call, upstream stage and client span; and the MCP
server receives a `traceparent` naming that last client span. Both
replicas' `tool_call` audit records carry the trace ID. The same run trips
the team replica's breaker on a failing server (two 502 `-31007`, then 503
`-31013` without the server being called, `/readyz` still `ready` with the
breaker open, the state gauge at 2), lets the probe close it once the
server is back (one transition each to open, half-open and closed), and
adds an upstream with its policy rule to the edge on SIGHUP while three
agents keep calling through both replicas: no call fails, the reload logs
the upstream added, and the edge logged `listening` once.

A key that the logger or the record already sets at the top level is not
added again. If the handler has none of these values, it writes exactly the
bytes slog's JSON handler writes. Moving a subcommand to it therefore changes
no log line until the subcommand asks for one of the attributes.

The level is an `slog.Leveler`, normally an `*slog.LevelVar`. It can be
changed while the process runs in three ways:

- `SetLevel` changes it directly.
- `ReloadLevel` re-reads it each time a channel fires, such as on SIGHUP or a
  config reload.
- `LevelHandler` serves GET and PUT `{"level":"debug"}` for an admin API.

Each change is logged at the higher of the old and new levels, so it shows
whichever way the level moved.

Secrets are redacted before encoding, at any depth:

- a value of type `logging.Secret`, which `fmt` and `encoding/json` also print
  as `[REDACTED]`;
- an attribute whose key names a secret. The key is matched after
  lowercasing it and turning `-` into `_`. It matches `password`, `token`,
  `authorization`, `cookie`, `client_secret`, the OAuth token names, and any
  key ending in `_token`, `_secret`, `_password` or `_api_key`. The list can
  be extended per handler, and empty values are kept;
- a struct field tagged `log:"secret"`. A struct holding one is written as a
  group named the way encoding/json names its fields, with that field
  redacted. A slice or map of such structs is redacted whole. Types that
  render themselves (`error`, `json.Marshaler`) are left to their author.

On the request line every subcommand writes (five attributes), slog's JSON
handler takes about 1.1 µs and no allocations on a 4-core 2.1 GHz Xeon. This
handler takes about 1.7 µs and no allocations with a subcommand and no
context values. With a correlation ID and tenant it takes about 2.5 µs and
2 allocations, because the record is rebuilt and never appended to. A
disabled level costs 22 ns.

### Secret scan

Redaction only covers the values someone thought to mark. The secret scan
(week 2, #78) checks the output instead: `logging.Scanner` looks for the
shapes credentials take, and every test suite runs under it.

The rules, each named in a finding:

- `jwt`: a compact JWS or JWE whose header decodes to JSON with `alg` or `enc`.
- `private_key`: a PEM private key block.
- `jwk_private`: a JWK's private members (`d`, `p`, `q`, ..., `k`) next to a `kty`.
- `auth_header`: `Bearer` credentials that look like a token (16 bytes or
  more with a digit, or 24 or more, so SAML's "bearer confirmation" is not
  one), and `Basic` credentials that decode to `user:password`.
- `credential_param`: `password=`, `client_secret=`, `access_token=` and the
  other credential names in a query string, form body or logfmt line.
- `credential_field`: a JSON string member whose key the handler would
  redact (the same key rules), unless its value is empty or `[REDACTED]`.
- `url_password`: `scheme://user:password@host`.
- `provider_key`: well-known provider key formats (GitHub, Slack, Stripe,
  Google and model provider keys).
- `known`: a value the test registered (`Known`), raw or base64, base64url,
  hex, URL- or JSON-escaped.

A finding reports the line, the rule and the first four bytes of a value of
12 bytes or more with its length; a registered value is shown by its length
only. A report never carries the secret. Scanning a 230-byte request line
takes about 2 µs: each rule first checks for a substring it needs, and the
two broadest (parameters and JSON members) are hand-written scanners, not
regular expressions.

The scan sees output in three ways:

- **A process tap.** The handler writes through a writer that hands every
  record, after redaction, to the functions registered with `logging.Watch`.
  `internal/platform/audit` hands over every record it appends, under its
  lock, so in chain order. With nothing registered this costs one atomic load
  (about 2 ns, no allocations); no server registers anything.
- **`logtest.Check(t)`**, the test hook. It watches the tap while the test
  runs. `Writer` wraps a logger's writer that does not go through the
  handler, `File` scans an audit file when the test ends, and `Known` adds
  the test's own client secrets, cookie keys and API keys. Any finding fails
  the test. The audit tests of the gateway, the authorization API and both
  subcommands use it.
- **The CI step "Secret scan"** runs every suite again built with
  `-tags secretscan`. In that build, `logging` registers a watcher at start
  that prints each finding to stderr as a `SECRET-SCAN:` line.
  `scripts/secret-scan.go` reads `go test -json` and fails the test that
  printed one, and it also scans all test output itself (`t.Log`, and
  whatever the code under test writes to stdout and stderr). Findings that
  are the point of a test are listed in `scripts/secretscan-allow.txt` as
  package, test and rule; an entry that matches nothing fails the step. The
  only entries are logtest's own tests, which leak on purpose.

Today the tap covers what goes through the platform handler and the audit
log. serve, gateway and mcp still log through their own slog handlers; once
they move to the platform handler, their log lines come under the CI scan
without any change to their tests.

## One metrics registry (internal/platform/metrics)

grantd, wicket and toolgate each carried a copy of the same small registry
(`internal/metrics`, `internal/authn/metrics`, `internal/agents/metrics`, all
byte-identical). In week 2 (#77) they became `internal/platform/metrics`, and
`authz serve`, `authz gateway`, `authz mcp` and `authz mcpfake` all use it.

**The exposition is unchanged.** Counters come first, then gauges, then
histograms, each in series order, with one `# HELP` and `# TYPE` per family.
`testdata/tracks.golden` registers every family the three tracks use, with
their label sets and help texts, and was recorded with the old package before
it was removed; the new registry writes the same bytes. A second test scans
the tracks' sources for every `Counter`, `Histogram`, `Gauge` and `count`
call and checks the golden file holds exactly those names, so a metric added
to a track without updating the golden file fails the build. The serve golden
transcript's `# TYPE` lines and the old `TestExposition` pass unchanged.

What the registry adds:

- **Settable gauges** (`GaugeSeries`, with labels) next to the scrape-time
  function gauges, and **histograms with their own buckets**
  (`HistogramBuckets`). Every series of a family shares one bucket layout.
- **Series caps.** Each family may hold `DefaultLimit` (2,000) label sets,
  or what `Limit` or `LimitFamily` sets. A label set past the cap is folded
  into the family's `{overflow="true"}` series, so counts are kept, and
  `authz_metrics_overflow_total{metric="NAME"}` counts the folded lookups.
  That family appears only once something has overflowed. Label values that
  come from outside, such as an upstream's tool names, can no longer grow
  memory without bound.
- **Checks at registration.** A family registered under two types, an
  invalid metric or label name, a malformed label set, a repeated label, `le`
  on a histogram or two bucket layouts for one family panic when the series is
  created. These are programming errors and tests hit them. `Labels(k, v,
  ...)` escapes values the way the exposition format requires (`\\`, `\"`,
  `\n`, invalid UTF-8 replaced); toolgate's upstream, tool, outcome, event,
  server and route labels are built with it. For printable values it gives
  the same text as the `%q` it replaced.
- **No lock held during gauge functions.** `Write` snapshots the series
  under a read lock, releases it and then calls the gauge functions, so a
  function may read or create other metrics.

Lookups take a read lock, and only a new series takes the write lock. On a
4-core 2.1 GHz Xeon, under `RunParallel`, finding and incrementing a counter
by name and labels takes about 124 ns (the old registry took about 180 ns,
behind one mutex), and a histogram observation takes about 110 ns either way.
Writing 530 series takes about 0.39 ms, the same as before within noise.

Three old test files merging into one is something git's rename detection
can't express, so `scripts/testbody-merge.txt` pairs each of them with
`internal/platform/metrics/metrics_test.go`. The test-body check compares
each one with it in full. The suite-count steps map both old package paths
to the new one.

### Stage timing and the metric name golden file

Spans exist only for sampled traces, so they cannot say how long checks
take across all traffic. Each stage that has a span is also timed into one
histogram family, for every request whether its trace is recorded or not
(week 8, #96):

```
authz_stage_duration_seconds{stage="mcp.policy",outcome="ok"}
```

- **Stages.** `authn.forward_auth`, `authn.session` and `authn.decide` (the
  gateway's forward-auth); `authz.check`, `authz.check_bulk`,
  `authz.lookup_resources`, `authz.lookup_subjects`, `authz.write` and
  `authz.delete` (the engine); `mcp.call_tool`, `mcp.policy`, `mcp.approval`,
  `mcp.upstream` and `mcp.list_tools` (the MCP gateway). A stage has the
  name of its span. Three MCP stages have no span of their own, because
  they exist to break a tool call's added latency down (#105):
  `mcp.authenticate` (every MCP request's credential and agent rate limit,
  before the call), and `mcp.audit_started` and `mcp.audit_result`, the
  call's two audit records, each written and fsynced while the call waits
  (with `audit_result_sync` set to `after_answer`, `mcp.audit_result` is the
  write alone; see "When the result record is fsynced").
- **Outcome** is `ok`, or `error` when the stage could not do its work: a
  relationship check the engine could not answer (`authn.decide`,
  `mcp.policy`), an upstream that failed (`mcp.upstream`, `mcp.list_tools`),
  a tool call that ended in a 5xx answer (`mcp.call_tool`), a failed
  approval store (`mcp.approval`), an audit record the log could not take
  (`mcp.audit_started`, `mcp.audit_result`), or an engine operation that
  returned an error. A refused credential is an answer, so
  `mcp.authenticate` is always `ok`. A denial or a call waiting for approval is `ok`.
- **Buckets** run from 10 µs, an in-process check, to 30 s, an upstream call
  or a wait for approval: 20 bounds.
- **Bounded labels.** `Registry.Stage(name)` takes a name of the form
  `part.stage` and panics on anything else; each component calls it once,
  with a string literal, when it is built, and observes through the
  returned `*Stage`. No stage name can come from a request. The family is
  capped at `StageLimit` (64) series, two per stage, past which stages fold
  into the overflow series like any family's. `TestMetricNames` fails if a
  stage is named with an expression.
- **Cost.** A stage is two monotonic clock readings and one atomic
  histogram observation: 91 ns and no allocation (`BenchmarkStage`, 4 vCPU,
  go1.27.5); a component built without stage timing holds a nil `*Stage`
  and spends 1.6 ns. `TestStageNoAllocs` holds the zero. The gated
  forward-auth, check and tool call benchmarks keep their allocation
  counts.
- **A standalone `authz serve` keeps grantd's exposition.** The serve golden
  transcript holds `/metrics`' `# TYPE` lines byte for byte, so the engine
  times its stages only with `engine.Options.StageTiming`, which the binary
  sets under `authz run`, where the gateway's and mcp's in-process checks
  are stages of their requests. Checks over the HTTP API keep
  `grantd_check_duration_seconds` and `grantd_http_request_duration_seconds`.

`testdata/names.golden` lists every metric family the platform registers,
with its type and label names, and every stage. `TestMetricNames` builds it
from `registerTracks` and `registerPlatform` and scans every source file of
`internal/` and `cmd/` (constant prefixes resolved within a file): a name, a
label name or a stage the sources use and the golden file lacks fails, and
so does a family in the golden file nothing registers any more. A new metric
is one `-update` and a reviewed diff.

**Dashboards and alert rules** ship as files under `deploy/monitoring`: three
Grafana dashboards (sign-in and forward-auth, checks, MCP gateway) and
Prometheus alerting rules in four groups. `TestMonitoring` reads every query
and rule and holds it to `names.golden`: each metric it reads exists (a
histogram only through `_bucket`, `_count` or `_sum`), each label it
matches, groups by or names in a legend or annotation exists on those
metrics, and each stage it selects is a stage, by name or by a pattern that
matches one. Renaming a metric or a stage without the dashboards fails the
build.

## One rate limiter (internal/platform/ratelimit)

The gateway's per-agent and per-tool buckets, the sign-on gateway's
per-client login limit and `authz serve`'s per-key limit are one GCRA
limiter (week 2, #78). Each key stores only its theoretical arrival time
(TAT) as an int64 of nanoseconds; with interval T = 1/rate and tolerance
τ = T·(burst−1), a take at t is admitted when max(TAT, t) − t ≤ τ and moves
TAT on by T. That is an exact token bucket with no floating-point refill.
`TakeN` takes several tokens at once or none.

- Keys come from `ratelimit.Key(dims...)`, which writes each dimension as its
  length, a colon and its bytes. ("agent", "a", "tool") can never meet
  ("agent", "a\x00tool"), as the gateway's old NUL-joined keys could have.
- Time is measured from the limiter's creation, on Go's monotonic clock, so a
  wall-clock step neither drains nor refills a bucket. An injected clock is
  clamped to the latest time seen: wicket's limiter guarded against a step
  back draining a bucket, toolgate's against one minting tokens, and both
  tests pass against the one limiter.
- Memory is bounded by `MaxKeys` (100,000 by default). A key whose TAT has
  passed is a full bucket and is dropped by a sweep, which runs whenever the
  table has doubled since the last one and on `Sweep`. When the table is
  still full of live keys, the half with the earliest TAT, the ones closest
  to full, is forgotten; a forgotten key starts again full, so those keys
  lose the least. `Evicted` counts them.
- `Set` and `Tokens` restore and read a bucket as tokens at a time, for
  handing state over.

toolgate's limiter tests run unchanged against it. wicket's three limiter
tests read the old bucket map directly; ten lines now read the limiter
through `Len`, `Set` and `Tokens` instead, with the same assertions, listed in
scripts/testbody-allow.txt. A take on a held key costs about 95 ns with no
allocations on a 4-core 2.1 GHz Xeon (190 ns across 4 goroutines on one
mutex), and inserting new keys into a full table, sweeps and evictions
included, about 470 ns.

## One expression language (internal/platform/cel)

Relationship caveats (authz week 4, #83) and tool policy conditions
(agents week 5, #87) are written in one subset of CEL, parsed and checked by
internal/platform/cel, so there is one grammar, one type checker, one set of
limits and one set of fuzz targets. The package doc lists the subset:
int, uint, double, string, bool and null literals; the CEL operators with
CEL's precedence; lists, maps, `has` and the comprehension macros; string
functions with RE2 patterns; conversions; timestamps and durations with time
zones; and IP addresses and ranges, with SpiceDB's `in_cidr`. Bytes,
messages and namespaces are left out.

A `cel.Env` declares variables by name and type (`cel.ParseType` reads
`list<string>`, `map<int>` and the rest as schemas write them). Compiling
an expression gives a `Checked`: the AST, the type of every node, the
overload IDs every call can resolve to (one, unless an argument is `dyn`),
the declared variables it uses (what a conditional result reports as
missing), and string-literal arguments already parsed, so a bad pattern,
time, duration, zone or address is an error when the schema or policy is
loaded rather than when a check runs. Equality and ordering work across
int, uint and double by value, as in current CEL; list and map literals of
mixed types are `list<dyn>` and `map<dyn, ...>`. Time zones are IANA names
or fixed offsets; the machine's local zone is refused, so an expression
means the same on every node.

The lexer streams tokens to a recursive-descent parser with two tokens of
lookahead. Every node counts against `Limits` (by default 16 KiB of source,
depth 100 and 4096 nodes), and parser recursion against the depth limit, so
an expression from a file cannot exhaust the stack or memory. Chains of
`&&` and `||` are built balanced: both are commutative in CEL, and a
thousand-term chain is eleven deep instead of a thousand. A minus before a
number literal folds into it, so `-9223372036854775808` is the smallest int.
Errors carry line and column; the checker reports up to ten at once.

`AST.String` renders an expression with every operator in parentheses, as
source that parses back to the same tree. The fuzz targets `FuzzParse`,
`FuzzCheck` and `FuzzParseType` check that round trip and that a rendering
checks to the same type. Parsing the caveat in `bench_test.go` (five
conditions, an address range and a zone) takes about 10 µs and compiling it
about 17 µs on a 4-core 2.3 GHz Xeon; both happen once per schema write or
policy load, not per check.

`Checked.Program` turns a checked expression into something to evaluate:
identifiers are resolved to variable slots or comprehension locals and
literal patterns, times, zones and addresses are taken already parsed, so
`Program.Eval` walks the tree with no lookups by name. Values are plain Go
values (int64, string, time.Time, netip.Addr, `[]any` and an ordered map),
and Eval converts what a caller passes, including what encoding/json
decodes a stored caveat context into: a whole float64 for an int, RFC 3339
strings for timestamps, "90s" for durations, address strings. Calls whose
operands were dyn when checked are resolved on the operands' types when
they run, and anything the overload table does not define is a runtime
error, never a coercion.

Evaluation has three outcomes: a value, a runtime error with its position,
or unknown with the names of the missing variables it depends on. That is
what a conditional check result reports (SpiceDB's partial caveat
evaluation, OpenFGA's missing context). `&&`, `||`, `all` and `exists`
are decided by any decisive operand, even when others are unknown or
failing, so the order operands are written in does not matter; elsewhere
an unknown operand wins over an error, because the caller's next step is
to supply the missing parameters, and the error, if it still matters,
surfaces then. FuzzEval checks the property this gives: a value computed
with some variables missing is the value with all of them present.

Every Program has a cost limit, 100,000 units by default: one per node
evaluated, plus one per element or 16 bytes an operation goes through
(membership, equality, concatenation, string search, RE2 matching scaled
by the pattern's length, conversions from strings). A comprehension pays
for its body once per element, so nested comprehensions over large
context lists are stopped rather than run for seconds; the limit error is
never absorbed by `||`. Evaluating the benchmark caveat with its context
in JSON types takes about 1.3 µs and 12 allocations on a 4-core 2.1 GHz
Xeon (parsing it takes 6 µs and compiling it 11 µs there); with the
request half of the context missing it costs about the same, and the
result names the three missing parameters. FuzzEvalContext feeds arbitrary JSON
contexts to Eval.

### Caveats in schemas

A schema declares caveats with SpiceDB's syntax, and a relation's subject
type names one with `with`:

```
caveat ip_allowed(allowed cidr, client_ip ipaddress) {
  allowed.containsIP(client_ip)
}

definition document {
  relation viewer: user | user with ip_allowed | group#member with ip_allowed
}
```

Parameter types are the ones `cel.ParseType` reads (`any` is `dyn`). The
body is compiled when the schema is parsed, against the parameters and
required to be a bool, so a typo, a wrong type, a bad literal range or an
expression over the CEL limits refuses the schema with a line and column in
the schema itself. The schema lexer produces tokens on demand, which lets
the parser hand everything between the caveat's braces to CEL: a small
scanner skips CEL strings (quoted, triple-quoted, raw), comments and map
literals to find the closing brace, and anything it gets wrong would leave
an invalid expression, which CEL then refuses. Caveats and definitions
share one namespace and may come in any order; a schema holds up to 256
caveats of up to 32 parameters.

A subject type with a caveat allows only relationships that carry that
caveat, as in SpiceDB: `user | user with ip_allowed` takes both, `user with
ip_allowed` alone takes no plain relationship. `Relation.Allows` keeps its
meaning (no caveat) and `AllowsCaveat` names one. `Caveat.ValidateContext`
checks a context against the parameters with the evaluator's own
conversion (`cel.Type.Accepts`), so what a store accepts is exactly what a
check can evaluate; parameters it leaves out are allowed and come back as
missing.

The canonical form prints caveats before definitions and keeps a caveat's
expression as written, comments included, trimmed of surrounding
whitespace, so a stored schema reads like its source and parsing the
canonical form gives it back byte for byte. A schema diff compares caveats
by parameters and parsed expression, so spacing and comments are not
changes; a changed caveat counts as a change to every relation that lists
it, and the permissions that read those relations are reported as
affected.

### Caveats on relationships and in checks

A touch or create can carry a caveat the schema declares and a context to
store with it (`store.Update.Caveat`). The relation must list the subject
type with that caveat, and `ValidateContext` must accept the context, so a
store never holds a caveat a check cannot evaluate. A context is at most 4
KiB of JSON. The store encodes it and decodes it again with numbers as
`json.Number`, the form a recovered log holds, so a context reads back the
same before and after a restart and an integer too large for a float64
keeps every digit. Encoding that form gives canonical JSON (sorted keys,
numbers as written), which is the caveat's identity: touching with the
same caveat and context is no change, and touching with another, or none,
opens a new version, so older snapshots keep the caveat they saw. Write
records and watch changes carry the caveat on the touch; a checkpoint
lists caveated relationships, with their expiry if any, under `caveated`,
so a log without caveats is byte for byte what it was. A schema change
that would leave a stored caveat unlisted, undeclared or with a context
its new parameters refuse is refused, and a dry run lists those
relationships.

A check answers allowed, denied or conditional
(`Engine.CheckResult`). Each caveated relationship the walk reaches
evaluates its caveat with the stored context over the check's context
(stored values win, as in SpiceDB), with CEL's three-valued result: a
caveat that depends on a parameter neither supplies is conditional, with
the parameter's name. The answers combine as Kleene logic: `+` and a
relation's subjects are allowed if any branch is and conditional if any is
and none is allowed; `&` is denied if either side is; `a - b` is `a` and
not `b`, so an exclusion whose right side is conditional is conditional
too, never allowed. A caveated userset is the caveat and the membership; a
caveated arrow is the caveat and the computed relation. The missing names
are the sorted union over the branches that left the answer open. A caveat
is evaluated only where it can matter: a relationship whose subject does
not match, and the right side of a decided `+`, are skipped as before. A
relationship whose caveat the current schema no longer lets its relation
hold, which only an old snapshot can show, grants nothing. `Check` and
`Explain` keep their boolean answer, with a conditional answer false, and
`LookupResources` lists only definite answers.

The caveats of one check share a cost budget of 1,000,000 CEL units on top
of each caveat's own limit, so a graph of many caveated relationships
cannot pin a CPU; past it the check fails as too much work. A check's
context is at most 16 KiB of JSON. A caveat that fails at check time (a
context value of the wrong type, a missing map key) fails the check with
`ErrCaveat` rather than counting as a denial. `Stats` count the caveats
evaluated and their cost. An explanation marks a conditional node with
`conditional` and its `missing` names, names the caveat on each caveated
subject node, and marks the branches of a conditional answer with the
`conditional` role.

Only results that depended on a caveat depend on the check's context, and
only they carry it in their cache key. The walk counts caveat evaluations
and reuses of results that depended on one; a node whose evaluation added
none took a path no context can change, and is cached under
`revision | object#relation | subject` as before, shared by checks with
any context. The others are cached under that key and a 128-bit SHA-256
prefix of the canonical context (no context is a context of its own). A
lookup tries the context-free key first, and the keyed one only when the
schema declares caveats, so a schema without caveats does exactly the
lookups it did. The per-check memo packs each result in a byte, with the
missing names of conditional ones on the side.

Measured on a 4-core 2.1 GHz Xeon, a check through a caveated group
membership and a caveated direct relationship takes about 6.8 µs
uncached with both caveats evaluated, 3.3 µs when the answer is
conditional, and 4.5 µs with the context-free part cached. Checks without
caveats run as before (a cached check about 450 ns, 344 B, 5 allocations);
an uncached one allocates 8% more, the caveat pointer on each relationship
read.

### Caveats and expiry through the engine and the HTTP API

`engine.CheckRequest` and each `engine.CheckItem` carry a `Context`, and
`CheckResult` and `ItemResult` carry the `Permissionship` and the `Missing`
names next to `Allowed`, which stays true only for an allowed answer, so
in-process callers that read `Allowed` (the gateway, the MCP proxy) treat
a conditional answer as a denial. Writes already take `store.Update`, so
`ExpiresAt` and `Caveat` reach the store unchanged. The test fake
(`enginetest.Fake`) stores neither: it refuses writes that set them, and
validates check contexts as the real engine does (`check.ValidateContext`),
so the Engine contract checks both refuse an oversized context.

Over HTTP a check or bulk item takes `"context": {...}`, decoded with
numbers as `json.Number` so an integer keeps every digit on its way to the
caveat. A decided answer is `{"allowed": true|false, ...}` as before; a
conditional one adds `"conditional": true, "missing": [...]`, so clients
that read only `allowed` keep failing closed and grantd's recorded
transcripts are unchanged. A caveat that fails at check time is a 400
`invalid_argument` (in a bulk check, that item's `error`). A write update takes
`expires_at` (RFC 3339) and `"caveat": {"name": ..., "context": {...}}`;
watch reports both on the touch that set them. With check auditing, a
conditional answer is an `authz.check_decided` deny with `conditional` and
`missing` in its payload. `grantd_check_caveats_total` counts caveat
evaluations; it is registered at the first one, so a server without
caveats exposes exactly grantd's metrics.

### Caveats in lookups, expand and read

Subject lookups, resource lookups, Expand and reads all see caveated and
expiring relationships (week 4, #83).

**LookupSubjects** takes a caveat context and gives every subject the
answer CheckResult would. Its sets of subjects became sets of answers: one
answer (allowed, denied or conditional, with its missing names) for every
ID the set does not list, the wildcard's, and one for each ID it lists.
The definite sets of before are the special case "the listed IDs are
allowed" or "every ID but the listed ones is allowed", and they keep their
old representation and algorithms, a zero-size map value per ID; only a
set with a conditional answer is combined answer by answer, with the
Kleene `or`, `and` and `and not` that checks use. A caveated relationship
contributes its subjects scaled by its caveat's answer: everything, nothing,
or everything made conditional on the parameters it lacks. Each caveat is
evaluated once per walk, however many rounds a cycle's fixpoint takes, and
the caveats share the per-check cost budget. A found subject carries
`Conditional` and `Missing`; a conditional wildcard is listed with every
ID whose answer differs from it in `Excluded`, and those that may still
hold the permission are listed after it with their own answers. Over HTTP
a subject is `{"subject": ..., "conditional": true, "missing": [...]}`.

**LookupResources** takes a context too and returns the conditional objects
apart, in `Conditional` (over HTTP `"conditional": [{"id", "missing"}]`,
absent when empty), so callers that read the IDs keep failing closed. A
page's limit counts both kinds. The context is validated and hashed once
per page instead of once per candidate.

**Expand** does not evaluate caveats. A node reached through a caveated
relationship, the subject leaf or with `recursive` the userset or arrow
target, names the caveat and its stored context (over HTTP
`"caveat": {"name", "context"}`). A relationship whose caveat the current
schema no longer allows on its relation (only at a snapshot older than a
schema change) is left out, as checks leave it out.

**ReadRelationships** reads `store.ReadStored`. `engine.ReadResult` gains
`Caveats` and `ExpiresAt`, each parallel to `Relationships` and nil when
no relationship on the page has one. Over HTTP `relationships` stays a
list of strings; `caveats` and `expires_at` map each relationship string
that has one to its caveat or expiry, and are absent otherwise, so a
store without caveats or expiry answers byte for byte as grantd did.

A schema that declares no caveats reads through `ReadDirect` as before, so
those lookups do not pay for the caveat pointers. Measured on a 4-core
2.1 GHz Xeon, `BenchmarkLookupSubjectsDeepFolders` at depth 40 takes about
1.43 ms and 1.07 MB against 1.25 ms and 1.00 MB before (allocations 817
against 821), the larger set values; a 200-member group behind a caveated
userset, half its members caveated, takes about 290 µs.

On a cycle that carries a caveat, a subject lookup can name more missing
parameters than CheckResult for the same subject: the fixpoint goes round
the cycle once more than a walk over simple paths, and adds parameters
that cannot change the answer. The permissionship is the same (#257).

### How caveats and expiry are tested

Three layers check caveats and expiry beyond each package's unit tests
(week 4, #83).

**Conformance cases.** `internal/authz/check/testdata/conformance/*.txt`
are plain-text cases in the spirit of SpiceDB's validation files. Each
file has a schema and cases that write relationships (with caveats,
stored contexts and expiries), move a fake clock, mark revisions, and
assert checks, resource lookups and subject lookups at the head or at a
marked revision. Every check runs on an uncached engine and twice on a
cached one. Its answer must also come out of LookupResources and
LookupSubjects. The files cover:

- `caveats.txt`: one caveat at a time, for every parameter type (bool,
  int, uint, double, timestamp, duration, IP address and range, list and
  map); stored values over requested ones; `&&` and `||` deciding without
  a missing operand; type errors and missing map keys failing the check;
  wildcards; touching again.
- `operators.txt`: union, intersection, exclusion, usersets, arrows,
  nested groups and a caveated cycle.
- `expiry.txt`: the revision boundary to the nanosecond, time passing
  without a write, relationships written already expired, expiry moved by
  a touch, recreation after expiry, expiring memberships, arrows and bans,
  and caveats with expiries.

**Randomised graphs against a reference.**
`TestCaveatsAndExpiryMatchReference` builds 16 random timelines over a
schema with four caveats. Each timeline has eight batches of touches and
deletes. A fake clock moves 1 ns, 1 s or 10 s between batches, and
expiries land on, a nanosecond before or a nanosecond after later commit
times. At every revision, newest first and then oldest first, it compares
the following with a reference that only sees the relationships live at
that revision's commit time, under four request contexts:

- CheckResult for every group, folder and document permission and every
  user (one of them named by no relationship), on a cached and an uncached
  engine;
- LookupResources;
- LookupSubjects, paged.

The reference evaluates caveats in Go, not CEL. `TestReferenceCaveatsMatchCEL`
checks it against the schema's CEL on every context used. It solves
memberships by iterating whole tables to a least fixpoint, not by the
engine's memoised depth-first walk. Permissionship must always match.
Where the random graph has no cycles, the missing names must match a
recursive Kleene evaluation exactly. Where it has cycles, every conditional
check must instead turn definite, and match the reference, once the
parameters it names are supplied. Breaking the expiry comparison, the
revision in cache keys or the context hash in cache keys each fails the
test on its first timeline.

**End to end.** `examples/caveats/demo.sh` is the README's walk-through of
both features against a running server, over HTTP only: group edit access
restricted to an office network by `ip_allowed`, and a viewer link
written with an `expires_at` three seconds out. It shows a check without
the client address coming back conditional on `client_ip`, allowed from
inside the range and denied from outside it; the same answers from both
lookups; the caveat, its stored context and the expiry in a read; and the
link still allowed at the last revision after it has run out (a snapshot
never changes with the clock), then denied from the next write on.
`TestCaveatsDemo` (internal/authz/golden) builds `authz serve`, runs the
script against it in memory and on a data directory, and compares the
output with `testdata/caveats-demo.golden`, recorded from authz since
grantd had neither feature. After the run on disk it restarts the server
on that directory and reads the caveat and stored context back from the
recovered log, with the expired link gone. The test needs bash, curl and
python3, as the script does, and runs in the CI Test step.

## Tenants and organizations (internal/platform/tenant)

A tenant is a whole deployment inside one process: its own providers,
apps, users, sessions, relationships, MCP policies and audit records. An
organization is a group of members inside a tenant (a customer of a B2B
app, a department) with rows of its own. `tenant.Scope` names one of
them, written `acme` or `acme/eng`; IDs are DNS labels (lowercase letters,
digits and inner hyphens, at most 63), so a tenant can be resolved from a
host name. Single-tenant configurations live in the tenant `default`.

`tenant.Store` keeps the registry and hands out scoped transactions over a
`storage.MVCC`. The layout is part of the on-disk format:

| Key | Value |
| --- | --- |
| `SpaceTenants` `t` tenant | the tenant as JSON: ID, display name, disabled, created |
| `SpaceTenants` `o` tenant org | the organization as JSON |
| `<space>` tenant org parts... | a track's row; a whole tenant's rows have the empty organization |

Isolation is a property of the API, not a filter applied afterwards.
`View(scope, fn)` and `Update(scope, fn)` give `fn` a `Tx` bound to one
scope, and a `Tx` only takes a key space and a tuple of strings. It puts
the space byte, then the tenant and the organization, tuple encoded, in
front of every key, so a part holding `0x00 0x01`, another tenant's ID or
an encoded prefix is escaped and stays inside the scope; it never accepts
or returns a raw key; a scan decodes only the parts after the scope and
refuses a key outside it. A store scopes only the spaces it is given, so
code that keeps its own layout in another space shares the MVCC without
meeting it, and the registry space and `SpaceMeta` cannot be given.

A transaction reads one revision with its own writes merged in (Get and
Scan both). `Update` commits the writes in one batch with conditions: the
tenant's record, and the organization's for an organization scope, are
still the versions read (so a tenant disabled or deleted meanwhile refuses
the commit), and every row read with `Get` is unchanged. A conflict runs
`fn` again on a fresh transaction, up to `Options.Retries` (8 by default).
Scans are snapshot reads and are not checked again; read-modify-write
code reads what it depends on with `Get`.

Disabling a tenant or an organization refuses new transactions on it.
`DeleteTenant` and `DeleteOrg` disable first and then delete the record
and every row under the scope in the store's spaces, read at one snapshot
and committed on condition that the record is still the disabled version.
A transaction that read the enabled record conflicts with the disable; one
that reads the disabled record never starts; so no row of the scope can
appear between the snapshot and the delete. `TestDeleteWhileWriting`
deletes tenants and organizations under concurrent writers to them and to
their neighbours and checks that nothing of the victim survives and every
neighbour keeps its rows.

`TestIsolation` runs 2,000 random writes and deletes over 20 scopes whose
IDs are prefixes of each other and organizations named like tenants, with
parts drawn from the encoding's own bytes, on a `memstore` and a
`diskstore` with 4 KiB memtables, and compares every scope's rows with a
model kept per scope; then it checks that every key in the store sits
under a registered scope and holds a value that scope wrote. On a 4-vCPU
container a View with one Get costs 1.6 us and 15 allocations, and an
Update with one Put 2.7 us, most of it decoding the tenant's record on
every transaction; the week's 10,000-tenant benchmark holds tenant routing
under 1 us.

### Reading the past and the change feed

`ViewAt(scope, rev, fn)` is a read-only `Tx` at revision `rev` instead of
the head: the scope's rows as they were after `rev`, which must be from
the MVCC's `MinRevision` to its head (otherwise the MVCC's
`ErrCompacted` or `ErrFutureRevision`). The scope must exist and be
enabled now, at the head, so disabling a tenant also refuses reads of its
past; a scope that did not exist at `rev` simply holds no rows there.
`GetRevision` and `ScanRevision` are `Get` and `Scan` that also return
the revision that last wrote each row (zero for a row the transaction
itself wrote), which a store with versioned rows needs.

`Store.Changes(scope, space, after, limit)` is the change feed of one
scope's rows in one space: the batches committed after `after`, up to the
head when it is called, that wrote at least one of them, oldest first,
each as the rows' parts after the scope with their new values or a
delete. Batches that wrote none (other scopes', other spaces', the
registry's) are passed over, so the revisions returned have gaps, and
the feed filters by the scope's key prefix, so it cannot return another
scope's rows. It stops before the first batch that would start once
`limit` rows are collected, never splitting a batch, and returns `next`,
the revision to carry on after (the head once the feed is read to the
end). `TestViewAt` makes 400 random multi-row commits over 12 look-alike
scopes, interleaved with registry changes and commits to an unscoped
space, on a `memstore` and a `diskstore`, and checks every scope's rows
and their revisions at every seventh revision against a replay of the
model; `TestChanges` reads every scope's feed in pages of 1, 2, 5 and
1,000 rows and unlimited and compares it with the model's writes.

### Rows written before tenancy

A space a track filled before it used tenant transactions holds unscoped
rows, `<space> parts...`. Those cannot be told from scoped rows by their
keys (an unscoped row's first part can be a valid tenant ID), so every
space a `tenant.Store` scopes carries a marker, `SpaceMeta` (`tenancy`,
space name). The first `tenant.New` over an MVCC finds the marker
missing and moves every row of the space into the `default` tenant,
creating that tenant when the space holds a row. From then on `New` only
reads the marker, so no row is moved twice and no row a `Tx` wrote is
ever taken for an old one. `Store.Adopted(space)` says how many rows this
`New` moved. `EnsureTenant` creates a tenant only if it is missing, the
way a single-tenant configuration makes sure of `default`.

The move goes in batches of `Options.AdoptBatch` rows (10,000 by
default), so a space as large as an authorization store's relationships
can move without one huge commit. The marker records the progress:

| Marker value | Meaning |
| --- | --- |
| `1` | the space is scoped |
| `0` last key | the move is under way; the unscoped rows after the last key moved have still to move |

Moved rows all start with the `default` tenant's prefix D, which sorts
among the unscoped keys, so rows still to move are told from moved ones
by range. The first commit moves every unscoped row under D (rows whose
first parts are `default` and the empty string: no track writes them, but
nothing rules them out); after that, every key under D is a moved row
and every key outside D after the recorded one is still to move. Each
commit moves one batch in key order, records its last key and is
conditioned on the marker it read, so a `New` that stops part way (a
crash, a failed write) leaves a consistent space that the next `New`
carries on with, and `New` calls at once share the work without moving a
row twice (`TestAdoptResumes`, `TestAdoptBatchesShared`). Before the first
commit `New` reads the whole space once and refuses, writing nothing, if
a row would exceed the key limit once prefixed. A `Store` is only
returned once its spaces are scoped. Moving 100,000 relationships on a
`memstore` takes 0.16 s on a 4-vCPU container (1.6 us a row,
`BenchmarkAdopt`).

The agents approvals and pins (#89) were the first rows moved onto
`tenant.Tx`, and the authn sessions kept in a `storage.MVCC` ("Sign-in
sessions on a storage.MVCC") followed (#91), then the authz store's
relationships and schemas ("Relationships on a storage.MVCC"), which read
past revisions through `ViewAt`, watch through `Changes` and start their
history at `ScopedSince` (#91). The user directory (week 8) is built on
`tenant.Tx` from the start.

### Resolving a request's tenant

`tenant.Resolver` finds the scope of an HTTP request once, before any
handler runs, from three sources, strongest first:

| Source | Request | Scope | Public URL |
| --- | --- | --- | --- |
| host | `acme.login.example.com` with `HostSuffix` `login.example.com`, or a host listed in `Hosts` (a tenant's own domain, which may name an organization) | `acme` | `https://acme.login.example.com` + the base path |
| path | `/t/acme/login` or `/t/acme/o/eng/login` with `PathPrefix` `/t`; the handler sees `/login` | `acme`, `acme/eng` | the base URL + `/t/acme[/o/eng]` |
| login hint | `login_hint=alice@acme.com` on a path in `LoginHintPaths`, the domain looked up in `Domains` | as mapped | the base URL |

A request none of them names belongs to `Default`, or is refused when
there is none. A weaker source never overrides a stronger one: a login
hint is read only when neither the host nor the path names a scope, and a
host and a path that name different scopes are refused
(`tenant_conflict`, 400) rather than one of them winning. A host or path
that names a scope which does not exist, or is not a valid ID, is
refused (`tenant_not_found`, 404), never served as the default tenant;
the path's tenant must be in canonical form, so `/t/%61cme` and `/t/Acme`
are refused rather than decoded. Every resolved scope is checked with
`ResolverOptions.Usable` (`Store.Usable`: the scope exists and it and its
tenant are enabled), so a disabled tenant or organization is refused
(`tenant_disabled`, 403) on its first request. `Store.Usable` opens no
transaction, and remembers each scope it found usable with the revision
it read the records at (#91): while no commit has written the registry
since, it answers from memory. It learns of registry writes by reading
the MVCC's change feed (`Changes`) from where it last stopped whenever
the head has moved, once per commit, by whichever request gets there
first (a request that finds another reading it reads the records
instead of waiting); the feed's recent batches are in memory in both
stores. Any commit to the `tenants` space, through this store or another
writer of the MVCC such as a replica applying its leader's commits,
empties the cache, and a feed compacted past where it stopped is taken as
a change, so the next check of every scope reads its records again. Only
usable scopes are remembered: names that are not registered cannot grow
it. `ResolverOptions.Check` (`Store.Check`) is the same check returning
the scope's `Slot`, which `Resolve` hands back in `Resolution.Slot`: a
place beside the remembered answer where the caller keeps two values of
its own for the scope, and where the resolver keeps the scope's public
URL and cookie name for the last host and path prefix it was reached at,
so a request to a known scope builds no strings. A slot lasts as long as
the answer: a registry change gives every scope a new, empty one. `RefusalOf` maps the
errors to these statuses and reasons; a registry that cannot be read is
`tenant_unavailable` (503).

`Resolution` carries the scope, the source, the scope's public URL (for
links, redirects, callback addresses and issuers), its slot and its cookie
name:
the default tenant keeps `CookieName`, and every other scope gets
`<CookieName>.<tenant>[.<org>]`, so scopes that share a host (path and
login hint tenants) never overwrite or read each other's cookies, and a
`__Host-` name keeps its prefix. `Resolver.Handler` serves a request with
the resolution and its scope in the context (`ResolutionFrom`,
`FromContext`) and the tenant segment taken off the path, as
`http.StripPrefix` does, keeping escaped segments (`Routed`). The context
is a `ResolvedContext`, one allocation that answers both lookups, which a
handler adding values of its own can embed, and `RoutedTo` writes the
stripped URL into memory the caller gives, such as that same context.

`TestResolve` covers each source, the precedence rules, every refusal and
the public URLs and cookies; `FuzzResolve` checks, for any host and
target, that a resolved scope is the one the host or path names, that the
handler's path is the request's less exactly the scope's segment, and
that the cookie is the scope's. `TestResolveWithCheck` resolves requests
moving between hosts and paths through a resolver with `Check`, and a
second one with another public URL sharing its slots, and finds every
resolution the same as one without; `TestCheckRemembers`,
`TestCheckSeesOtherWriters` (another store, a raw commit, a compacted
feed) and `TestCheckConcurrent` cover the cache. On a 4-vCPU container
resolving by host costs 0.31 us, by path 0.34 us and the default 0.14
us, the registry check on a `memstore` included (`BenchmarkResolve`;
0.40, 0.54 and 0.32 us before the check was remembered).

### Serving the sign-on gateway per tenant

`server.Options.Tenancy` puts a `tenant.Resolver` in front of the
gateway's public handler (#91); the admin API is not resolved. Each
request is served at a *site*: the resolved scope's public URL, its
session cookie, its seal purposes and its session store.

- **Addresses.** Login links, the forward-auth `X-Auth-Redirect`, the
  sign-out and sessions forms and their redirects, the OpenID Connect
  `redirect_uri` (in the browser's request, the pushed request and the
  code exchange: `oidc.AuthOptions.RedirectURL` and `ExchangeAt`) and the
  `iss` of upstream tokens are the scope's public URL, such as
  `https://login.example.com/t/acme`. Each tenant's callback
  (`<public URL>/callback/<provider>`) must be registered at the
  provider. The upstream token cache is keyed by issuer as well. The
  sign-out and sessions forms accept an `Origin` of the scope's own
  origin only.
- **Cookies.** The resolver is built with cookie name `wicket`
  (`server.TenantCookieBase`) and the server adds the prefix:
  `__Host-wicket` for the default tenant, as before,
  `__Host-wicket.acme` for tenant acme and `__Host-wicket.acme.eng` for its
  organization eng. A scope served under `cookie_domain` gets a
  `__Secure-` cookie for that domain; one served at a host outside it (a
  tenant's own domain) gets a host-only `__Host-` cookie.
- **Seal purposes.** Every purpose (session cookie, login state, sign-out
  and sessions form tokens, sealed refresh tokens) of a scope other than
  the default tenant ends in `@` and a 128-bit digest of the scope, which
  keeps it within the keyring's 64 bytes for any IDs. A cookie copied to
  another scope's name, a login started at one tenant and finished at
  another's callback (`state_cookie_invalid`), or a form token posted to
  another scope does not open. The default tenant keeps the plain
  purposes, so its existing cookies and sessions keep working.
- **Sessions.** `Options.Sessions` is the default tenant's store. Every
  other scope's store is opened by `Tenancy.Sessions` on its first
  request (concurrent first requests share one open; a failed open
  answers 503 `tenant_unavailable` and the next request tries again),
  kept by the server and closed by `Server.Close`. Forward-auth, the
  sessions page, sign-out, back-channel and SAML logout read and end the
  site's own sessions only. Sweeps, reloaded timeouts, revalidation and
  the `wicket_sessions` gauge cover every open store; revalidation opens
  each store's refresh tokens with that store's purpose.
- **Refusals and audit.** A request whose scope does not resolve gets the
  resolver's refusal as a JSON error and counts in
  `wicket_tenant_refusals_total{reason}`; `/healthz` answers at any
  address. Audit records and their log lines of a scope other than the
  default tenant carry `tenant` (`tenant` or `tenant/org`).
- **SAML.** Every scope is a SAML service provider of its own. At the
  configuration's `public_url` a provider's service provider is the one
  `buildSAML` made, with the configured `entity_id` if any; at any other
  scope's address `site.samlSP` gives a view of it (`saml.SP.At`) whose
  entity ID is `<address>/saml/<id>/metadata` and whose ACS and SLO are
  `<address>/saml/<id>/acs` and `/slo`. `/saml/<id>/metadata` publishes
  the scope's own; AuthnRequests and logout messages name it; and a
  response or logout message is accepted only at the ACS or SLO it is
  addressed to, with that scope's entity ID as its audience, so one made
  for one tenant is refused at every other (`wrong_destination`,
  `wrong_audience`) besides finding no login state there. The identity
  provider registers each scope it serves as a service provider. The
  views share the provider's IdP metadata and its refresh, its key, its
  attribute mapping and its replay cache, so an assertion accepted at one
  address is a replay at every other, and cost one small struct per SAML
  request; nothing is kept per tenant. Single logout ends sessions in the
  scope's store only. Per-tenant identity providers come with per-tenant
  configuration objects.

`TestTenancyLogin`, `TestTenancyIsolation`, `TestTenancySessionsPage`,
`TestTenancyRefusals`, `TestTenancyRevalidationAndSweep`,
`TestTenancySAML` and `TestTenancySAMLSignOut` run these
through real TLS listeners and the fake identity provider, with two
tenants, an organization and the default tenant over one tenant registry.

### Tenancy in the gateway

`authz gateway` turns this on from a `tenancy` member of the wicket
configuration (#91), checked by `authz gateway check` with the
resolver's own rules, each problem at the setting it concerns:

```json
"tenancy": {"host_suffix": "login.example.com", "path_prefix": "/t",
            "hosts": {"login.acme.com": "acme", "eng.acme.com": "acme/eng"},
            "login_hint_domains": {"acme.com": "acme"},
            "default_tenant": "default", "require_tenant": false,
            "tenants": [{"id": "acme", "display_name": "Acme",
                         "organizations": [{"id": "eng"}]}]}
```

- **Resolution.** `host_suffix`, `hosts`, `path_prefix` and
  `login_hint_domains` (read on `/login`) are the resolver's sources; at
  least one is required. A path prefix may not hide one of the gateway's
  own routes (`/t` is fine, `/login/t` is not), and a listed host may not
  be `public_url`'s, which serves the default tenant. Requests that name
  no tenant are served in `default_tenant` (`default` when empty), or
  refused with 404 `tenant_required` under `require_tenant`.
- **Registry.** The tenants and organizations listed are registered at
  start-up: each missing one is created, each listed one gets the file's
  display name and disabled flag, and scopes the registry holds that the
  file does not list are kept. The default tenant is always registered
  and cannot be disabled. A host or login hint domain naming a scope the
  file does not list is a warning, as its requests are refused until the
  registry holds it.
- **Storage.** `data_dir` (`WICKET_DATA_DIR`) is a disk store
  (internal/platform/diskstore) holding the registry
  (`storage.SpaceTenants`) and every scope's sessions
  (`storage.SpaceSessions`), the default tenant's included; its `LOCK`
  keeps a second gateway out. It replaces `session_file`: the two are
  refused together, and a session file cannot hold tenants' sessions, so
  `session_file` with `tenancy` is refused too. Without `data_dir` the
  registry and sessions are in memory (memstore). `data_dir` without
  `tenancy` keeps the default tenant's sessions there and serves no other
  scope.
- **Reloads.** The resolver is built once, so a reload that changes the
  `tenancy` member, or `public_url` while tenancy is on, keeps the running
  one and logs `configuration changes apply when authz gateway restarts`
  with the members; the rest of the reload applies.
- **Admin API.** `GET /admin/sessions` and `DELETE /admin/sessions/{id}`
  take `?tenant=`, and `POST /admin/sessions/revoke` and
  `POST /admin/explain` a `tenant` member, written `tenant` or
  `tenant/org`. The call then works on that scope's session store,
  opened as a first public request opens it, and its audit records and
  log lines carry `tenant`; a session of another scope is 404 there.
  Without `tenant` a call works on the configuration's own sessions, as
  before. A scope that cannot be served is refused as its public
  requests are (404 `tenant_not_found`, 403 `tenant_disabled`, 503
  `tenant_unavailable`), never answered from the default tenant, and a
  `tenant` on a gateway without tenancy is 400 rather than ignored.
  Explain decides at the scope's address, so its `login_url` is the one
  forward-auth there sends. That address comes from
  `tenant.Resolver.Address`: the default tenant at `public_url`, any
  other scope at the first of `hosts` naming it (in byte order), else
  `<tenant>.<host_suffix>`, else under `path_prefix`, else at
  `public_url`, where only a login hint reaches it. A request to that
  address resolves to the same scope, URL and cookie
  (`TestAddress`).
- **SAML.** Each scope's address serves its own service provider (see
  Serving the sign-on gateway per tenant); `check` warns that a configured `entity_id` names
  the default tenant's only. `TestAtEndpoints`, `TestAtLogout` and
  `TestAtSharesMetadataRefresh` (internal/authn/saml) cover the views.

`TestTenancyStorage`, `TestSessionStorageModes` and `TestRunTenancy`
(cmd/authz/internal/gateway) run this against a real disk store across
restarts and through the gateway's listeners; `TestTenancyProblems`
(internal/authn/config) covers every check. `TestTenancyAdminSessions`,
`TestTenancyAdminRefusals` and `TestTenancyAdminExplain`
(internal/authn/server) cover the admin API in each scope.

### Tenants' own configuration objects

A tenant's identity providers and apps (with the access rules they hold)
can live in the platform store instead of the file (#91), in
`storage.SpaceConfig` (0x22) under the tenant's scope, kept by
internal/authn/tenantconfig:

```
SpaceConfig <tenant> "" "provider" <id>  -> config.Provider as JSON, as written
SpaceConfig <tenant> "" "app" <id>       -> config.App as JSON, as written
SpaceConfig <tenant> "" "seq"            -> writes committed, decimal
```

- **Composition.** A tenant with providers of its own is served with them
  in place of the file's providers, and one with apps of its own with
  them in place of the file's apps; the file fills in the other list and
  everything else (public URL, timeouts, keys). Its organizations are
  served with the tenant's objects. `config.Config.Scoped` composes the
  two and checks the result with every rule a file is checked with, by
  encoding the composed configuration and running `config.Check` on it, so
  there is one set of rules. `Store.Config` gives a scope's configuration:
  the file itself, the same pointer, when the tenant has nothing of its
  own, so the default tenant and tenants without objects cost nothing.
- **Writes.** `PutProvider`, `PutApp`, `DeleteProvider` and `DeleteApp`
  check the tenant's objects after the change, composed with the file, and
  refuse with `ErrInvalid` wrapping the `config.Problems`: a provider an
  app of the tenant accepts cannot be deleted, and an app cannot take a
  host another of the tenant's apps holds. Removing a tenant's last app
  (or provider) serves it with the file's again, which must compose too.
  Every write reads and moves the tenant's `seq` row, so writes to one
  tenant commit one after another, each checked against what the one
  before left: a provider removed while an app switches to it cannot both
  commit (`TestConcurrentWrites`). Objects are stored as written and
  normalized when composed; client secrets are never stored, only
  `client_secret_env` or `client_secret_file`.
- **Seeding.** `providers` and `apps` in a `tenancy.tenants` entry are
  stored for that tenant when the gateway starts (`Store.Seed`): each
  listed object replaces the stored one with its ID, objects the file does
  not list are kept, and a start with the same file writes nothing. The
  seed is one commit, checked as every write is, before a disabled
  tenant is disabled; a seed that does not compose with what the store
  holds stops the gateway from starting, naming the tenant and the
  problem. `authz gateway check` checks each tenant's seeded objects
  composed with the file once the rest of the file has no errors, a
  problem in a seeded object at that object
  (`$.tenancy.tenants[0].apps[0].hosts[1]`) and an error they cause in
  the file's settings at that setting, naming the tenant.
- **File changes.** A change to the file can leave stored objects that no
  longer compose (a file app naming a provider the tenant's own providers
  lack); `Store.Config` then answers `ErrInvalid` for that tenant only.

`TestObjects`, `TestObjectsRefused`, `TestConfigAfterFileChange`,
`TestSeed` (on a disk store across a restart), `TestConcurrentWrites`,
`TestIsolation` and `TestCorruptRows` (internal/authn/tenantconfig),
`TestScoped` and `TestTenantObjectProblems` (internal/authn/config) and
`TestTenantObjectsSeeded` (cmd/authz/internal/gateway) cover this.

**Admin API.** The gateway's admin listener serves the objects
(`Tenancy.Objects`), by tenant ID (an organization has none of its own):

| Call | Does |
|---|---|
| `GET /admin/tenants/{tenant}/config` | all the tenant's objects |
| `PUT /admin/tenants/{tenant}/config` `{"providers","apps"}` | `Store.Replace`: exactly these, one commit |
| `GET /admin/tenants/{tenant}/providers`, `/apps` | one kind |
| `PUT /admin/tenants/{tenant}/providers/{id}`, `/apps/{id}` | `PutProvider`, `PutApp` |
| `DELETE /admin/tenants/{tenant}/providers/{id}`, `/apps/{id}` | `DeleteProvider`, `DeleteApp` |

- **Checked against the running file.** Writes are checked against the
  configuration the server runs (`rt.cfg`), so a stored set is always
  one the next build accepts. A refusal is 400 `invalid_config` with
  `problems` (path in the composed document, severity, message; at most
  100), a missing object 404 `not_found`, and a tenant the registry does
  not hold or has disabled 404 `tenant_not_found` or 403
  `tenant_disabled`, as its public requests are. A committed write calls
  `TenantChanged`, so the next request is served with it.
- **Replace.** One object at a time cannot move a tenant off the file:
  its first provider replaces the file's providers that the file's apps
  accept, and an app accepting a provider the file lacks is refused.
  `Replace` sets both lists at once, removing objects it does not list;
  `{}` serves the tenant as the file says again. An ID listed twice is
  refused.
- **Bodies.** A provider or app as the file writes it, unknown members
  refused, so a `client_secret` is refused rather than stored; an object
  without `id` takes the path's, one with another is 400. Bodies are
  bounded at 1 MiB (`MaxConfigObjectBody`), as apps hold their rules.
- **Audit.** `authn.tenant_config_written` (kind `provider`, `app` or
  `config`, id, revision) and `authn.tenant_config_rejected` (with
  `reason` `invalid_config` or `not_found` and the problems), envelope
  tenant, actor `admin`, subject `provider:<id>`, `app:<id>` or
  `config`, action `tenant_config.put`, `.delete` or `.replace`.

`TestTenantObjectsAdmin`, `TestTenantObjectsAdminRefusals` and
`TestTenantObjectsAdminWithoutTenancy` (internal/authn/server),
`TestReplace` (internal/authn/tenantconfig) and
`TestRunTenantObjectsAdmin` (cmd/authz/internal/gateway, through the
gateway's listeners across a restart) cover it.

### Serving each tenant with its own configuration

The server keeps a runtime (providers, apps, the redirect validator,
client key rings) per tenant over the running one (#91),
`Tenancy.Config` (the gateway passes `tenantconfig.Store.Config`) giving
the configuration to build it from:

- **Built on first use.** The tenancy middleware asks for the tenant's
  runtime after its session store, and puts it in the request's context;
  every handler takes its runtime from there (`runtimeOf`), so logins,
  callbacks, the ACS, SAML metadata and single logout, back-channel
  logout, forward-auth, the sessions page and `/jwks/client` are the
  tenant's. An organization is served with its tenant's runtime: the
  cache is keyed by tenant ID. Concurrent first requests share one build.
- **Idle tenants cost a map entry.** When `Config` returns the file's
  configuration itself (the same pointer) the entry holds the running
  runtime, nothing is built and no audit record is written. A request
  finds its runtime in its scope's registry slot (`scopeRuntime`): a
  handle of the runtime and the cache's generation, which goes up on
  every reload and `TenantChanged`, so a handle of an older generation is
  looked up again. Every tenant served with the running runtime points to
  one shared handle. A tenant
  with objects of its own is built over the running runtime: a provider
  whose configuration and claim names are the same as the running one's
  is taken as it is (`buildOptions.reuse`), so its discovery, SAML
  metadata, introspection cache and refresh are shared and its metadata
  is not fetched again.
- **Rebuilt.** A reload starts the cache again over the new runtime; a
  committed write to a tenant's objects calls `TenantChanged` through
  `tenantconfig.Store.OnChange`, which drops that tenant's entry. A
  request already in flight keeps the runtime it started with. A build
  is audited as `config.load` with the tenant.
- **Failures.** A build that fails (the objects no longer compose with
  the file, metadata that cannot be fetched) is audited as a failed
  `config.load` with the tenant and refuses the tenant's requests, and
  admin calls naming it, with 503 `tenant_unavailable` and `Retry-After`
  for `tenantRetry` (5 s), so a tenant whose identity provider is down
  is not fetched on every request; the next request after that builds
  again. Other tenants are not affected.
- **Background work.** A revalidation pass revalidates each scope's
  sessions with its tenant's providers (a tenant whose runtime fails is
  skipped and logged), and a metadata refresh pass covers every cached
  tenant runtime's SAML providers, each shared provider once.

`TestTenantOwnConfiguration`, `TestTenantRuntimeBuiltOnce`,
`TestTenantRuntimeSharesProviders`, `TestTenantRuntimeRebuilt`,
`TestTenantRuntimeUnavailable`, `TestTenantRuntimeRevalidation`,
`TestTenantRuntimeBackchannelLogout` and `TestTenantRuntimeSAML`
(internal/authn/server) and `TestOnChange` (internal/authn/tenantconfig)
cover this.

### 10,000 tenants on one node

The roadmap's bar for tenancy (#91) is 10,000 tenants on one node, with
an idle tenant under 4 KB of resident memory and tenant routing adding
under 1 us to a request. CI's "Benchmark limits" step holds both.

**Routing.** `BenchmarkTenantRouting` (internal/authn/server) registers
10,000 tenants, serves each once through the gateway's tenancy
middleware, then serves requests to `/t/<tenant>/auth` over all of them
in a shuffled order, so a tenant's state is not in the CPU's cache from
its last request; the handler behind the middleware only answers 204.
What it measures is everything tenancy adds to a public request:
resolving the tenant from the path, the registry check, finding the
scope's session store and runtime, and the request handed on with them
in its context and the prefix taken off its path. A request finds all of
that with one map lookup: `Store.Check`'s remembered answer, whose slot
holds the scope's `scopeStore` (`Value`) and its runtime handle (`Aux`),
the public URL and the cookie name. It then makes one copy of the
request (`WithContext`) and one other allocation, a `siteContext` that
is the resolved context, the scope's site and the stripped URL at once.
`TestTenantRouting` checks each scope's slot holds that scope's own
store, also after a registry change empties the slots.

On a 4-vCPU container it costs 0.59 to 0.67 us a request (the median of
five runs, over several sets; CI fails over 1 us), 626 B and 3
allocations, one of them the benchmark's own path. Before the work for this limit it was 2.7 us and
16 allocations: three request copies, a transaction opened to check the
tenant, a point read of its record in the MVCC (0.4 us alone at 10,000
tenants), a context value per key, and three maps keyed by scope or
tenant each read on every request.

**Memory.** `BenchmarkTenantMemory` (cmd/authz/internal/gateway) seeds a
data directory with one tenant and another with 10,001, starts `authz
gateway` over each (`run`, a `tenancy` section with `path_prefix`, the
registry and sessions in a disk store under `data_dir`) in a process of
its own, serves the default tenant, samples memory, sends one
forward-auth request to every tenant, and samples again; each sample
follows a collection that returns freed memory to the system
(`debug.FreeOSMemory`). The difference between the two processes, per
tenant, is what an idle tenant costs: its registry record (in the disk
store's memtable after the log is replayed), its open session store, its
remembered registry answer, slot and address, its entry in the runtime
cache and the store map. `TestTenantMemory` runs the same on 50 tenants
and checks a served tenant leaves no goroutine behind.

| Per idle tenant, 10,000 tenants | Resident (RSS) | Live heap |
| --- | --- | --- |
| registered and served once | 2.2 KB | 1.6 KB |
| of which serving it added | 1.9 KB | 1.3 KB |

CI fails when the median RSS per tenant of three runs is over 4,096
bytes. `scripts/bench-limit.go` holds a unit a benchmark reports with
`b.ReportMetric` (`rss-B/tenant`) to a limit as it holds ns/op.

### Organization members and invitations (internal/authn/orgs)

An organization's members and the invitations that make people members
are rows of the organization's own scope in `storage.SpaceMembers`
(0x23), so they are read and written through a `tenant.Tx` like every
other scoped row and go with the organization when it is deleted.

    "member" provider subject -> Member as JSON
    "invite" id               -> Invitation and its secret's SHA-256

- **Members** are users of the tenant's providers, named by provider ID
  and subject, with up to 32 roles (letters, digits, `-_.:`, sorted, no
  repeats). The package stores roles; the organization's access rules
  give them meaning. Replacing a member keeps when they were added.
- **Invitations** offer a set of roles for a TTL (7 days by default, at
  most 30), to whoever holds the link or, when the invitation names an
  email address, only to a user whose provider asserts that address
  (compared in lower case). The link's token is sealed with the
  gateway's key ring under the purpose `org_invitation`, which
  authenticates the tenant, organization, invitation ID and expiry it
  names; it also carries 32 random bytes whose SHA-256 the invitation
  keeps, compared in constant time. So the keys alone cannot make a
  link, reading the store does not give one, and a link moved to
  another organization, sealed by keys rotated out, or naming an
  invitation that is gone is refused with the one error
  `ErrInvalidToken`.
- **Accepting** reads the invitation in the transaction that adds the
  member (the invitation's roles joined to any the user holds) and marks
  the invitation accepted by them, so the commit is conditional on the
  invitation being unchanged: of two acceptances of one link exactly one
  commits and the other is told `ErrAccepted`. A refused acceptance
  (another address, too many roles) leaves the invitation pending.
- **Ending.** Accepted and revoked are final; a pending invitation past
  its expiry is expired, and the token's own expiry is checked before
  the store is read. `Prune` deletes invitations that stopped being
  pending before a time, at most 1,000 a call.

`internal/authn/orgs` tests cover refusals, expiry, revocation,
tampered, foreign, forged and moved tokens, key rotation, a deleted and
recreated organization, 16 concurrent acceptances of one link, pruning,
damaged records and a store reopened from disk.

**In the gateway.** `authz gateway` with tenancy keeps an `orgs.Store`
over the tenant registry's MVCC (now scoping `SpaceMembers` too), sealing
links with the cookie key ring, and serves it as `server.Tenancy.Orgs`:

- **Admin API** under `/admin/tenants/{tenant}/orgs/{org}/`: list, put
  and remove `members/{provider}/{sub}` (the subject takes the rest of the
  path, so it may hold a slash), and list, make, read and revoke
  `invitations`. A member's provider must be one the tenant is served
  with. Making an invitation answers its token and `url`, the accept page
  at the organization's address (`tenant.Resolver.Address`); listings
  never show tokens again. Bodies are strict JSON of at most 16 KiB. The
  organization is checked with the registry first, so a missing or
  disabled one (or tenant) is refused as its public requests are; store
  errors map to 400 `invalid_argument`, 404 `not_found` and 409
  `already_accepted`.
- **Accept page.** `GET /invitation?token=` at the organization's address
  opens the token (`Store.Open`), and a request at another scope's
  address is redirected to the organization's. The scope comes from the
  token alone (`Store.LinkScope`) before anything is read, so a page
  served in another scope reads none of the organization's rows and
  says nothing of the invitation's state; an acceptance posted there is
  refused `invalid_token` unread, without the invitation's ID. A user not signed in
  there, or signed in with an account whose email is not the
  invitation's, gets the tenant's providers; `&provider=P` starts a
  login at P whose sealed state returns to the page (the login names no
  app, and is audited with the subject `invitation`). A signed-in user
  gets a form whose CSRF token seals the session ID and the invitation
  ID under `org_accept` and the scope's purpose tag, so it accepts that
  invitation only, for that session only, at that address only.
  `POST /invitation/accept` checks the origin, the scope, the session and
  the token, then calls `Store.Accept` with the session's provider,
  subject and email (an OpenID provider's email is kept only when it is
  verified). Both are behind the login rate limit.
- **Audit.** `authn.org_member_written` (op `put` with the roles, or
  `remove`), `authn.org_invitation_written` (op `create` with the email,
  roles and expiry, or `revoke`), `authn.org_invitation_accepted` (the
  member's roles after it) and `authn.org_request_rejected` (kind
  `member`, `invitation` or `accept`, with the reason: `invalid_argument`,
  `not_found`, `already_accepted`, `invalid_token`, `expired`, `revoked`,
  `wrong_user`, `csrf_token_invalid`, `not_signed_in`). The envelope's
  tenant is the organization's scope (`acme/eng`); the actor is `admin`
  or the accepting user's subject. `wicket_org_invitations_accepted_total`
  counts acceptances by result and reason.

`TestOrgInvitationAccept` signs a user in from the page through the fake
provider and accepts, then refuses the used link, an invitation for
another address (which stays pending) and a form token of another
invitation; `TestOrgInvitationRefusals` and `TestOrgMembersAdmin` cover
the refusals; `TestRunOrgMembersAdmin` runs through `authz gateway`'s
listeners and keeps members and invitations on disk across a restart.

**Organization-scoped access rules.** Roles are given meaning by the
apps' rules: `allow.org` (`policy.OrgCondition`), app-wide or on a path
rule, with `roles` the member must all hold and `any_roles` of which
they must hold one (`{}` for membership alone). It is a prerequisite
like a claim condition: with no lists it admits every member who meets
it, with lists the listed users who are members, and on a relationship
rule the engine is asked only for members who meet it.

- **Which organization.** The request's scope as the tenancy resolver
  named it. An organization is served with its tenant's configuration,
  so one app can be opened at the tenant's address and at each
  organization's; only the latter can meet an `org` condition, and a
  request at the tenant's address, or on a gateway without tenancy, is
  refused `org_required`. `authz gateway check` warns about `org`
  conditions in a file without tenancy, as they let nobody in.
- **When it is read.** `decide`, shared by forward-auth, the token path
  and `/admin/explain`, reads `orgs.Store.Member` for the request's
  organization only when the selected rule has an `org` condition
  (`Policy.NeedsOrg`), into a copy of the identity (`Identity.Org`, a
  `policy.Membership`), never into the session. A role granted or
  taken, or a member removed, counts on the next request; a request
  under a rule without an `org` condition reads nothing.
- **Answers.** `org_not_member` and `org_role_missing` are 403 and
  audited as `authn.access_denied` like other refusals; a members store
  that cannot be read is `org_unavailable`, answered 503 as an engine
  outage is (`policy.Unavailable`), logged, and counted in
  `wicket_org_membership_errors_total`.
- **Explained.** `/admin/explain` in an organization's scope reads the
  membership once, shows it as `identity.org`, and each candidate rule's
  `org` gives its roles and whether it holds, with the reason when it
  does not. An explained identity cannot bring a membership of its own.

`TestOrgRules` signs users in at an organization's address and grants,
takes and removes roles and members through the admin API between
forward-auth calls; `TestOrgRulesExplain` explains in the organization's
scope, the tenant's and none; `TestOrgMembershipLookup` covers the
lookup outside organizations and a store that cannot be read.

### Tenant isolation, tested from the rows

`internal/platform/tenant/tenanttest` checks isolation from the store
itself: `Snapshot` reads every row of a `tenant.Store`'s MVCC at the
head and files it under the scope its key names (a row of a scoped
space whose key names no well-formed scope is an error), `Changed` lists
the owners whose rows differ between two snapshots apart from the scopes
a call may write (the unscoped registry is never allowed), and `Markers`
files strings such as session, invitation and object IDs under the scope
that made them, so that `Leaks` finds another scope's in an answer.

`FuzzTenantIsolation` (internal/authn/server) drives the gateway with
tenancy over one registry: sessions at the default tenant, acme, globex
and acme/eng, organizations acme/eng and globex/ops, plus a missing
tenant and organization. Each input is a sequence of calls, three bytes
each: forward-auth at a site with any scope's session cookie under the
site's cookie name, the admin session API (list, revoke one, revoke a
subject) and `/admin/explain` with any scope's session, the tenant
objects API (put, list, read the configuration, delete any tenant's app
or a provider of that name), the organization members and invitations
API (put, list, remove, invite, read, revoke) and the invitation page
with any organization's link at any site. Around every call the rows are
snapshotted: no other scope's may change, and the answer (body and
`Location`) may carry no marker of another scope that the call did not
name itself. A model of each scope on its own gives every answer: another
scope's session is 401 at forward-auth and 404 to the admin API and
explain, another tenant's object or organization's member or invitation
is 404, a listing holds exactly the scope's own, and another scope's
link is redirected. One gateway serves every input of a fuzz worker, so
later inputs work on what earlier ones made; sites left without a live
session get a fresh sign-in first. `TestTenantIsolation` runs 40 inputs
of 48 calls from a fixed seed on every test run, and the target runs in
the CI fuzz shards. It found that the invitation page and the accept
form read another organization's invitation before checking the scope
(a withdrawn link said so at any address), fixed with `Store.LinkScope`.

`FuzzAuthzTenantIsolation` (internal/authz/api) does the same for the
authorization API: one `api.Server` per scope (the default tenant, acme,
globex and acme/eng), each over a `store.Store` of that scope in one
registry, sharing one API key, each signing its consistency tokens with
its own key. Every ID a scope makes (documents, users, groups, the extra
definition of its schema) carries the scope's tag and a number unique in
the world and is filed as its marker. The calls are relationship writes
(a touch in the scope, a delete naming any scope's relationship, a touch
on condition that any scope's relationship exists), delete by filter on
any scope's document, check and bulk check, lookup of resources and of
subjects, expand and read naming any scope's users and documents, schema
read, dry run and write, and a check at least as fresh as any scope's
last token. With the same row and marker checks, a model of each scope
gives every answer: another scope's relationship is not deleted, counted,
read, expanded or looked up, does not meet a precondition (412), and its
token is refused (400). `TestAuthzTenantIsolation` runs 40 inputs of 48
calls from a fixed seed on every test run, and the target runs in the CI
fuzz shards.

`FuzzMCPTenantIsolation` (internal/agents/gateway) does the same for the
MCP admin API: one gateway per scope (the default tenant, acme, globex
and acme/eng), each over an `approval.OpenStorage` store (given in
`Options.Approvals`) and a `pins.OpenStorage` store of that scope in one
registry, each with the same break-glass token and the same named
approver, carol. Every agent, tool, prompt, argument hash and definition
hash a scope makes, and every request ID it is given, is filed as its
marker. The calls are, on the agents' side, opening a request in the
scope (needing one approval, two, or carol's alone), using the grant of
any scope's request, and observing a new, changed or reverted definition
of a tool or prompt (which quarantines it or ends the quarantine); on
the admin side, listing the scope's requests, reading, approving and
denying any scope's request as the break-glass admin or as carol with a
grant of one of a few lengths, listing tools and prompts, and approving
any scope's tool or prompt with any scope's trusted or pending hash; and
the clock moving on, past the expiry of some requests and grants. With
the same row and marker checks, a model of each scope gives every
answer: another scope's request is 404 to read and decide, cannot be
used and does not count against the scope's limit of open requests
(set to 12 so the fuzzer reaches it), another scope's tool or prompt is
404 to approve and absent from the lists, and another hash does not
approve the scope's own (409). `TestMCPTenantIsolation` runs 40 inputs
of 48 calls from a fixed seed on every test run, and checks that grants
were used, requests decided and definitions approved, not only refused;
the target runs in the CI fuzz shards. Routing one scope's gateway to
another scope's approval or pin store fails it. It found no isolation
bug in the MCP admin API.

## Event stream (internal/platform/events)

Week 9 (#99) gives the platform one delivery system for events: audit
records, relationship changes, sign-ins and approvals go out through it
to webhooks and SIEM sinks instead of each track pushing its own. Its
first part is the subscription model and a durable, ordered queue per
subscription, kept in the same `storage.MVCC` as every other track's
state, in its own key space (`storage.SpaceEvents`, 0x03).

An `Event` has an ID (assigned as `evt_` and 26 random base32 characters
when the producer gives none, so a consumer can tell a repeat), a track
(platform, authz, authn or agents), an optional tenant and organization, a
dotted lowercase type such as `relationship.written`, a UTC time, an
optional subject and a JSON object of data (at most 64 KiB). A
`Subscription` selects events by tracks, tenants (`acme` for a tenant and
its organizations, `acme/sales` for one organization), types (exact, a
prefix of whole parts such as `approval.*`, or `*`) and a CEL filter over
`id`, `track`, `tenant`, `org`, `type`, `subject`, `time` and `data`, and
names the endpoint events go to. An empty selector matches everything; an
event of the whole platform (no tenant) matches only subscriptions that
list no tenants. `Compile` checks a subscription once and turns it into a
`Matcher`: tracks as a bit set, tenants and exact types as sets, prefixes
as a short list, and the filter as a prepared program with a cost limit
of 10,000 units. A filter that cannot be evaluated (a missing data field,
a wrong type, the cost limit) does not match and is counted; it never
fails the publish. The filter variables, the decoded data included, are
built once per event however many subscriptions read them.

`Bus.Publish` routes a list of events through every matcher and appends
each to the queue of every subscription it matches, all in one commit:

| Key (after `SpaceEvents`) | Value |
| --- | --- |
| `v` | the subscription set's version, bumped by every create, update and delete |
| `s` id | the subscription as JSON |
| `n` id | the next sequence number and the dropped count, 8 bytes each |
| `a` id | the newest acknowledged sequence number, 8 bytes |
| `q` id seq | the queued event as compact JSON |

The commit is conditioned on the version key and on the `n` record of
every queue it appends to, and runs again on a conflict, so any number of
`Bus` values over one store (two replicas, an old leader and a new one)
keep each queue gapless and in commit order, and a publish never routes
by a subscription set that another writer has changed under it. Each bus
caches the compiled set and compiles again only when the version moves,
and then only the subscriptions whose stored bytes changed. A consumer
reads a queue in order with `Peek` and acknowledges with `Ack`, which
moves the `a` record on (conditioned on it, so two consumers cannot lose
a position) and deletes the entries, at most 1,000 per commit; until an
event is acknowledged a restart or another consumer reads it again, which
is what makes delivery at least once. `Wait` blocks on the store's own
`Wait` until a queue grows.

A queue holds at most `max_pending` events (10,000 unless set, at most
1,000,000). An event that matches a full queue is not queued for that
subscription and its dropped count goes up, so a stalled receiver cannot
grow the store without bound or hold up the producers; the count is what
the `AuthzEventsDropped` alert watches (see "Delivery metrics and lag"). Deleting a subscription removes its
`s`, `n` and `a` records in one commit, so it stops matching at once, then
its queue in commits of 1,000 keys conditioned on the subscription still
being absent; `Open` and `Create` of the same ID finish a removal that a
crash interrupted, visiting one key per leftover ID rather than every
entry. Records that do not decode strictly or do not match their key fail
`Open`, `Peek` and `Publish` with `ErrCorrupt` rather than being skipped.
The bus never compacts the store; its owner does.

On a 4-vCPU container, routing one event through 100 subscriptions (5 of
them matching, each through a filter) costs 7.4 us (`BenchmarkRoute`), and
publishing it into a `memstore`, counters read and commit included, 32 us
(`BenchmarkPublish`). Tests run every operation on a `memstore` and a
`diskstore` across a restart, race publishers and consumers on two buses
over one store, race publishes against another bus creating and deleting
the subscription, and damage every kind of record. `FuzzEvent`, in the
short fuzz gate, checks that any stored event that decodes encodes back to
the same bytes, and that a match agrees with every selector and the
filter.

### Webhook delivery and dead letters

`events.Sender` (`webhook.go`) delivers the queues. It reads the
subscription set every second and keeps one worker per enabled
subscription, starting, stopping and restarting workers as subscriptions
are created, disabled, changed or deleted; a disabled subscription's queue
is kept and waits. A worker reads its queue in order and POSTs one event at
a time, so a receiver sees each subscription's events in queue order, and
acknowledges an event only once the receiver has answered 2xx. A sender
that stops (or loses the store to another node) while a POST is in flight
leaves it unacknowledged, and the next sender sends it again: delivery is
at least once, and the `webhook-id` header, the event ID, is the same on
every try and replay so a receiver can drop repeats. The body is
`{"subscription": id, "sequence": n, "event": {...}}`, so a receiver can
also check the order it is handed events in.

Deliveries are signed as Standard Webhooks signs, the same scheme as the
approval notifications: `webhook-id`, `webhook-timestamp` and
`webhook-signature: v1,<base64 HMAC-SHA256 of id.timestamp.body>`, one
signature per secret, current first, so a rotation has no gap.
`VerifyWebhook` checks the signature over the raw body in constant time
and refuses a timestamp more than five minutes away. Secrets come from a
function of the subscription; `DeriveSecrets` gives each subscription its
own, the HMAC of its ID under each of the operator's master keys, so a
subscriber holds a secret that signs only its own deliveries and no
secret is stored in the event space.

A try that fails with a network error, a timeout, 408, 425, 429 or a 5xx
is tried again after an exponential backoff with jitter (1 s doubling to
5 min by default, `Retry-After` honoured up to the ceiling), up to 8
tries. Any other answer, a redirect included (they are never followed:
the signed body would go somewhere nobody configured), a connection the
egress guard refuses (loopback, metadata, private ranges unless allowed),
or the last failed try moves the event into the subscription's dead
letters, and the worker goes on with the next event, so one bad event
cannot hold a queue up for good. Two more key kinds hold them:

| Key (after `SpaceEvents`) | Value |
| --- | --- |
| `c` id | dead letters held and dead letters discarded, 8 bytes each; absent until one fails |
| `d` id seq | the dead letter as JSON: the event, its old sequence number, tries, last status, error and time |

`Bus.DeadLetter` moves only the head of a queue, and does it in one commit
with the acknowledgement, conditioned on the `a` and `c` records: two
consumers giving up on the same event leave one dead letter, and one that
another has already acknowledged is left alone. A subscription holds at
most 10,000; the next one removes the oldest in the same commit and counts
it in `DeadDiscarded`. `DeadLetters` lists them, `Replay` and `ReplayAll`
move them back to the end of the queue with new sequence numbers and
their event IDs (up to the queue's bound; what does not fit stays), and
`Discard` removes them. Deleting a subscription removes its dead letters
with its queue, and `Open` and `Create` sweep what a crash left. The
console page that lists and replays them comes with the console shell.

Tests run a real receiver that verifies every signature over the raw
body, on a `memstore` and a `diskstore` across restarts: delivery in order
from before and after the sender starts, retries on 503, 429 and 408 with
one webhook-id, dead letters for a 400 (one try) and a 502 (every try)
while later events are delivered, then replay after the receiver is fixed;
a redirect that is not followed; the egress guard refusing loopback; a
refused connection retried; an unacknowledged delivery sent again by the
next sender; workers following disable, endpoint change and delete;
delivery waiting for a missing or short secret; and two senders on two
buses over one store, where every event arrives in order and a repeat is
only ever one already delivered.

`delivery_test.go` holds the guarantees end to end:

- **At least once across leader changes.** Three publishers queue 240
  events for four subscriptions (everything, a CEL filter, one tenant, and
  a receiver that refuses every seventh event and answers 503 to every
  fifth the first time) while 15 leaders in turn deliver them, each a new
  bus and sender, on a reopened store for the disk store. Each is stopped
  at one of three points, five times each: while the receiver holds a
  delivery, just after an acknowledgement, and while waiting to retry. The
  requests go to the receiver in the sender's goroutine, so nothing a
  stopped leader sent can reach the receiver after its successor's first
  delivery. Every selected event arrives; the refused ones are dead letters
  exactly once, with their status; each arrival is the next event in the
  queue or the one before it again, with the same `webhook-id` and the same
  body bytes; each publisher's events keep their order; and repeated
  acceptances lie between the deliveries stopped inside the receiver with a
  2xx (each repeated for certain) and one per handover per subscription.
- **Order per subscription.** A receiver that stalls inside a delivery, and
  one that refuses an event five times, hold up only their own queues: the
  others are delivered in order meanwhile, and each resumes in order.
- **Signatures over the raw body.** `SignWebhook` and `VerifyWebhook`
  match the Standard Webhooks reference vector. Over TLS, through the
  egress guard and during a master key rotation, a receiver holding only
  the old key verifies a delivery with `VerifyWebhook` and with a check
  written from the scheme alone. The same body decoded and encoded again
  (key order, an exponent, an escape) does not verify; nor does it replayed
  after the tolerance or to another subscription's endpoint; and a body
  changed in transit is refused with 401 and dead-lettered after one try.

Changing the sender to acknowledge before the receiver answers, to deliver
a batch out of order, to acknowledge what a stopping leader sent, or to
sign other bytes than it sends each fails these tests.

### Delivery metrics and lag

`events.Monitor` (`monitor.go`) reports what the stream is doing on the
metrics registry. The sender's side is counted as it happens: the sender's
`OnResult` and `OnTry` hooks feed `authz_events_deliveries_total
{subscription, result}` (delivered, retried, dead_lettered; capped at
three series per possible subscription) and
`authz_events_delivery_duration_seconds`, the round trip of every try.
These count from the process start, as every counter does.

The queues are read from the store. Every 15 s `Monitor.Run` calls
`Bus.Backlogs`, which reads every subscription's counters, its dead-letter
count and the head entry of its queue at one revision, and keeps the
result; a scrape reports it as gauges per subscription:
`authz_events_pending`, `authz_events_queued` (ever queued),
`authz_events_dropped`, `authz_events_dead_letters`,
`authz_events_lag_seconds`, `authz_events_lag_bound_seconds` and
`authz_events_lag_exceeded`, with `authz_events_subscriptions`. Because
these come from the store, they hold across restarts and whichever node
delivers, and a monitor on any node shows the same queue. A deleted
subscription's series go with it.

Lag is the age of the oldest event still waiting: the scrape time minus
that event's `Time` (for a relationship change, the time of the commit
that made it), 0 for an empty queue, and never negative when a producer's
clock runs ahead. Event age measures what a receiver cares about, how
stale its view is, and it keeps growing while the head of the queue is
retried or the sender is down. A count of pending events stays flat when
nothing new happens. The age is taken at the scrape from the oldest
event's time, so it grows between reads. It can overstate the lag by at
most one interval after a delivery the monitor has not read yet.

A subscription lags when its lag is over its bound: its
`max_lag_seconds` (1 s to a week), or the monitor's `MaxLag` (5 min by
default). A disabled subscription is held back on purpose and never
lags. Each read compares every subscription with the one before. One that
starts or stops lagging is logged (a warning, then an info line when it
catches up) and handed to `OnLag`, once per change. `authz_events_lag_exceeded`
follows the same reads, so the log, the callback and the alert agree. A
read that fails, such as a store error or a corrupt record, withdraws the
queue gauges until a read works, so a dashboard shows a gap instead of
stale figures. It also counts `authz_events_monitor_failures_total` and
does not count as a change of lag.

`deploy/monitoring/alerts.yml` has four rules in the platform group:

| Alert | When |
| --- | --- |
| `AuthzEventsDeliveryLagging` | a subscription is over its bound for 5 minutes |
| `AuthzEventsDropped` | a subscription's dropped count rose in 15 minutes, because its queue was full |
| `AuthzEventsDeadLettered` | an event became a dead letter in 15 minutes |
| `AuthzEventsMonitorFailing` | the monitor could not read the queues for 10 minutes |

Tests drive the monitor on a fake clock: bounds of the monitor's own and
a subscription's own, a disabled subscription and one with nothing queued;
lag growing between reads; a change reported once each way; lag measured
from the new head once part of a queue is acknowledged; and a subscription
deleted while lagging and then created again. A store whose reads fail
withdraws the figures and then recovers without a second report, and
damaged head entries and counters return `ErrCorrupt`. One test wires a
sender to three real receivers (one that accepts, one that answers 503
twice per event, and one that refuses every second event with 400) and
checks every counter and the try count against what the receivers saw,
on a `memstore` and a `diskstore`. It then checks that a new monitor over
the reopened store reports the same queues and lag, with its own counters
at zero.

### Relationship changes as events

`api.Bridge` (`internal/authz/api/events.go`) follows one store's change
feed, the one `/v1/watch` serves, and publishes each relationship change
to the bus with track `authz` and the tenant and organization of the
store's scope: `relationship.written` for a touch or create,
`relationship.deleted` for a delete. The subject is the resource
(`doc:readme`), the time the revision's commit time, and the data the
consistency token of the change's revision, the change's index among the
`count` changes of that revision, the op, the relationship as text and in
parts (so a filter can say `data.relation == "owner"`), its expiry and
its caveat with its context (at most 4 KiB, so an event stays far under
the 64 KiB limit). A consumer that has handled the last change of a
revision (index `count - 1`) resumes `/v1/watch` with its token and gets
exactly the changes after it, and can check or read at least as fresh as
any change it was told about. Event IDs are a hash of the source, the
revision, the index and the change, so a change always has the same ID.

The bridge's position is a producer cursor in the bus, one more key kind:

| Key (after `SpaceEvents`) | Value |
| --- | --- |
| `p` source | the producer's cursor, its own bytes (at most 256) |

`Bus.PublishAt(source, from, to, events...)` queues the events and moves
the cursor from `from` to `to` in one commit, conditioned on the cursor
still being at `from`; when another producer has moved it, nothing is
queued and the call returns `ErrCursorMoved`. A bridge's source is
`authz.relationships/<tenant>[/<org>]` and its cursor a revision and how
many of that revision's changes are queued, so a crash between reading
the feed and publishing loses nothing and repeats nothing, any number of
bridges (replicas, a new leader) over one feed queue each change exactly
once and in the feed's order, and a long revision (a delete by filter of
thousands) goes out in commits of at most 256 events or about 1 MiB,
resuming mid-revision after a restart. A bridge with no cursor starts at
the store's head. Schema writes move the cursor without events, so the
retention window does not pass an idle bridge by.

When the changes after the cursor are no longer kept (the bridge was down
for longer than the store's retention), or the store does not have the
cursor's revision (it was replaced by an empty one), the bridge publishes
`relationship.resync` with the reason (`expired` or `reset`) and the token
of the oldest revision the store keeps, and carries on from there; the
consumer reads what it mirrors at that token (`at_exact_snapshot`) and
applies the events that follow. `Bridge.Run` follows the feed with the
store's `WaitForRevision`, so a commit is published as soon as it is
visible, and retries after a failure with a backoff from 1 s to 30 s.

Tests follow writes, deletes, an expiry, a caveat and schema writes, and
resume `/v1/watch` from every revision's token; run three bridges at once
on three buses, each restarted every few syncs with batches of two,
against four writers, and compare the queue with the feed change for
change; restart a bridge part way through a ten-change revision; let the
retention window pass a stopped bridge and rebuild the relationships from
the resync token plus the events; replace the store; give a bridge per
scope over stores sharing one MVCC with the bus, with a tenant
subscription and a filtered organization subscription; and fail the bus
under `Run`. `PublishAt` is tested on a `memstore` and a `diskstore`
across a restart, and with six producers on six buses racing to publish
one feed of 300 items.

### Audit batches to a remote sink

`audit.Shipper` (`internal/platform/audit/ship.go`) copies the audit log,
in order, to a remote append-only sink: a SIEM collector, an archive, or
the reference sink `cmd/authz-sink`. It reads the log where the sink left
off, across rotations, and sends one batch at a time: whole records of one
segment, at most 1,000 records or 1 MiB by default (a longer record goes
alone), as one header line and then each record as the exact line it is in
the log, so the sink stores the bytes the chain hashes:

    {"log":"node-1","segment":"audit.jsonl.00000000000000002389","first":2400,"last":2611,
     "prev":"<hash of record 2399>","head":"<hash of record 2611>","count":212,"bytes":81234}
    <record 2400>
    ...
    <record 2611>

The segment is the name the file holding the records has, or will have once
it rotates out (`SegmentPath` of its first record), so it does not change
under the shipper. The shipper keeps its place in the file it last read, so
a batch costs only its own records, and follows a rotation as the writers
do: at the end of the active file it checks whether the path still names it,
reads what was written before the rotation, and moves on. Before a batch is
sent the shipper checks that its records are consecutive and that the first
links to the acknowledged head; a log rewritten below what was shipped is
`ErrShipDiverged`, and records retention removed before they were shipped
are `ErrShipGap`.

`DecodeBatch` checks a batch against itself (consecutive sequence numbers,
every record linking to the one before from `prev`, the last hashing to
`head`, the counts, and segment start records only as the first record of
their segment), and `SinkStore` checks where it fits: its first record must
be the one after the last held and `prev` that record's hash. A gap, a
repeat, a reordering or an edit is refused with 409 and the position held,
and nothing is written. A stored batch is fsynced before it is
acknowledged; a torn last line, never acknowledged, is cut off on open.
The sink keeps a log named L in `DIR/L` under the shipping log's own file
name, and when a batch of a later segment arrives (it must begin with that
segment's first record) renames its newest file to the segment name and
starts another. The segment start records name the segment before by file
name, so `authz audit verify DIR/L/audit.jsonl` checks a log shipped from
record 1 across its segments exactly as it checks the original. An empty
log takes only a batch starting at record 1 unless the sink runs with
`-allow-start`, for logs whose oldest records retention removed before
shipping began; the shipper then starts at the oldest record kept.

The position the sink acknowledged, a record count and the last record's
hash, is kept beside the log as `FILE.shipped.NAME`, replaced atomically
(temporary file, fsync, rename, directory fsync) after every
acknowledgement. When it starts, and after any failed batch, the shipper
asks the sink for its position and compares:

| Sink | What happens |
| --- | --- |
| at the acknowledged position, same hash | shipping goes on from it |
| ahead (it stored a batch whose answer was lost) | if the log's record at the sink's position has the sink's hash, the shipper takes that position; otherwise `ErrShipDiverged` |
| behind | `ErrSinkBehind`: an append-only sink lost records it acknowledged; nothing is shipped until an operator looks and removes `FILE.shipped.NAME` |
| same size, other hash | `ErrShipDiverged` |

So a crash of the shipper, the sink or the link at any point sends no
record twice into the sink's store and misses none. `Run` ships batch after
batch while there are records, looks again every second when there are
none, and after a failure waits with jitter from 1 s doubling to a minute.

Requests to the sink are signed with a shared secret of at least 32 bytes:
`Audit-Timestamp` and `Audit-Signature: v1,<base64 HMAC-SHA256 of
timestamp.METHOD path\nbody>`, so a signature covers what is asked as well
as the body, one signature per secret for rotation, refused more than five
minutes from the sink's clock. `HTTPSink` never follows a redirect, and
takes the caller's `http.Client` so the node can dial through the egress
guard. `cmd/authz-sink -dir DIR -secrets FILE` serves a `SinkStore`, with
TLS if given a certificate.

Tests ship a log of many segments through a real sink and compare it byte
for byte, check every batch's bounds and segment, verify the sink's copy
with `VerifyChain`, restart the shipper and the sink between batches, lose
the answer to every third batch, wipe the sink, point a log at a sink
holding another log, rewrite the log under an acknowledged position, ship a
log whose start retention removed, ship while two writers append and rotate
one file, and refuse every malformed, stale or wrongly signed request.

### Shipping the audit log

`authz serve`, `authz gateway` and `authz mcp` each ship their audit log
when `audit_ship` is set beside `audit_log` in their section
(`cmd/authz/internal/part/ship.go`), or the same members as variables
without a configuration file: `GRANTD_AUDIT_SHIP_`, `WICKET_AUDIT_SHIP_`
and `AUTHZ_MCP_AUDIT_SHIP_` followed by `URL`, `LOG`, `SINK`, `SECRET` (or
`SECRET_FILE`), `PREVIOUS_SECRET`, `CA_FILE`, `PRIVATE_NETWORKS` and
`INTERVAL`:

    "audit_ship": {"url": "https://siem.internal:8470", "log": "node-1",
                   "secret": {"file": "/run/secrets/audit-sink"},
                   "ca_file": "/etc/authz/siem-ca.pem", "private_networks": ["10.20.0.0/16"]}

| Member | Meaning |
| --- | --- |
| `url` | the sink, http or https, with no query, fragment or user; empty ships nothing |
| `log` | the name the sink keeps this log under; required |
| `secret`, `previous_secret` | sign every request (at least 32 bytes); the previous one signs as well while the sink's secret is rotated |
| `ca_file` | CAs the sink's certificate must chain to, instead of the system's |
| `private_networks` | ranges the egress guard lets the shipper reach; it refuses private, loopback and link-local addresses otherwise |
| `sink` | names the position file, `FILE.shipped.<sink>` (default `sink`) |
| `interval` | how often an up-to-date shipper looks for new records (default 1 s, 100 ms to 1 h) |

The shipper runs beside the subcommand and never holds up a request: a
sink that is down or refusing is retried with backoff, counted in
`authz_audit_ship_failures_total{log}` and logged with the reason (a
connection the guard refused says to list the sink in
`private_networks`). `authz_audit_shipped_records_total{log}` counts each
record the sink acknowledged once, a batch whose answer was lost included
(`ShipConfig.OnShipped` hears of it when the next round finds the sink
ahead), and `authz_audit_shipped_position{log}` is the last
record it holds, so the gap between it and the log's head is the backlog.
On SIGTERM the shipper stops after the listeners drain and before the log
closes, and ships what is left for up to five seconds, so a stopped node
leaves nothing behind that it could have sent; whatever it could not send
goes out from the position file on the next start. A change to
`audit_ship` applies on restart, as the log's other members do.

Under `authz run` the parts that write one audit file share one shipper
(`part.Shippers`, by the file's absolute path and sink name), started by
the first and stopped by the last. Two parts shipping one file
differently, or two files to one log name of one sink, are refused when
the process starts, since the sink would see two chains under one name;
`authz check -config` reports both before anything starts.

`TestShipAudit` and `TestShipAuditGuarded` ship over TLS through the guard,
stop with records just written, resume after a restart, are refused by the
guard without `private_networks` and by a sink with another secret, and
ship once the old secret is the previous one. `TestShippersShared` shares
a shipper between two parts, refuses the conflicting cases and keeps a
second sink name's position apart. `TestRunShipsAuditThroughRestart`
runs `authz run` with serve and the gateway writing one file and mcp its
own, each shipped to a sink over TLS: through SIGTERM (everything written
reaches the sink before the process exits), a restart while the sink is
down (the backlog goes out once it is back, starting right after what it
acknowledged), and SIGKILL while every part writes. Both logs end in the
sink byte for byte, each batch starting right after the one before, and
`authz audit verify` passes on each copy.

### The event stream in authz serve

`authz serve` runs the event stream when `$.serve.events.subscriptions`
lists any (`cmd/authz/internal/serve/events.go`). It has no `GRANTD_`
variable: a list of subscriptions with secrets does not fit in one, and
the members outside the list are `AUTHZ_SERVE_EVENTS_` overrides.

| Member | Meaning |
| --- | --- |
| `subscriptions[]` | `id`, `tracks`, `tenants`, `types`, `filter`, `endpoint`, `disabled`, `max_pending` and `max_lag_seconds` as in `events.Subscription`, and `secret` (at least 32 bytes) with `previous_secret`, which signs as well while the receiver's secret is rotated |
| `ca_file` | CAs receivers' certificates must chain to, instead of the system's |
| `private_networks` | ranges the egress guard lets the sender reach (at most 16) |
| `max_lag` | the lag bound of a subscription without `max_lag_seconds` (default 5 m) |
| `max_attempts`, `min_backoff`, `max_backoff` | tries of one event before it is a dead letter (default 8, at most 100) and the wait between them (default 1 s to 5 min) |

The file's subscriptions are the bus's: at start each one listed is
created, or updated when it changed (its queue is kept), and a stored one
the file no longer lists is deleted with its queue; the log line `event
stream` gives the counts. A subscription's secret is handed to its
receiver as it is, rather than derived from a master key, because the
operator writes it into both places anyway. `authz check -config` applies
every rule `Compile` applies, and the ones above, with the path of each
problem (`$.serve.events.subscriptions[1].id: repeats the id "search" of
subscription 0`). A change applies on restart.

The bus is kept in a disk store of its own in `data_dir/events`, whatever
`storage` says, with a 4 MiB memtable: the queues are short-lived, and
keeping them apart from the relationships keeps the store's retention, its
revision numbers and its compaction independent of delivery traffic.
Without `data_dir` it is a `memstore`, as the relationships are. authz
serve owns the bus's MVCC and discards its history every 10 s up to the
head it saw 10 s before, since the bus reads only at the head.

On start, after the API is built and before it serves, authz serve
synchronises the subscriptions, starts the `Sender` (with the `Monitor`'s
`OnResult` and `OnTry`, so `authz_events_*` are on `/metrics`), the
`Monitor` and the `Bridge` of the Default tenant, and runs the bridge's
first round itself: a bus with no cursor starts at the store's head, and a
write the API accepts afterwards is then always after the cursor. On
SIGTERM, after the API has drained, the bridge runs one more round (up to
5 s) so every accepted change is queued, then everything stops and the
bus closes before the store does. Queued events are delivered after the
next start.

A crash is covered by the cursor: changes the API acknowledged but the
bridge had not queued are still in the store's history after a restart on
the disk store, and are published then. The log store checkpoints its
write-ahead log when it opens and keeps no history from before that, so
there the bridge finds the changes after its cursor gone and sends
`relationship.resync` (`expired`) with the token of the restarted store's
head; the consumer reads what it mirrors at that token and loses nothing.
A clean stop never needs it, because of the last round. Keeping the
replayed tail as history is #289.

`TestServeDeliversRelationshipEvents` runs authz serve from a file on both
storages with two subscriptions, one filtered to deletes, against a
receiver that verifies every signature: every change arrives in queue
order, the filtered one gets only deletes, the token of the last change
reads the store at what the receiver holds, and events queued while the
receiver is down, and changes written after a restart, arrive once it is
back. `TestStartEventsInMemory`, `TestStartEventsFailures`,
`TestSyncSubscriptions`, `TestCompactEvents` and the section tests cover
the in-memory bus, a bus directory that is a file, a bus with a record
that does not decode, every rule of the section and the reconciliation.
`TestServeFeedsSearchIndexThroughRestart` is the search index fed by
relationship webhooks: the built binary, `authz serve -config` on a data
directory of each storage, delivering over TLS through the egress guard
to an index that verifies every signature and mirrors the relationships,
through SIGTERM while the index is down (no resync), a restart, and
SIGKILL while three clients write. At the end the index holds exactly the
store's relationships, every acknowledged write among them, every
delivery came in sequence with no gap, and its last token reads the store
at exactly what it holds; on the log store the kill costs one resync,
which the index applies from the store.

## One clock (internal/platform/clock)

Code that reads the time or waits on it takes a `clock.Clock` (week 2,
#76): `Now`, `Since`, `NewTimer`, `AfterFunc` and `NewTicker`.
`clock.Real()` is the wall clock and measures durations on Go's monotonic
clock; `clock.Or(c)` turns an optional `Clock` field into the wall clock
when it is nil. It replaced jonboulle/clockwork, which wicket used for one
call into goxmldsig.

`clock.Fake` only moves when a test calls `Advance` or `Set`, and never
backwards. Timers, tickers and `AfterFunc` calls come due in deadline order
as it moves, ties in creation order, with `Now` reading each deadline as it
fires, so one `Advance(time.Hour)` over a ten-second ticker sees each tick
at its own instant. Channels hold one value and drop the rest, as
`time.Ticker` does, and `Stop` and `Reset` drain them, as Go's timers have
since 1.23. `AfterFunc` functions that come due run on the goroutine
calling `Advance`, before it returns, so a test that advances the clock
knows their effects are in place. `BlockUntil(ctx, n)` waits until n timers
are pending: a test starts a goroutine, waits for its ticker, then advances,
without a sleep.

The key rotation scheduler (`keys.Scheduler.Clock`) and the configuration
watcher (`config.WatchOptions.Clock`) run on it; their tests step through
rotation periods and reload intervals one tick at a time. Packages that
took a `now func() time.Time` before week 2 keep it; a `Clock`'s `Now`
method value fits it.

## One HTTP server (internal/platform/httpserver)

`authz serve`, `authz gateway` and `authz mcp` each built their own
`http.Server`, with their own timeouts and their own shutdown. Since week 2
(#77) each describes its listeners as `httpserver.Spec`s, and one
`httpserver.Group` binds them, serves them and drains them together.

- **Limits.** Every listener gets the same defaults: 5 s to read the
  headers, 15 s to read the request, 30 s to write the response, 120 s idle
  and 16 KiB of headers. A listener overrides only what it must, and the
  overrides are the values each subcommand already had: `authz serve`
  writes for the longest watch poll plus 15 s, the sign-on gateway's public
  listener allows 45 s and 32 KiB of headers (large cookies), and the agent
  gateway allows 6 minutes, the worst case for one tool call at the
  configuration maximums.
- **TLS.** `<PREFIX>TLS_CERT` and `<PREFIX>TLS_KEY` (`GRANTD_`, `WICKET_`,
  `TOOLGATE_` or `AUTHZ_MCP_`) serve every listener of the subcommand over
  TLS 1.2 or later with Go's default cipher suites and key exchanges (only
  forward-secret AEAD suites; the hybrid post-quantum group first) and
  HTTP/2. The files are checked for a renewal at most every 10 s during
  handshakes and reloaded when their modification times change, so a
  renewed certificate needs no restart; a renewal that fails to load (a new
  certificate with the old key, half-way through a rotation) keeps the
  certificate in use until both files match. `<PREFIX>TLS_CLIENT_CA`
  requires client certificates signed by those CAs. Without the variables
  the listeners serve plain HTTP, as before.
- **Readiness.** A Spec may name a readiness path. `authz serve` keeps its
  own `/readyz`, which reports the log's health; the two gateways get
  `/readyz` on their admin listeners. Once shutdown begins the group
  answers that path with 503 `{"status":"draining"}` itself.
- **Bounded drain.** On SIGINT or SIGTERM the group flips readiness and
  turns keep-alives off, so each client's next request opens a new
  connection a load balancer can route elsewhere. For `<PREFIX>DRAIN_DELAY`
  (default 0) the listeners keep accepting, so requests sent before the load
  balancer saw the probe still land. Then the listeners close and in-flight
  requests finish, for at most `<PREFIX>DRAIN_TIMEOUT` (default 20 s, the
  bound every subcommand had). Requests still running at the bound have
  their connections closed, and the subcommand exits 1 saying how many.
- **One failure stops the group.** If any listener fails, the others close
  and the subcommand exits with that error, as each subcommand did.

The startup and shutdown log lines are unchanged, so the golden replays of
all three subcommands still match byte for byte. The package's tests cover
the limits (431 for oversized headers, a slow client cut at the header
timeout), the probe before and during a drain, a request in flight across
the drain, the bound, a listener failing during the delay, certificate
renewal and a failed renewal, and mutual TLS; each subcommand has a test
that serves over TLS, sees `/readyz` turn 503 on shutdown and stops cleanly.

### Several subcommands in one process (authz run)

`authz run` starts `authz serve`, `authz gateway` and `authz mcp serve` in
one process (#77). The subcommands' startup code is the same code that runs
alone; what changes is what each takes from its process, a `part.Host`:

- **One listener group.** `httpserver.Shared` is one Group that several
  parts join. Each part binds through `Shared.Part(i)`, a `Binder` with the
  same signature as `httpserver.Bind`, and waits there until every part has
  joined; the last one to join binds every listener in one `Listen`, in
  part order whatever order they joined in, so either all five listeners
  (the API, the gateway's public and admin listeners, the agent and admin
  listeners of mcp) are bound or none is. The process then calls
  `Shared.Serve` once: one readiness flip, one drain delay and one drain
  bound for every listener. Each part's `Serve` returns when that drain is
  over, so a part closes its store, session log or approval log only after
  the last request that could write to it has been answered.
- **One metrics registry.** Every part writes to the same
  `metrics.Registry`, so `/metrics` on the API, on the gateway's admin
  listener and on mcp's admin listener all answer with the union of the
  three tracks' families. The family names never collided: each track's
  metrics carry its own prefix (`grantd_`, `wicket_`, `toolgate_`), and
  `internal/platform/metrics/testdata/tracks.golden` holds the union.
- **One log output.** Every line carries `subcommand` (`serve`, `gateway`,
  `mcp`, or `run` for the process's own `running` and `stopped` lines).
  Alone, a subcommand adds nothing, so its lines and the golden replays are
  unchanged.
- **Settings set once.** TLS and draining are per process, from
  `AUTHZ_TLS_*` and `AUTHZ_DRAIN_*`. A part's own setting (`GRANTD_TLS_CERT`,
  a section's `tls_cert`, `WICKET_DRAIN_DELAY`) is refused, by the command
  for the variables and by `Shared` for anything else, rather than ignored:
  ignoring a TLS setting would serve plain HTTP where TLS was asked for.
- **Failure.** A part that cannot start aborts the group: the parts waiting
  to join fail with `ErrAborted`, nothing is bound, and the command prints
  the one error that caused it. A part that stops after binding ends the
  process context, which drains the others as SIGTERM does.

- **One engine.** The serve part hands its `engine.Local` to the others
  through `part.Engines`: serve calls `Host.ProvideEngine` as soon as its
  API server exists (before binding, so a part asking while it starts
  cannot deadlock against the group), and `run` calls `Engines.Stop` with
  serve's error when serve returns. The gateway and mcp call
  `Host.Engine(ctx)` when they need it: it waits for serve, returns
  `ErrNoEngine` at once when the process has no serve part (or the
  subcommand runs alone), and an error matching `ErrEngineStopped`, with
  serve's own error inside, once serve has stopped or failed to start.
  Being the same engine, an in-process check shares the HTTP API's check
  cache, its `minimize_latency` snapshot and its token key, so tokens pass
  freely between the two, and it is counted in the same `grantd_check_*`
  metrics. Against the raw check engine it costs under 2 µs
  (`BenchmarkInProcessCheck`).

SIGHUP goes to the gateway, which reloads its configuration, and to mcp,
which reloads its policy.

`TestOneEngineThreePaths` (cmd/authz/internal/runcmd) starts serve, the
gateway and mcp in one process and checks one relationship (a doc viewer
through a group) three ways: over serve's `/v1/check`, and in process
through the engine the gateway's and mcp's Hosts were handed. With the
token of an HTTP write, all three answer allowed with
`at_least_as_fresh` and `at_exact_snapshot` and return the same token,
and serve's `/metrics` counts all six checks. A delete written in process
through mcp's engine is denied over HTTP and through the gateway with its
token, while the first token still reads the old snapshot on every path;
an HTTP write is seen in process with its token. After shutdown the
gateway's Host reports `ErrEngineStopped`. `TestNoEngineWithoutServe`
covers a process without serve and one whose serve fails to start.

`TestRunSurvivesSIGKILLMidWrite` (cmd/authz) holds the shared process to
the crash guarantees each part has alone. Four times, while all three parts
are writing (relationship writes to `grantd.wal`, SAML sign-ins to the
session log, approval decisions to `approvals.wal`), the process is killed
with SIGKILL once every part has acknowledged writes in that round, and
restarted on the same files. After every restart each relationship serve
answered 200 for is checked allowed at a fully consistent snapshot, each
session cookie the gateway set still passes forward-auth, each approval and
denial mcp acknowledged is still decided that way, and each request left
undecided is still pending. The MCP audit chain verifies at the end. Run
with the session file removed, the test fails on the first lost session.
