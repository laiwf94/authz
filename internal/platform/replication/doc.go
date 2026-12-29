// Package replication streams a leader's committed batches to followers.
//
// A leader serves its storage.MVCC (any Source) with a Server: a follower
// asks for every batch committed after the revision it has applied, and
// gets them as a chunked HTTP response that runs for as long as both
// sides do, each batch as soon as it commits. A follower that applies
// every change of the stream in order (Apply) holds the leader's state at
// each revision it has applied, so it can serve reads at any of them.
//
// # The stream
//
// GET <url>?after=<revision> with a bearer token answers 200 and
// ContentType, then Preamble, then frames:
//
//	kind (1 byte) | payload length (4 bytes, big-endian) | payload | CRC-32C of everything before it (4 bytes)
//
// A change frame ('C') holds one committed batch: its revision and its
// effective mutations in key order, each an operation byte (0 put, 1
// delete), the key and, for a put, the value, lengths as uvarints. A
// heartbeat frame ('H') holds the leader's head, its minimum revision and
// its clock in Unix nanoseconds; the first frame of every stream is one,
// and one follows every Heartbeat (one second by default), whether the
// stream is idle or busy, so a follower always knows how far behind it is
// and can tell a quiet leader from a lost one. An error frame ('E') ends
// a stream with a code and a message: snapshot_expired when the leader
// compacted past the stream while a slow follower read it, unavailable
// when the leader's store closed.
//
// The reader checks every frame's checksum and payload, so a damaged
// stream fails with ErrCorrupt instead of applying something else, and
// the Client checks that the revisions follow on from after without a gap
// and that no heartbeat's head is behind what it delivered.
//
// # Followers
//
// Client.Stream reads one stream; Client.Follow reads streams for as long
// as its context lasts, opening the next one after the last revision it
// applied, with backoff, when one breaks, stalls (no frame for
// IdleTimeout) or the leader refuses it for the moment. It stops on what
// retrying cannot fix: ErrBehind, when the follower's revision is below
// the leader's minimum and it needs a checkpoint; ErrAhead, when the
// follower has applied revisions the leader does not have;
// ErrUnauthorized; or an error from its own apply function.
//
// # Checkpoints
//
// GET <url>?checkpoint answers with the leader's state at its head in the
// same framing: a checkpoint frame ('S') with the revision and the
// leader's minimum revision and head, items frames ('I') each holding
// items in key order (key, the revision that last wrote it, value) cut at
// ServerOptions.CheckpointFrameSize, and an end frame ('D') with the
// revision and how many items there were, or an error frame. Client.Checkpoint
// hands the items to a RestoreFunc as they arrive and checks the order
// across frames, the revisions and the count; memstore.Restore and
// diskstore.Restore build a store at the checkpoint's revision from them.
// A Follower applies the stream to its store and, on ErrBehind, restores a
// checkpoint into a new store, switches to it and streams on from there.
//
// # Epochs and promotion
//
// The log records who leads it: EpochKey holds its epoch history and
// FenceKey the epoch that fenced its leader, both in storage.SpaceMeta.
// Promote turns a stopped follower's store into a leader's by committing
// a new epoch. A leader writes through a Fence, which refuses writes with
// ErrFenced once it has seen a newer epoch: from POST <url>?fence=<epoch>
// (Client.Fence, sent by the new leader), or from a follower that
// presents a newer epoch when it opens a stream, which is refused with
// stale_leader (ErrStaleLeader). Every stream a Follower opens presents
// its copy's epoch, so a leader can also refuse one whose copy holds
// writes its own log never had, with diverged (ErrDiverged), and the
// follower replaces its copy with a checkpoint.
//
// # Leaders
//
// Each stream is a Subscription: it waits on the source's Wait and reads
// what committed with Changes, up to BatchLimit batches at a time, so a
// stream costs the leader nothing while it is idle and one read per batch
// of commits while it is busy. Writes to a follower are bounded by
// WriteTimeout, so one that stops reading loses its stream instead of
// holding it open, and MaxStreams bounds how many are open. Close ends
// every stream, for a leader shutting down or stepping down.
package replication
