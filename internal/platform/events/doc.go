// Package events is the platform's event stream: subscriptions that select
// events by track, tenant, type and a CEL filter, and a durable, ordered
// queue per subscription, kept in the shared storage.MVCC beside every
// track's other state.
//
// Producers (the audit chain, the relationship change feed, sign-in and
// approval code) hand events to Bus.Publish. Publish routes each event
// through every subscription's compiled Matcher and appends it to the
// queue of each one it matches, all in one conditional commit, so either
// every event of a call is queued or none is. A consumer (the webhook
// sender, an audit shipper) reads a queue in order with Peek, handles what
// it read and acknowledges it with Ack, which removes it; until then a
// restart, or another consumer taking over, reads the same events again.
// Delivery is therefore at least once, in order, per subscription.
//
// # Matching
//
// A Subscription matches an event when every selector it sets matches:
// the event's track is one of Tracks, its tenant (or tenant/org) one of
// Tenants, its type one of Types (exact, a prefix such as approval.*, or
// *), and Filter, a CEL expression over the variables FilterVars lists,
// is true. Compile checks and compiles a subscription once; matching an
// event against the selectors is a few map lookups, and the filter's
// variables, including the decoded Data, are built once per event however
// many subscriptions evaluate them. A filter that fails to evaluate (a
// missing data field, the cost limit) does not match and is counted.
//
// # Queues and ordering
//
// Each subscription has a next sequence number and an acknowledged one.
// Publish gives each event the subscription's next number and writes it at
// ("q", id, seq); Ack moves the acknowledged number on and deletes the
// entries up to it. Publish conditions its commit on every next number it
// read and on the subscription set's version key, and Ack on the
// acknowledged number, and both run again on a conflict, so any number of
// Bus values over one MVCC (replicas, a new leader taking over) keep each
// queue gapless and in one order. A queue holds at most MaxPending events;
// an event that matches a full queue is not queued for it and the
// subscription's dropped count says so.
//
// Deleting a subscription removes it and its counters in one commit, so it
// stops matching at once, and then removes its queue in commits of at most
// a thousand keys; Open and Create finish a removal a crash interrupted.
//
// # Delivery
//
// A Sender delivers every enabled subscription's queue to its endpoint as
// signed webhooks (see SignWebhook and VerifyWebhook), in order, with
// retries and backoff, through the egress guard and without following
// redirects. An event the receiver refuses for good, or that runs out of
// tries, becomes a dead letter (Bus.DeadLetter) and the queue moves on;
// Bus.DeadLetters lists them, Bus.Replay queues them again and Bus.Discard
// removes them.
//
// # Metrics and lag
//
// A Monitor counts the Sender's results and tries, and reads every queue
// at one revision (Bus.Backlogs) to report its pending, queued, dropped
// and dead-lettered counts and its lag: the age of the oldest event still
// waiting. A subscription whose lag passes its MaxLagSeconds, or the
// Monitor's bound, is logged, handed to OnLag and reported as
// authz_events_lag_exceeded until it catches up (see monitor.go).
//
// # Producer cursors
//
// A producer that follows a feed of its own (the relationship change
// feed) keeps its position in it as a cursor in the bus and publishes
// with Bus.PublishAt, which moves the cursor in the commit that queues the
// events, on the condition that it has not moved since the producer read
// it. Each item of the feed is then queued exactly once, across restarts
// and however many copies of the producer run (see cursor.go).
//
// The bus never compacts the MVCC: the store's owner does, as for every
// other key space.
package events
