package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/laiwf94/authz/internal/authz/engine"
	"github.com/laiwf94/authz/internal/authz/store"
)

// DefaultFollowerWait is how long a follower holds a read whose
// consistency token is newer than the revision it has applied when
// Config.FollowerWait is zero.
const DefaultFollowerWait = 500 * time.Millisecond

// Follower read outcomes, the outcome label of
// grantd_follower_token_reads_total.
const (
	followerCaughtUp   = "caught_up"  // the stream reached the token within the wait
	followerRedirected = "redirected" // the wait ran out, or the read needs the leader's head
)

// followerRead is h on a leader. On a follower it makes h token-aware: a
// read whose consistency token (or, for a watch, whose after token) names
// a revision newer than the one the follower has applied is held until the
// replication stream reaches that revision, for up to the follower wait,
// and then answered by h from the follower's copy. If the stream does not
// get there in time, or the read asks for fully_consistent, which only the
// leader can answer, it is redirected with 307 to the same path on the
// leader, code "follower_behind", for the client to send the same body
// there; the leader judges the rest of the body, as it does a redirected
// write's. Reads at revisions the follower has applied, and requests whose
// token is not one this server's keys signed, go straight to h, which
// answers them as a leader would.
func (s *Server) followerRead(h handler) handler {
	if s.leader == "" {
		return h
	}
	return func(w http.ResponseWriter, r *http.Request) error {
		data, err := io.ReadAll(r.Body)
		if err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				return err
			}
			return badRequest("invalid JSON body: %v", err)
		}
		r.Body = io.NopCloser(bytes.NewReader(data))
		// Only the members that name a snapshot are looked at; h decodes
		// the body strictly and reports every problem with it.
		var peek struct {
			Consistency engine.Consistency `json:"consistency"`
			After       string             `json:"after"`
		}
		if json.Unmarshal(data, &peek) != nil {
			return h(w, r)
		}
		tok := peek.After
		switch peek.Consistency.Mode {
		case engine.FullyConsistent:
			if peek.Consistency.Token == "" {
				return s.redirectRead(w, r, "a fully_consistent read needs the leader's newest revision")
			}
		case engine.AtLeastAsFresh, engine.AtExactSnapshot:
			tok = peek.Consistency.Token
		}
		if tok == "" {
			return h(w, r)
		}
		rev, err := s.tokens.Decode(tok)
		if err != nil || rev <= s.st.Head() {
			return h(w, r)
		}
		start := time.Now()
		if err := s.awaitRevision(r.Context(), rev); err != nil {
			if r.Context().Err() != nil {
				return r.Context().Err()
			}
			s.m.HistogramBuckets("grantd_follower_read_wait_seconds", `outcome="`+followerRedirected+`"`,
				"How long a follower held a read for a newer revision.", followerWaitBuckets).Observe(time.Since(start))
			return s.redirectRead(w, r, "this follower has applied revision "+strconv.FormatUint(uint64(s.st.Head()), 10)+
				", older than the token's, and the stream did not reach it in time")
		}
		s.m.HistogramBuckets("grantd_follower_read_wait_seconds", `outcome="`+followerCaughtUp+`"`,
			"How long a follower held a read for a newer revision.", followerWaitBuckets).Observe(time.Since(start))
		s.m.Counter("grantd_follower_token_reads_total", `outcome="`+followerCaughtUp+`"`,
			"Token-aware reads on a follower: caught_up waited for the stream, redirected went to the leader.").Inc()
		return h(w, r)
	}
}

// followerWaitBuckets bound the follower wait histogram, in seconds.
var followerWaitBuckets = []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5}

// awaitRevision waits until the follower has applied rev, for at most the
// follower wait. It fails at once with a wait of zero (a negative
// Config.FollowerWait).
func (s *Server) awaitRevision(ctx context.Context, rev store.Revision) error {
	if s.followWait <= 0 {
		return context.DeadlineExceeded
	}
	ctx, cancel := context.WithTimeout(ctx, s.followWait)
	defer cancel()
	// WaitForRevision returns once the head is past its argument.
	return s.st.WaitForRevision(ctx, rev-1)
}

// redirectRead answers a read the follower cannot serve with 307 to the
// same path on the leader.
func (s *Server) redirectRead(w http.ResponseWriter, r *http.Request, why string) error {
	w.Header().Set("Location", s.leader+r.URL.RequestURI())
	s.m.Counter("grantd_follower_token_reads_total", `outcome="`+followerRedirected+`"`,
		"Token-aware reads on a follower: caught_up waited for the stream, redirected went to the leader.").Inc()
	writeError(w, r, http.StatusTemporaryRedirect, "follower_behind", why+"; send the read to the leader at "+s.leader)
	return nil
}
