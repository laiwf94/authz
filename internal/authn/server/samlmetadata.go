package server

import (
	"context"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/laiwf94/authz/internal/authn/saml"
)

// MetadataRefreshTick is how often RunMetadataRefresh looks for SAML
// providers whose metadata is due to be fetched again. The providers' own
// periods (idp_metadata_refresh, cacheDuration, validUntil) say when.
const MetadataRefreshTick = 15 * time.Second

// metadataRefreshTimeout bounds one pass; each fetch has its own ten
// seconds inside it.
const metadataRefreshTimeout = time.Minute

// RunMetadataRefresh calls RefreshMetadata every tick until ctx ends.
func (s *Server) RunMetadataRefresh(ctx context.Context, tick time.Duration) {
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.RefreshMetadata(ctx)
		}
	}
}

// MetadataRefreshResult counts what one pass did.
type MetadataRefreshResult struct {
	Due      int // providers whose refresh was due
	Updated  int // accepted a copy that differs from the one in use
	Same     int // accepted the same document again
	Refused  int // kept the copy in use: the fetch failed or the copy was refused
	Failures []string
}

// RefreshMetadata fetches the metadata of every SAML provider of the
// running configuration, and of the runtimes of the tenants served with
// providers of their own, whose refresh is due, in parallel; a provider
// a tenant shares with the file is fetched once. A copy that is
// refused (unsigned, badly signed, expired, stale, for another entity) or
// can't be fetched leaves the last good copy in use; the provider retries
// sooner. Each outcome is logged and counted in
// wicket_saml_metadata_refreshes_total.
func (s *Server) RefreshMetadata(ctx context.Context) MetadataRefreshResult {
	ctx, cancel := context.WithTimeout(ctx, metadataRefreshTimeout)
	defer cancel()
	rt := s.rt.Load()
	now := s.now()
	var (
		mu  sync.Mutex
		res MetadataRefreshResult
		wg  sync.WaitGroup
	)
	seen := map[*provider]bool{}
	all := slices.Collect(maps.Values(rt.providers))
	s.cachedRuntimes(rt, func(_ string, trt *runtime) {
		for _, p := range trt.providers {
			all = append(all, p)
		}
	})
	for _, p := range all {
		if seen[p] {
			continue
		}
		seen[p] = true
		if p.saml == nil || !p.saml.MetadataRefreshing() || now.Before(p.saml.NextMetadataRefresh()) {
			continue
		}
		res.Due++
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := p.saml.RefreshMetadata(ctx)
			result := "updated"
			switch {
			case err != nil:
				result = reasonOf(err)
				if result == "" {
					result = saml.ReasonMetadataFetch
				}
			case !r.Changed:
				result = "unchanged"
			}
			s.m.Counter("wicket_saml_metadata_refreshes_total", `provider="`+p.id+`",result="`+result+`"`,
				"SAML metadata refreshes by provider and result: updated, unchanged, or the reason the copy was refused.").Inc()
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err != nil:
				res.Refused++
				res.Failures = append(res.Failures, p.id+": "+result)
				s.log.Warn("saml metadata refresh refused; keeping the copy in use", "provider", p.id, "reason", result,
					"error", err.Error(), "next", r.Next.UTC().Format(time.RFC3339),
					"valid_until", validUntil(p.saml.IdP()))
			case r.Changed:
				res.Updated++
				md := p.saml.IdP()
				s.log.Info("saml metadata updated", "provider", p.id, "certificates", len(md.Certs),
					"valid_until", validUntil(md), "next", r.Next.UTC().Format(time.RFC3339))
			default:
				res.Same++
				s.log.Debug("saml metadata unchanged", "provider", p.id, "next", r.Next.UTC().Format(time.RFC3339))
			}
		}()
	}
	wg.Wait()
	return res
}

func validUntil(md *saml.IdPMetadata) slog.Value {
	if md.ValidUntil.IsZero() {
		return slog.StringValue("")
	}
	return slog.StringValue(md.ValidUntil.UTC().Format(time.RFC3339))
}
