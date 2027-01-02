package metrics

import (
	"fmt"
	"time"
)

// registerTracks registers every metric family grantd (authz serve), wicket
// (authz gateway) and toolgate (authz mcp, mcpfake) register, with the label
// sets, help texts and value shapes their call sites use, and fixed values.
// testdata/tracks.golden is its exposition, recorded from the three old
// packages before they were removed (they were byte-identical); TestTrackNames
// checks that it covers every name the tracks' sources register.
func registerTracks(r *Registry) {
	ms := time.Millisecond

	// grantd: internal/authz/api.
	r.Gauge("grantd_head_revision", "Newest committed revision.", func() float64 { return 42 })
	for i, route := range []string{"/v1/check", "/v1/relationships/write", "/metrics"} {
		r.Histogram("grantd_http_request_duration_seconds", `route="`+route+`"`, "HTTP request latency.").Observe(time.Duration(i+1) * 300 * time.Microsecond)
		r.Counter("grantd_http_requests_total", fmt.Sprintf(`route=%q,code="%d"`, route, 200), "HTTP requests.").Add(uint64(10 * (i + 1)))
	}
	r.Counter("grantd_http_requests_total", fmt.Sprintf(`route=%q,code="%d"`, "/v1/check", 400), "HTTP requests.").Inc()
	r.Counter("grantd_audit_failures_total", "", "Audit records that could not be written.").Add(0)
	r.Counter("grantd_audit_records_total", fmt.Sprintf("event=%q", "relationships.write"), "Audit records written.").Add(3)
	r.Counter("grantd_rate_limited_total", "", "Requests refused by the per-key rate limit.").Add(1)
	r.Counter("grantd_write_rejected_total", "", "Writes refused because the write queue was full.").Add(2)
	r.Counter("grantd_follower_redirects_total", "", "Writes a follower redirected to its leader.").Add(4)
	r.Counter("grantd_follower_token_reads_total", `outcome="caught_up"`, "Token-aware reads on a follower: caught_up waited for the stream, redirected went to the leader.").Add(6)
	r.Counter("grantd_follower_token_reads_total", `outcome="redirected"`, "Token-aware reads on a follower: caught_up waited for the stream, redirected went to the leader.").Add(1)
	r.HistogramBuckets("grantd_follower_read_wait_seconds", `outcome="caught_up"`, "How long a follower held a read for a newer revision.",
		[]float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5}).Observe(3 * ms)
	h := r.Histogram("grantd_check_duration_seconds", "", "Time to evaluate one check.")
	for _, d := range []time.Duration{40 * time.Microsecond, 120 * time.Microsecond, 2 * ms, 3 * time.Second} {
		h.Observe(d)
	}
	r.Counter("grantd_check_dispatches_total", "", "object#relation evaluations across all checks.").Add(17)
	r.Counter("grantd_check_cache_hits_total", "", "Check sub-results served from the cache.").Add(5)
	r.Counter("grantd_check_caveats_total", "", "Caveat expressions evaluated across all checks.").Add(3)

	// wicket: internal/authn/server.
	r.Gauge("wicket_sessions", "Sessions held in memory.", func() float64 { return 7 })
	for _, route := range []string{"/auth", "/login", "/callback"} {
		r.Histogram("wicket_http_request_duration_seconds", `route="`+route+`"`, "HTTP request latency.").Observe(ms)
		r.Counter("wicket_http_requests_total", fmt.Sprintf(`route=%q,code="%d"`, route, 302), "HTTP requests.").Inc()
	}
	r.Counter("wicket_rate_limited_total", "", "Requests refused by the login rate limit.").Add(2)
	// wicket: cmd/authz/internal/gateway, a leader and its followers.
	r.Counter("wicket_follower_redirects_total", "", "Requests a follower redirected to its leader.").Add(3)
	r.Counter("wicket_follower_touches_sent_total", "", "Touches a follower sent to its leader.").Add(5)
	r.Counter("wicket_follower_touch_failures_total", "", "Sends of touches to the leader that failed; the touches are sent again.")
	r.Counter("wicket_follower_touches_stored_total", "", "Touches from followers that moved a session's last-seen time forward.").Add(5)
	r.Counter("wicket_tenant_refusals_total", `reason="tenant_not_found"`, "Public requests refused because their tenant did not resolve.").Inc()
	r.Counter("wicket_org_invitations_accepted_total", `result="success",reason="ok"`, "Invitations accepted on the accept page, by result.").Inc()
	r.Counter("wicket_org_membership_errors_total", "", "Organization memberships a path rule needed that could not be read.")
	r.Counter("wicket_audit_failures_total", "", "Audit records that could not be written.")
	r.Counter("wicket_audit_records_total", `event="`+"login"+`"`, "Audit records written.").Add(4)
	for _, d := range []string{"allow", "deny", "login"} {
		r.Counter("wicket_auth_decisions_total", `decision="`+d+`"`, "Forward-auth decisions.").Inc()
	}
	for _, res := range []string{"allowed", "check_denied"} {
		r.Counter("wicket_relationship_checks_total", `result="`+res+`"`, "Relationship checks made by path rules, by result.").Inc()
	}
	for _, res := range []string{"valid", "access_token_wrong_audience"} {
		r.Counter("wicket_bearer_tokens_total", `result="`+res+`"`, "Access tokens presented to forward-auth, by result.").Inc()
	}
	for _, src := range []string{"provider", "cache"} {
		r.Counter("wicket_bearer_introspections_total", `source="`+src+`"`,
			"Access tokens checked by introspection, by where the answer came from.").Inc()
	}
	r.Counter("wicket_step_ups_total", `reason="step_up_max_age"`, "Requests sent to sign in again for a path rule's step-up, by reason.").Inc()
	r.Counter("wicket_logins_total", `result="failure",reason="`+"bad_state"+`"`, "Completed logins by result.").Inc()
	r.Counter("wicket_logins_total", `result="success",reason="ok"`, "Completed logins by result.").Add(9)
	r.Counter("wicket_registrations_total", `result="failure",reason="challenge_honeypot"`, "Registrations by result.").Inc()
	r.Counter("wicket_registrations_total", `result="success",reason="ok"`, "Registrations by result.").Add(2)
	r.Counter("wicket_emails_total", `kind="verify_email",result="success"`, "Emails handed to the sender, by kind.").Add(2)
	r.Counter("wicket_email_deliveries_total", `kind="verify_email",result="delivered"`, "Delivery attempts of queued emails, by kind and result.").Inc()
	r.Counter("wicket_email_links_total", `result="failure",reason="invalid_link"`, "Email links followed, by result.").Inc()
	r.Counter("wicket_email_links_total", `result="success",reason="verify"`, "Email links followed, by result.").Inc()
	r.Counter("wicket_email_requests_total", `kind="resend",reason="too_soon"`, "Requests for email links refused, by kind and reason.").Inc()
	for _, res := range []string{"confirmed", "refused"} {
		r.Counter("wicket_revalidations_total", `provider="corp",result="`+res+`"`,
			"Session revalidations by provider and result: confirmed, refused, failed (ended) or kept (inside the grace).").Inc()
	}
	r.Counter("wicket_sessions_ended_total", `reason="refresh_refused"`, "Sessions ended because the identity provider no longer vouched for them.").Inc()
	r.Counter("wicket_backchannel_logouts_total", `provider="corp",result="accepted"`,
		"Back-channel logout requests by provider and result: accepted or rejected.").Inc()
	r.Counter("wicket_saml_logouts_total", `provider="partner",initiator="idp",result="accepted"`,
		"SAML single logout messages by provider, initiator (idp or sp) and result.").Inc()
	for _, res := range []string{"unchanged", "metadata_unsigned"} {
		r.Counter("wicket_saml_metadata_refreshes_total", `provider="partner",result="`+res+`"`,
			"SAML metadata refreshes by provider and result: updated, unchanged, or the reason the copy was refused.").Inc()
	}

	// Audit shipping: cmd/authz/internal/part, for every subcommand that
	// ships its audit log to a sink.
	r.Counter("authz_audit_shipped_records_total", `log="node-1"`, "Audit records a sink acknowledged.").Add(212)
	r.Counter("authz_audit_ship_failures_total", `log="node-1"`, "Failed rounds of audit shipping; each is retried with backoff.").Inc()
	r.GaugeSeries("authz_audit_shipped_position", `log="node-1"`, "The sequence number of the last audit record a sink acknowledged.").Set(212)

	// toolgate: internal/agents/gateway and internal/agents/httpx, whose
	// prefix is "toolgate" for the gateway and "mcpfake" for the fake server.
	r.Gauge("toolgate_approvals_pending", "Approval requests awaiting a decision.", func() float64 { return 1 })
	r.Gauge("toolgate_approval_notifications_queued", "Approval webhook events waiting for delivery.", func() float64 { return 0 })
	for _, res := range []string{"delivered", "retried"} {
		r.Counter("toolgate_approval_notifications_total", `webhook="0",result="`+res+`"`,
			"Approval webhook deliveries by result: delivered, failed, dropped, retried.").Inc()
	}
	r.Gauge("toolgate_tools_quarantined", "Tools whose definition changed and awaits review.", func() float64 { return 0 })
	r.Gauge("toolgate_sessions_open", "Open legacy MCP sessions.", func() float64 { return 2 })
	r.Gauge("toolgate_audit_records", "Records in the audit log.", func() float64 { return 128 })
	for _, p := range []struct{ prefix, server, route string }{
		{"toolgate", "gateway", "/mcp"}, {"toolgate", "admin", "/metrics"}, {"mcpfake", "mcpfake", "/mcp"},
	} {
		r.Histogram(p.prefix+"_http_request_duration_seconds", fmt.Sprintf(`server=%q,route=%q`, p.server, p.route), "HTTP request latency.").Observe(5 * ms)
		r.Counter(p.prefix+"_http_requests_total", fmt.Sprintf(`server=%q,route=%q,code="%d"`, p.server, p.route, 200), "HTTP requests.").Inc()
	}
	r.Counter("toolgate_auth_failures_total", "", "Requests with a missing or invalid credential.").Inc()
	r.Counter("toolgate_rate_limited_total", `scope="agent"`, "Requests refused by a rate limit.").Inc()
	r.Counter("toolgate_rate_limited_total", `scope="tool"`, "Requests refused by a rate limit.").Inc()
	r.Counter("toolgate_upstream_errors_total", fmt.Sprintf(`upstream=%q,op="tools/list"`, "files"), "Failed upstream requests.").Inc()
	r.Counter("toolgate_upstream_errors_total", fmt.Sprintf(`upstream=%q,op="tools/call"`, "files"), "Failed upstream requests.").Inc()
	r.Counter("toolgate_tools_quarantined_total", "", "Tool definitions quarantined after a change.").Inc()
	for _, res := range []string{"allowed", "denied"} {
		r.Counter("toolgate_relationship_checks_total", `result="`+res+`"`, "Relationship checks made by tool rules, by result.").Inc()
	}
	r.Counter("toolgate_rule_limit_refusals_total", `rule_id="search-cap",limit="rate"`, "Calls refused by a tool rule's own rate limit or daily quota, by rule.").Inc()
	r.Counter("toolgate_shared_limits_fallbacks_total", `op="take"`, "Batches of rate-limit and quota takes a follower counted in its own memory because its leader did not answer.").Add(2)
	r.Counter("toolgate_admin_refusals_total", `route="/admin/approvals/{id}/approve"`, "Admin API requests refused for a missing role.").Inc()
	r.Counter("toolgate_admin_previous_token_total", `admin="carol"`, "Admin API requests authenticated by an administrator's previous token during its rotation overlap.").Inc()
	r.Counter("toolgate_admin_expired_token_total", `admin="carol"`, "Admin API requests refused because they carried an administrator's previous token after its overlap ended.").Inc()
	r.Collect([]GaugeFamily{
		{Name: "toolgate_rule_limit_agents", Help: "Agents holding state under a tool rule's limit: a rate bucket that is not full, or calls counted today."},
		{Name: "toolgate_rule_limit_exhausted", Help: "Agents that a tool rule's limit refuses now: less than one token in the rate bucket, or the daily quota used up."},
		{Name: "toolgate_rule_limit_daily_used", Help: "Calls counted today under a tool rule's daily quota, all agents together."},
	}, func(emit func(name, labels string, v float64)) {
		for _, l := range []string{"rate", "daily"} {
			emit("toolgate_rule_limit_agents", `rule_id="search-cap",limit="`+l+`"`, 3)
			emit("toolgate_rule_limit_exhausted", `rule_id="search-cap",limit="`+l+`"`, 1)
		}
		emit("toolgate_rule_limit_daily_used", `rule_id="search-cap"`, 40)
	})
	r.Counter("toolgate_audit_failures_total", "", "Audit records that could not be written.")
	r.Counter("toolgate_audit_records_total", fmt.Sprintf("event=%q", "tool.call"), "Audit records written.").Add(6)
	r.Counter("toolgate_tool_calls_total", fmt.Sprintf(`upstream="",tool="",outcome=%q`, "unknown_tool"), "Tool calls by outcome.").Inc()
	r.Counter("toolgate_tool_calls_total", fmt.Sprintf(`upstream=%q,tool=%q,outcome=%q`, "files", "read", "allowed"), "Tool calls by outcome.").Add(11)
	r.Counter("toolgate_redactions_total", "", "Secrets redacted from tool results.").Add(1)
	r.Counter("toolgate_resource_reads_total", fmt.Sprintf(`upstream=%q,outcome=%q`, "docs", "ok"), "Resource reads by outcome.").Add(3)
	r.Counter("toolgate_rate_limited_total", `scope="resource"`, "Requests refused by a rate limit.").Inc()
	r.Counter("toolgate_upstream_errors_total", fmt.Sprintf(`upstream=%q,op="resources/read"`, "docs"), "Failed upstream requests.").Inc()
	r.Counter("toolgate_prompt_gets_total", fmt.Sprintf(`upstream=%q,prompt=%q,outcome=%q`, "docs", "review", "ok"), "Prompt gets by outcome.").Add(2)
	r.Counter("toolgate_prompts_quarantined_total", "", "Prompt definitions quarantined after a change.").Inc()
	r.Gauge("toolgate_prompts_quarantined", "Prompts whose definition changed and awaits review.", func() float64 { return 1 })
	r.Counter("toolgate_stdio_exits_total", fmt.Sprintf(`upstream=%q`, "git"), "Stdio upstream processes that ended other than at shutdown.").Add(2)
	r.Counter("toolgate_list_changes_total", fmt.Sprintf(`upstream=%q,list=%q`, "git", "tools"),
		"List change announcements from upstreams, counting stdio restarts and notification streams opened again.").Add(3)
	r.Counter("toolgate_list_refreshes_total", fmt.Sprintf(`upstream=%q,list=%q`, "git", "tools"),
		"Upstream lists fetched again in the background after a list change.").Inc()
	r.Counter("toolgate_upstream_breaker_transitions_total", fmt.Sprintf(`upstream=%q,state=%q`, "files", "open"),
		"Changes of state of the upstreams' circuit breakers, by the state entered.").Add(2)
	r.Collect([]GaugeFamily{
		{Name: "toolgate_upstream_breaker_state", Help: "Each upstream's circuit breaker: 0 closed, 1 half-open (a probe is let through), 2 open (requests refused)."},
	}, func(emit func(name, labels string, v float64)) {
		emit("toolgate_upstream_breaker_state", `upstream="files"`, 2)
		emit("toolgate_upstream_breaker_state", `upstream="git"`, 0)
	})
	r.Counter("toolgate_policy_reloads_total", `result="rejected"`, "Policy reload attempts.")
	r.Counter("toolgate_policy_reloads_total", `result="applied"`, "Policy reload attempts.").Inc()
}
