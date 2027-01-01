package audit

import "sync"

// The payload schemas of the three tracks. Each event type is a struct: its
// json names are the payload's fields, and a field without omitempty is
// required (present and, for a string, not empty). Default registers them
// all. Event types of the authz and authn tracks are prefixed with the
// track; the agents track keeps toolgate's unprefixed names, so the logs
// toolgate wrote verify against these schemas unchanged.
//
// Envelope conventions: Actor is who caused the event, Subject what it acted
// on, Action the operation (see each type), Decision allow or deny.

// --- authz track (grantd, authz serve) ---

// SchemaWritten is a schema change. Envelope: actor (the API key or
// service), action "schema.write".
type SchemaWritten struct {
	Revision string `json:"revision"` // the zed token of the write
	SHA256   string `json:"sha256"`   // of the schema source
	Bytes    int    `json:"bytes"`
}

// RelationshipsWritten is one write request. Envelope: actor, action
// "relationships.write".
type RelationshipsWritten struct {
	Revision      string `json:"revision"`
	Touch         int    `json:"touch"`
	Create        int    `json:"create"`
	Delete        int    `json:"delete"`
	Preconditions int    `json:"preconditions"`
}

// CheckDecided is a decision record for one permission check. Envelope:
// subject (the resource, "document:readme"), action (the permission),
// decision.
type CheckDecided struct {
	Principal string `json:"principal"` // who was checked, "user:alice"
	Revision  string `json:"revision"`  // the zed token it was checked at
	Bulk      int    `json:"bulk,omitempty"`
	// Conditional marks a deny whose answer depended on caveat
	// parameters the check did not supply; Missing names them.
	Conditional bool     `json:"conditional,omitempty"`
	Missing     []string `json:"missing,omitempty"`
}

// --- authn track (wicket, authz gateway) ---

// LoginSucceeded is a completed sign-in. Envelope: actor (the user's
// subject), action "login", decision allow.
type LoginSucceeded struct {
	Provider string `json:"provider"`
	App      string `json:"app,omitempty"`
	Session  string `json:"session"` // the session ID, not the cookie
	Email    string `json:"email,omitempty"`
	ClientIP string `json:"client_ip,omitempty"`
}

// LoginFailed is a sign-in the identity provider or the response broke.
// Envelope: action "login", decision deny.
type LoginFailed struct {
	Reason   string `json:"reason"`
	Provider string `json:"provider,omitempty"`
	App      string `json:"app,omitempty"`
	ClientIP string `json:"client_ip,omitempty"`
	Error    string `json:"error,omitempty"`
}

// LoginRejected is a sign-in refused before it reached a provider.
// Envelope: action "login", decision deny.
type LoginRejected struct {
	Reason string `json:"reason"`
	App    string `json:"app,omitempty"`
}

// Logout is a session ended by its user. Envelope: actor, action "logout".
type Logout struct {
	Provider string `json:"provider,omitempty"`
	Session  string `json:"session"`
}

// LogoutRejected is a logout that failed its CSRF check, or a back-channel
// logout token that failed validation. Envelope: action "logout", decision
// deny. A request from the sessions page to end a session that failed its
// CSRF check is one too, with action "session.revoke".
type LogoutRejected struct {
	Reason  string `json:"reason"`
	Session string `json:"session,omitempty"`
	// Provider is set for a back-channel logout token the provider (or
	// someone posing as it) sent.
	Provider string `json:"provider,omitempty"`
}

// SessionRevoked is an administrator ending sessions, or a user ending one
// of their own from the sessions page (By "user"). Envelope: actor (the
// administrator or the user's subject), subject (the session or user),
// action "session.revoke".
type SessionRevoked struct {
	Session  string `json:"session,omitempty"`
	Provider string `json:"provider,omitempty"`
	Count    int    `json:"count,omitempty"`
	By       string `json:"by"`
}

// SessionEnded is a session the identity provider ended: a refused or
// failed revalidation, or a back-channel logout. Envelope: actor (the user's subject), subject (the
// session), action "session.end".
type SessionEnded struct {
	Provider string `json:"provider"`
	Session  string `json:"session"`
	Reason   string `json:"reason"` // refresh_refused, refresh_failed, backchannel_logout, ...
}

// AccessDenied is a forward-auth request refused by an application's
// policy. Envelope: actor (the user's or token's subject), subject (the
// application), action "access", decision deny.
type AccessDenied struct {
	Reason   string `json:"reason"`
	App      string `json:"app,omitempty"`
	Host     string `json:"host,omitempty"`
	Provider string `json:"provider,omitempty"`
	Session  string `json:"session,omitempty"`
	// ClientID is the client of an access token refused by the policy
	// (#85); a session's request has none.
	ClientID string `json:"client_id,omitempty"`
}

// ConfigLoaded is a configuration (re)load. Envelope: action "config.load".
type ConfigLoaded struct {
	Providers int `json:"providers"`
	Apps      int `json:"apps"`
}

// ConfigLoadFailed is a rejected configuration. Envelope: action
// "config.load".
type ConfigLoadFailed struct {
	Error string `json:"error"`
}

// TenantConfigWritten is a write to a tenant's own configuration objects
// through the admin API: a provider or an app stored or removed, or the
// whole set replaced. Envelope: tenant, actor "admin", subject
// "provider:<id>", "app:<id>" or "config", action "tenant_config.put",
// "tenant_config.delete" or "tenant_config.replace".
type TenantConfigWritten struct {
	Kind     string `json:"kind"`         // provider, app or config
	ID       string `json:"id,omitempty"` // none for config
	Revision uint64 `json:"revision"`
}

// TenantConfigRejected is a write to a tenant's configuration objects
// the admin API refused: the objects after it do not compose with the
// file, or the object to delete does not exist. Envelope as for
// TenantConfigWritten, decision deny.
type TenantConfigRejected struct {
	Kind   string `json:"kind"`
	ID     string `json:"id,omitempty"`
	Reason string `json:"reason"`          // invalid_config, not_found
	Error  string `json:"error,omitempty"` // the problems, for invalid_config
}

// DirectoryWritten is a change to a tenant's user directory through the
// admin API. Kind is user, group, member, password or password_policy.
// Envelope: tenant, actor "admin", subject "user:<id>", "group:<id>" (the
// group a member is added to or removed from) or "tenant:<id>" (for the
// tenant's password policy), action "directory_<kind>.<op>".
type DirectoryWritten struct {
	Kind string `json:"kind"` // user, group, member, password, password_policy
	ID   string `json:"id"`
	// Op is create, update or delete for a user or a group; add or
	// remove for a member; set, import or remove for a password; set or
	// remove for a password policy.
	Op string `json:"op"`
	// Member is the member added or removed, "user:<id>" or
	// "group:<id>".
	Member string `json:"member,omitempty"`
	// Algorithm is an imported password's hash algorithm; never the
	// hash.
	Algorithm string `json:"algorithm,omitempty"`
}

// DirectoryRequestRejected is a change to a tenant's user directory the
// admin API refused. Envelope as for DirectoryWritten, decision deny.
type DirectoryRequestRejected struct {
	Kind   string `json:"kind"`
	ID     string `json:"id,omitempty"`
	Op     string `json:"op"`
	Reason string `json:"reason"` // invalid_argument, not_found, already_exists, password_too_short, ...
	Error  string `json:"error,omitempty"`
}

// UserRegistered is a user who made their own account on a password
// provider's registration form. Envelope: tenant, actor the new user's
// ID, subject "user:<id>", action "register", decision allow.
type UserRegistered struct {
	Provider string `json:"provider"`
	App      string `json:"app,omitempty"`
	// Consents are the documents the user accepted, "<id>@<version>".
	Consents []string `json:"consents,omitempty"`
	// Challenges are the bot checks the form passed, such as
	// "honeypot" and "turnstile".
	Challenges []string `json:"challenges,omitempty"`
	ClientIP   string   `json:"client_ip,omitempty"`
}

// RegistrationRejected is a registration form the gateway refused.
// Envelope: tenant, subject "app:<id>" (or none), action "register",
// decision deny.
type RegistrationRejected struct {
	Reason   string `json:"reason"` // username_taken, challenge_honeypot, password_too_short, consent_missing, ...
	Provider string `json:"provider,omitempty"`
	App      string `json:"app,omitempty"`
	// Field is the form field the refusal is about, when there is one.
	Field    string `json:"field,omitempty"`
	ClientIP string `json:"client_ip,omitempty"`
	Error    string `json:"error,omitempty"`
}

// EmailConfirmed is an email link a directory user followed: an address
// verified, or the user moved to a new address it proved it holds.
// Envelope: tenant, actor the user's ID, subject "user:<id>", action
// "email.verify" or "email.change", decision allow.
type EmailConfirmed struct {
	Purpose string `json:"purpose"` // verify, change
	Email   string `json:"email"`
	// Previous is the address a change moved the user from.
	Previous string `json:"previous,omitempty"`
	ClientIP string `json:"client_ip,omitempty"`
}

// EmailRequestRejected is an email link refused when followed, or a
// request for one refused: a verification link resent too soon, a
// change of address asked with a wrong password, or a reset or magic
// link asked too often from one address. Envelope: tenant, actor the
// user's ID when known, subject "user:<id>" when known, action
// "email.verify", "email.change", "email.resend", "email.reset" or
// "email.magic", decision deny.
type EmailRequestRejected struct {
	Kind     string `json:"kind"`   // verify, change, resend, reset, magic
	Reason   string `json:"reason"` // invalid_link, link_expired, email_stale, email_taken, too_soon, bad_credentials, ...
	ClientIP string `json:"client_ip,omitempty"`
	Error    string `json:"error,omitempty"`
}

// PasswordReset is a password a directory user chose with a reset link
// mailed to its address. Envelope: tenant, actor the user's ID, subject
// "user:<id>", action "password.reset", decision allow.
type PasswordReset struct {
	Provider string `json:"provider"`
	// Sessions is how many of the user's sessions the reset ended.
	Sessions int    `json:"sessions"`
	ClientIP string `json:"client_ip,omitempty"`
}

// OrgMemberWritten is a change to an organization's members through the
// admin API: a member stored with exactly Roles, or removed. Envelope:
// tenant "tenant/org", actor "admin", subject "member:<provider>/<sub>",
// action "org_member.put" or "org_member.remove".
type OrgMemberWritten struct {
	Provider string   `json:"provider"`
	Subject  string   `json:"sub"`
	Op       string   `json:"op"` // put, remove
	Roles    []string `json:"roles,omitempty"`
}

// OrgInvitationWritten is an invitation to an organization made or
// revoked through the admin API. Envelope: tenant "tenant/org", actor
// "admin", subject "invitation:<id>", action "org_invitation.create" or
// "org_invitation.revoke".
type OrgInvitationWritten struct {
	ID      string   `json:"id"`
	Op      string   `json:"op"` // create, revoke
	Email   string   `json:"email,omitempty"`
	Roles   []string `json:"roles,omitempty"`
	Expires int64    `json:"expires,omitempty"` // Unix seconds
}

// OrgInvitationAccepted is a signed-in user accepting an invitation on
// the organization's accept page. Roles are the member's roles after it.
// Envelope: tenant "tenant/org", actor the user's subject, subject
// "invitation:<id>", action "org_invitation.accept", decision allow.
type OrgInvitationAccepted struct {
	ID       string   `json:"id"`
	Provider string   `json:"provider"`
	Email    string   `json:"email,omitempty"`
	Roles    []string `json:"roles,omitempty"`
}

// OrgRequestRejected is a refused change to an organization: an admin
// write to its members or invitations (kind member or invitation), or an
// acceptance on its accept page (kind accept). Envelope as for the
// change, decision deny; an acceptance whose user is not yet known has
// no actor.
type OrgRequestRejected struct {
	Kind     string `json:"kind"`
	ID       string `json:"id,omitempty"` // invitation ID, or provider/sub of a member
	Reason   string `json:"reason"`
	Provider string `json:"provider,omitempty"`
	Error    string `json:"error,omitempty"`
}

// --- agents track (toolgate, authz mcp) ---

// ToolCall is one stage of a tool call: refused, started or completed.
type ToolCall struct {
	Agent         string `json:"agent"`
	Owner         string `json:"owner,omitempty"`
	Auth          string `json:"auth"`
	KeyID         string `json:"key_id,omitempty"`
	RequestedTool string `json:"requested_tool,omitempty"` // a refused name, cut short
	Upstream      string `json:"upstream,omitempty"`
	Tool          string `json:"tool,omitempty"`
	ArgsHMAC      string `json:"args_hmac,omitempty"`
	// ArgsKey names the key ArgsHMAC is under, when the gateway names it.
	ArgsKey          string `json:"args_key,omitempty"`
	ArgsPreview      string `json:"args_preview,omitempty"`
	Policy           string `json:"policy,omitempty"`
	Protocol         string `json:"protocol,omitempty"`
	RuleID           string `json:"rule_id,omitempty"`
	ConstraintRuleID string `json:"constraint_rule_id,omitempty"`
	// Checks are the relationship checks the decision asked, each
	// "resource#permission@subject: outcome".
	Checks        []string `json:"checks,omitempty"`
	Reason        string   `json:"reason,omitempty"`
	ApprovalID    string   `json:"approval_id,omitempty"`
	Decision      string   `json:"decision"`
	Stage         string   `json:"stage"`
	Outcome       string   `json:"outcome,omitempty"`
	LatencyMS     int64    `json:"latency_ms,omitempty"`
	ResponseBytes int      `json:"response_bytes,omitempty"`
	Redactions    int      `json:"redactions,omitempty"`
	// Result is what a rule with deny patterns in its output block did
	// with what the upstream sent: allow, redact (redacted or truncated)
	// or refuse; ResultPattern names the deny pattern behind a refusal.
	Result        string `json:"result,omitempty"`
	ResultPattern string `json:"result_pattern,omitempty"`
	Truncated     bool   `json:"truncated,omitempty"`
	UpstreamCode  int    `json:"upstream_code,omitempty"`
	Error         string `json:"error,omitempty"`
	RequestID     string `json:"request_id,omitempty"`
}

// ResourceRead is one stage of a resources/read: refused, started or
// completed. The URI is cut to 512 bytes.
type ResourceRead struct {
	Agent            string `json:"agent"`
	Owner            string `json:"owner,omitempty"`
	Auth             string `json:"auth"`
	KeyID            string `json:"key_id,omitempty"`
	Upstream         string `json:"upstream,omitempty"`
	URI              string `json:"uri"`
	Policy           string `json:"policy,omitempty"`
	Protocol         string `json:"protocol,omitempty"`
	RuleID           string `json:"rule_id,omitempty"`
	ConstraintRuleID string `json:"constraint_rule_id,omitempty"`
	Reason           string `json:"reason,omitempty"`
	Decision         string `json:"decision"`
	Stage            string `json:"stage"`
	Outcome          string `json:"outcome,omitempty"`
	LatencyMS        int64  `json:"latency_ms,omitempty"`
	ResponseBytes    int    `json:"response_bytes,omitempty"`
	Redactions       int    `json:"redactions,omitempty"`
	// Withheld counts content items the upstream returned for other URIs
	// that the agent may not read; they were dropped.
	Withheld      int    `json:"withheld,omitempty"`
	Result        string `json:"result,omitempty"`
	ResultPattern string `json:"result_pattern,omitempty"`
	Truncated     bool   `json:"truncated,omitempty"`
	UpstreamCode  int    `json:"upstream_code,omitempty"`
	Error         string `json:"error,omitempty"`
	RequestID     string `json:"request_id,omitempty"`
}

// PromptGet is one stage of a prompts/get: refused, started or completed.
// Arguments are kept only as an HMAC, as a tool call's are.
type PromptGet struct {
	Agent           string `json:"agent"`
	Owner           string `json:"owner,omitempty"`
	Auth            string `json:"auth"`
	KeyID           string `json:"key_id,omitempty"`
	Upstream        string `json:"upstream,omitempty"`
	Prompt          string `json:"prompt,omitempty"`
	RequestedPrompt string `json:"requested_prompt,omitempty"`
	ArgsHMAC        string `json:"args_hmac,omitempty"`
	// ArgsKey names the key ArgsHMAC is under, when the gateway names it.
	ArgsKey          string `json:"args_key,omitempty"`
	Policy           string `json:"policy,omitempty"`
	Protocol         string `json:"protocol,omitempty"`
	RuleID           string `json:"rule_id,omitempty"`
	ConstraintRuleID string `json:"constraint_rule_id,omitempty"`
	Reason           string `json:"reason,omitempty"`
	Decision         string `json:"decision"`
	Stage            string `json:"stage"`
	Outcome          string `json:"outcome,omitempty"`
	LatencyMS        int64  `json:"latency_ms,omitempty"`
	ResponseBytes    int    `json:"response_bytes,omitempty"`
	Redactions       int    `json:"redactions,omitempty"`
	Result           string `json:"result,omitempty"`
	ResultPattern    string `json:"result_pattern,omitempty"`
	Truncated        bool   `json:"truncated,omitempty"`
	UpstreamCode     int    `json:"upstream_code,omitempty"`
	Error            string `json:"error,omitempty"`
	RequestID        string `json:"request_id,omitempty"`
}

// ApprovalRequested is a call held for a human.
type ApprovalRequested struct {
	ApprovalID  string `json:"approval_id"`
	Agent       string `json:"agent"`
	Tool        string `json:"tool"`
	RuleID      string `json:"rule_id,omitempty"`
	ArgsHMAC    string `json:"args_hmac,omitempty"`
	ArgsKey     string `json:"args_key,omitempty"`
	ArgsPreview string `json:"args_preview,omitempty"`
	// ApprovalsRequired is set when the call needs more than one approval.
	ApprovalsRequired int    `json:"approvals_required,omitempty"`
	RequestID         string `json:"request_id,omitempty"`
}

// ApprovalDecided is a human's answer to an approval request.
type ApprovalDecided struct {
	ApprovalID string `json:"approval_id"`
	// Decision is approved, denied, or partially_approved: one of several
	// approvals a request needs, with more to come.
	Decision   string `json:"decision"`
	By         string `json:"by,omitempty"` // the administrator who decided; empty for the break-glass admin token
	Agent      string `json:"agent"`
	Tool       string `json:"tool"`
	ArgsSHA256 string `json:"args_sha256"`
	Note       string `json:"note,omitempty"`
	ExpiresAt  string `json:"expires_at"`
	// Approvals and ApprovalsRequired are set on a request that needs
	// more than one approval: how many it has, and how many it needs.
	Approvals         int    `json:"approvals,omitempty"`
	ApprovalsRequired int    `json:"approvals_required,omitempty"`
	RequestID         string `json:"request_id,omitempty"`
}

// ToolApproved is an administrator trusting a changed tool definition.
type ToolApproved struct {
	Tool      string `json:"tool"`
	Hash      string `json:"hash"`
	RequestID string `json:"request_id,omitempty"`
}

// ToolQuarantined is a tool whose definition changed.
type ToolQuarantined struct {
	Tool        string `json:"tool"`
	TrustedHash string `json:"trusted_hash"`
	NewHash     string `json:"new_hash"`
	RequestID   string `json:"request_id,omitempty"`
}

// PromptApproved is an administrator trusting a changed prompt definition.
type PromptApproved struct {
	Prompt    string `json:"prompt"`
	Hash      string `json:"hash"`
	RequestID string `json:"request_id,omitempty"`
}

// PromptQuarantined is a prompt whose definition changed.
type PromptQuarantined struct {
	Prompt      string `json:"prompt"`
	TrustedHash string `json:"trusted_hash"`
	NewHash     string `json:"new_hash"`
	RequestID   string `json:"request_id,omitempty"`
}

// PolicyApplied is a policy (re)load that took effect.
type PolicyApplied struct {
	Previous  string `json:"previous,omitempty"`
	Current   string `json:"current"`
	RequestID string `json:"request_id,omitempty"`
}

// PolicyRejected is a policy reload that failed; the previous one stays.
type PolicyRejected struct {
	Previous  string `json:"previous,omitempty"`
	Current   string `json:"current,omitempty"`
	Error     string `json:"error"`
	RequestID string `json:"request_id,omitempty"`
}

// StaticKeyCreated is an administrator issuing a static agent key. KeyID
// is the key's id (keys.StaticKeyID), never the key.
type StaticKeyCreated struct {
	Agent     string `json:"agent"`
	KeyID     string `json:"key_id"`
	Version   uint64 `json:"version"` // of the key set after the change
	RequestID string `json:"request_id,omitempty"`
}

// StaticKeyRotated is an administrator replacing a static agent key: the
// old key verifies until Until, the new one from now.
type StaticKeyRotated struct {
	Agent     string `json:"agent"`
	KeyID     string `json:"key_id"`
	Source    string `json:"source"` // of the old key: config or issued
	NewKeyID  string `json:"new_key_id"`
	Until     string `json:"until"`
	Version   uint64 `json:"version"`
	RequestID string `json:"request_id,omitempty"`
}

// StaticKeyRevoked is an administrator revoking a static agent key.
type StaticKeyRevoked struct {
	Agent     string `json:"agent"`
	KeyID     string `json:"key_id"`
	Source    string `json:"source"`
	Version   uint64 `json:"version"`
	RequestID string `json:"request_id,omitempty"`
}

// Event types.
const (
	EventSchemaWritten        = "authz.schema_written"
	EventRelationshipsWritten = "authz.relationships_written"
	EventCheckDecided         = "authz.check_decided"

	EventLoginSucceeded   = "authn.login_succeeded"
	EventLoginFailed      = "authn.login_failed"
	EventLoginRejected    = "authn.login_rejected"
	EventLogout           = "authn.logout"
	EventLogoutRejected   = "authn.logout_rejected"
	EventSessionRevoked   = "authn.session_revoked"
	EventSessionEnded     = "authn.session_ended"
	EventAccessDenied     = "authn.access_denied"
	EventConfigLoaded     = "authn.config_loaded"
	EventConfigLoadFailed = "authn.config_load_failed"

	EventTenantConfigWritten   = "authn.tenant_config_written"
	EventTenantConfigRejected  = "authn.tenant_config_rejected"
	EventOrgMemberWritten      = "authn.org_member_written"
	EventOrgInvitationWritten  = "authn.org_invitation_written"
	EventOrgInvitationAccepted = "authn.org_invitation_accepted"
	EventOrgRequestRejected    = "authn.org_request_rejected"
	EventDirectoryWritten      = "authn.directory_written"
	EventDirectoryRejected     = "authn.directory_request_rejected"
	EventUserRegistered        = "authn.user_registered"
	EventRegistrationRejected  = "authn.registration_rejected"
	EventEmailConfirmed        = "authn.email_confirmed"
	EventEmailRejected         = "authn.email_request_rejected"
	EventPasswordReset         = "authn.password_reset"

	EventToolCall          = "tool_call"
	EventResourceRead      = "resource_read"
	EventApprovalRequested = "approval_requested"
	EventApprovalDecided   = "approval_decided"
	EventToolApproved      = "tool_approved"
	EventToolQuarantined   = "tool_quarantined"
	EventPromptGet         = "prompt_get"
	EventPromptApproved    = "prompt_approved"
	EventPromptQuarantined = "prompt_quarantined"
	EventPolicyApplied     = "policy_applied"
	EventPolicyRejected    = "policy_rejected"
	EventStaticKeyCreated  = "static_key_created"
	EventStaticKeyRotated  = "static_key_rotated"
	EventStaticKeyRevoked  = "static_key_revoked"
)

func (SchemaWritten) AuditEvent() string            { return EventSchemaWritten }
func (RelationshipsWritten) AuditEvent() string     { return EventRelationshipsWritten }
func (CheckDecided) AuditEvent() string             { return EventCheckDecided }
func (LoginSucceeded) AuditEvent() string           { return EventLoginSucceeded }
func (LoginFailed) AuditEvent() string              { return EventLoginFailed }
func (LoginRejected) AuditEvent() string            { return EventLoginRejected }
func (Logout) AuditEvent() string                   { return EventLogout }
func (LogoutRejected) AuditEvent() string           { return EventLogoutRejected }
func (SessionRevoked) AuditEvent() string           { return EventSessionRevoked }
func (SessionEnded) AuditEvent() string             { return EventSessionEnded }
func (AccessDenied) AuditEvent() string             { return EventAccessDenied }
func (ConfigLoaded) AuditEvent() string             { return EventConfigLoaded }
func (ConfigLoadFailed) AuditEvent() string         { return EventConfigLoadFailed }
func (TenantConfigWritten) AuditEvent() string      { return EventTenantConfigWritten }
func (TenantConfigRejected) AuditEvent() string     { return EventTenantConfigRejected }
func (OrgMemberWritten) AuditEvent() string         { return EventOrgMemberWritten }
func (OrgInvitationWritten) AuditEvent() string     { return EventOrgInvitationWritten }
func (OrgInvitationAccepted) AuditEvent() string    { return EventOrgInvitationAccepted }
func (OrgRequestRejected) AuditEvent() string       { return EventOrgRequestRejected }
func (DirectoryWritten) AuditEvent() string         { return EventDirectoryWritten }
func (DirectoryRequestRejected) AuditEvent() string { return EventDirectoryRejected }
func (UserRegistered) AuditEvent() string           { return EventUserRegistered }
func (RegistrationRejected) AuditEvent() string     { return EventRegistrationRejected }
func (EmailConfirmed) AuditEvent() string           { return EventEmailConfirmed }
func (EmailRequestRejected) AuditEvent() string     { return EventEmailRejected }
func (PasswordReset) AuditEvent() string            { return EventPasswordReset }
func (ToolCall) AuditEvent() string                 { return EventToolCall }
func (ResourceRead) AuditEvent() string             { return EventResourceRead }
func (ApprovalRequested) AuditEvent() string        { return EventApprovalRequested }
func (ApprovalDecided) AuditEvent() string          { return EventApprovalDecided }
func (ToolApproved) AuditEvent() string             { return EventToolApproved }
func (ToolQuarantined) AuditEvent() string          { return EventToolQuarantined }
func (PromptGet) AuditEvent() string                { return EventPromptGet }
func (PromptApproved) AuditEvent() string           { return EventPromptApproved }
func (PromptQuarantined) AuditEvent() string        { return EventPromptQuarantined }
func (PolicyApplied) AuditEvent() string            { return EventPolicyApplied }
func (PolicyRejected) AuditEvent() string           { return EventPolicyRejected }
func (StaticKeyCreated) AuditEvent() string         { return EventStaticKeyCreated }
func (StaticKeyRotated) AuditEvent() string         { return EventStaticKeyRotated }
func (StaticKeyRevoked) AuditEvent() string         { return EventStaticKeyRevoked }

// Defs are the definitions Default registers, in track order.
func Defs() []Def {
	return []Def{
		{TrackAuthz, SchemaWritten{}, NeedActor | NeedAction},
		{TrackAuthz, RelationshipsWritten{}, NeedActor | NeedAction},
		{TrackAuthz, CheckDecided{}, NeedSubject | NeedAction | NeedDecision},

		{TrackAuthn, LoginSucceeded{}, NeedActor | NeedAction | NeedDecision},
		{TrackAuthn, LoginFailed{}, NeedAction | NeedDecision},
		{TrackAuthn, LoginRejected{}, NeedAction | NeedDecision},
		{TrackAuthn, Logout{}, NeedActor | NeedAction},
		{TrackAuthn, LogoutRejected{}, NeedAction | NeedDecision},
		{TrackAuthn, SessionRevoked{}, NeedActor | NeedSubject | NeedAction},
		{TrackAuthn, SessionEnded{}, NeedActor | NeedSubject | NeedAction},
		{TrackAuthn, AccessDenied{}, NeedSubject | NeedAction | NeedDecision},
		{TrackAuthn, ConfigLoaded{}, NeedAction},
		{TrackAuthn, ConfigLoadFailed{}, NeedAction},
		{TrackAuthn, TenantConfigWritten{}, NeedActor | NeedSubject | NeedAction},
		{TrackAuthn, TenantConfigRejected{}, NeedActor | NeedSubject | NeedAction | NeedDecision},
		{TrackAuthn, OrgMemberWritten{}, NeedActor | NeedSubject | NeedAction},
		{TrackAuthn, OrgInvitationWritten{}, NeedActor | NeedSubject | NeedAction},
		{TrackAuthn, OrgInvitationAccepted{}, NeedActor | NeedSubject | NeedAction | NeedDecision},
		{TrackAuthn, OrgRequestRejected{}, NeedSubject | NeedAction | NeedDecision},
		{TrackAuthn, DirectoryWritten{}, NeedActor | NeedSubject | NeedAction},
		{TrackAuthn, DirectoryRequestRejected{}, NeedActor | NeedSubject | NeedAction | NeedDecision},
		{TrackAuthn, UserRegistered{}, NeedActor | NeedSubject | NeedAction | NeedDecision},
		{TrackAuthn, RegistrationRejected{}, NeedAction | NeedDecision},
		{TrackAuthn, EmailConfirmed{}, NeedActor | NeedSubject | NeedAction | NeedDecision},
		{TrackAuthn, EmailRequestRejected{}, NeedAction | NeedDecision},
		{TrackAuthn, PasswordReset{}, NeedActor | NeedSubject | NeedAction | NeedDecision},

		// toolgate's records carry no envelope.
		{TrackAgents, ToolCall{}, 0},
		{TrackAgents, ResourceRead{}, 0},
		{TrackAgents, ApprovalRequested{}, 0},
		{TrackAgents, ApprovalDecided{}, 0},
		{TrackAgents, ToolApproved{}, 0},
		{TrackAgents, ToolQuarantined{}, 0},
		{TrackAgents, PromptGet{}, 0},
		{TrackAgents, PromptApproved{}, 0},
		{TrackAgents, PromptQuarantined{}, 0},
		{TrackAgents, PolicyApplied{}, 0},
		{TrackAgents, PolicyRejected{}, 0},
		{TrackAgents, StaticKeyCreated{}, 0},
		{TrackAgents, StaticKeyRotated{}, 0},
		{TrackAgents, StaticKeyRevoked{}, 0},

		// The log's own records (rotate.go).
		{TrackAudit, SegmentStarted{}, NeedAction},
	}
}

var defaultSchemas = sync.OnceValue(func() *Schemas {
	s, err := NewSchemas(Defs()...)
	if err != nil {
		panic(err)
	}
	return s
})

// Default returns the platform's event types: every track's payloads.
func Default() *Schemas { return defaultSchemas() }
