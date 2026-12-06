package check

import (
	"testing"

	"github.com/laiwf94/authz/internal/authn/config"
)

// TestOnlinePAR checks a provider's pushed authorization request metadata
// against the par setting (#88).
func TestOnlinePAR(t *testing.T) {
	_, m, o := onlineIdP(t, metaWith(map[string]any{"require_pushed_authorization_requests": true}))
	expect(t, run(t, m, o))
	provider(m, 0)["par"] = "never"
	expect(t, run(t, m, o), want{"$.providers[0].issuer", config.SeverityError,
		`provider requires pushed authorization requests (require_pushed_authorization_requests) and par is "never"`})

	_, m, o = onlineIdP(t, metaWith(map[string]any{"pushed_authorization_request_endpoint": nil}))
	provider(m, 0)["par"] = "always"
	expect(t, run(t, m, o), want{"$.providers[0].issuer", config.SeverityError,
		`par is "always" but the provider publishes no pushed_authorization_request_endpoint`})
}
