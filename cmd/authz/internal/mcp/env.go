package mcp

import (
	"fmt"
	"slices"
	"strings"

	pcfg "github.com/laiwf94/authz/internal/platform/config"
)

// The gateway's environment variables keep their toolgate names, so an
// existing deployment starts "authz mcp" unchanged, and each one is also
// accepted under the platform's AUTHZ_MCP_ prefix.
const (
	legacyPrefix = "TOOLGATE_"
	newPrefix    = "AUTHZ_MCP_"
)

// gatewayEnv lists the variable suffixes that have both names. Upstream
// credentials are not here: they are read under whatever name the config
// gives in credential_env.
var gatewayEnv = []string{
	"ADDR", "ADMIN_ADDR", "ADMIN_TOKEN", "CONFIG", "POLICY", "AUDIT_LOG", "AUDIT_KEY",
	"STATE_DIR", "SIGNING_KEYS", "ALLOWED_ORIGINS", "POLICY_POLL", "LOG_LEVEL",
	"TLS_CERT", "TLS_KEY", "TLS_CLIENT_CA", "DRAIN_DELAY", "DRAIN_TIMEOUT",
	"KEYS_FILE", "SIGNING_ROTATE_EVERY", "SIGNING_OVERLAP",
	"ADMIN_TOKEN_FILE", "AUDIT_KEY_FILE", "SIGNING_KEYS_FILE",
	"ADMIN_PREVIOUS_TOKEN", "ADMIN_PREVIOUS_TOKEN_FILE", "ADMIN_PREVIOUS_UNTIL",
	"AUDIT_KEY_ID", "AUDIT_PREVIOUS_KEYS", "AUDIT_PREVIOUS_KEYS_FILE",
}

// secretEnv lists the gateway's secrets. Each may instead be read from the
// file its _FILE variable names (TOOLGATE_ADMIN_TOKEN_FILE or
// AUTHZ_MCP_ADMIN_TOKEN_FILE), as a mounted secret is, and that file must
// pass pcfg.CheckSecretMode.
var secretEnv = []string{legacyPrefix + "ADMIN_TOKEN", legacyPrefix + "ADMIN_PREVIOUS_TOKEN", legacyPrefix + "AUDIT_KEY",
	legacyPrefix + "AUDIT_PREVIOUS_KEYS", legacyPrefix + "SIGNING_KEYS"}

// newSecretEnv lists the secrets new with the platform, which have only
// their AUTHZ_MCP_ name and so only its _FILE spelling.
var newSecretEnv = []string{newPrefix + "REPLICATION_KEYS"}

// withSecretFiles answers a lookup of each of secretEnv and newSecretEnv
// with the content of the file its _FILE variable names, read once now.
func withSecretFiles(getenv func(string) string) (func(string) string, error) {
	return pcfg.SecretFileEnv(getenv, append(slices.Clone(secretEnv), newSecretEnv...)...)
}

// compatEnv returns a getenv that answers each TOOLGATE_<suffix> lookup with
// AUTHZ_MCP_<suffix> when that is set and with TOOLGATE_<suffix> otherwise.
// Every other name passes through. Both names set to different values is an
// error rather than a silent choice, so a half-migrated deployment fails at
// start instead of running with the value the operator did not mean.
func compatEnv(getenv func(string) string, suffixes []string) (func(string) string, error) {
	known := make(map[string]string, 2*len(suffixes))
	var conflicts []string
	for _, s := range suffixes {
		old, cur := getenv(legacyPrefix+s), getenv(newPrefix+s)
		if old != "" && cur != "" && old != cur {
			conflicts = append(conflicts, newPrefix+s+" and "+legacyPrefix+s)
		}
		v := old
		if cur != "" {
			v = cur
		}
		known[legacyPrefix+s], known[newPrefix+s] = v, v
	}
	if len(conflicts) > 0 {
		return nil, fmt.Errorf("%s set to different values; unset one name of each pair", strings.Join(conflicts, ", "))
	}
	return func(k string) string {
		if v, ok := known[k]; ok {
			return v
		}
		return getenv(k)
	}, nil
}

// splitList returns the non-empty members of a comma-separated list,
// trimmed.
func splitList(v string) []string {
	var out []string
	for _, e := range strings.Split(v, ",") {
		if e = strings.TrimSpace(e); e != "" {
			out = append(out, e)
		}
	}
	return out
}

// aliasHint names the AUTHZ_MCP_ spelling of a TOOLGATE_ variable for error
// messages, so either name leads the operator to the setting.
func aliasHint(name string) string {
	if rest, ok := strings.CutPrefix(name, legacyPrefix); ok {
		return " (or " + newPrefix + rest + ")"
	}
	return ""
}
