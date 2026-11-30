package gateway

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/laiwf94/authz/internal/agents/approval"
	"github.com/laiwf94/authz/internal/agents/egress"
	"github.com/laiwf94/authz/internal/platform/metrics"
)

// MaxWebhooks bounds approvals.webhooks.
const MaxWebhooks = 8

// WebhookConfig is one receiver of signed approval events
// (approval.NotifierConfig):
//
//	{"url": "https://hooks.example.com/toolgate",
//	 "secret_env": "TOOLGATE_WEBHOOK_SECRET",
//	 "events": ["approval.requested"], "include_arguments": false}
type WebhookConfig struct {
	URL string `json:"url"`
	// SecretEnv names the environment variable holding the signing
	// secret, at least 32 bytes.
	SecretEnv string `json:"secret_env"`
	// PreviousSecretEnv, while a secret is rotated, names the old one:
	// deliveries carry a signature under each until it is removed.
	PreviousSecretEnv string `json:"previous_secret_env"`
	// Events are the event types sent; empty sends every type.
	Events []string `json:"events"`
	// IncludeArguments sends the call's canonical arguments; without it
	// an event carries only their SHA-256.
	IncludeArguments bool `json:"include_arguments"`
	// PrivateNetworks are the addresses or ranges outside the public
	// internet the delivery may connect to; every other non-public
	// address is refused.
	PrivateNetworks []string `json:"private_networks"`
	// CAFile is a PEM bundle that replaces the system's trusted CAs.
	CAFile string `json:"ca_file"`

	secrets [][]byte
}

// checkWebhooks validates approvals.webhooks and, with getenv, reads
// their secrets.
func checkWebhooks(list []WebhookConfig, getenv func(string) string) error {
	if len(list) > MaxWebhooks {
		return fmt.Errorf("approvals.webhooks: at most %d", MaxWebhooks)
	}
	seen := map[string]bool{}
	for i := range list {
		if err := list[i].check(getenv); err != nil {
			return fmt.Errorf("approvals.webhooks[%d]: %w", i, err)
		}
		if seen[list[i].URL] {
			return fmt.Errorf("approvals.webhooks[%d]: url %q is configured twice", i, list[i].URL)
		}
		seen[list[i].URL] = true
	}
	return nil
}

func (w *WebhookConfig) check(getenv func(string) string) error {
	if err := approval.CheckWebhookURL(w.URL); err != nil {
		return fmt.Errorf("url %s", err)
	}
	if w.SecretEnv == "" {
		return errors.New("secret_env is required")
	}
	for _, t := range w.Events {
		if !approvalEvent(t) {
			return fmt.Errorf("unknown event %q", t)
		}
	}
	if len(w.PrivateNetworks) > MaxPrivateNetworks {
		return fmt.Errorf("private_networks has more than %d entries", MaxPrivateNetworks)
	}
	if _, err := egress.ParseAllow(w.PrivateNetworks); err != nil {
		return fmt.Errorf("private_networks: %s", strings.TrimPrefix(err.Error(), "egress: "))
	}
	if getenv == nil {
		return nil
	}
	w.secrets = nil
	for _, env := range []string{w.SecretEnv, w.PreviousSecretEnv} {
		if env == "" {
			continue
		}
		s := getenv(env)
		if len(s) < approval.MinSecretBytes {
			return fmt.Errorf("environment variable %s must hold at least %d bytes", env, approval.MinSecretBytes)
		}
		w.secrets = append(w.secrets, []byte(s))
	}
	return nil
}

func approvalEvent(t string) bool {
	for _, e := range approval.EventTypes {
		if string(e) == t {
			return true
		}
	}
	return false
}

// startWebhooks starts a notifier per configured webhook.
func (g *Gateway) startWebhooks() error {
	for i, w := range g.cfg.Approvals.Webhooks {
		if len(w.secrets) == 0 {
			return fmt.Errorf("gateway: approvals.webhooks[%d]: the signing secret was not read (ParseConfig without getenv)", i)
		}
		ca, _, err := IssuerConfig{CAFile: w.CAFile}.ReadCA()
		if err != nil {
			return fmt.Errorf("gateway: approvals.webhooks[%d]: %w", i, err)
		}
		allow, _ := egress.ParseAllow(w.PrivateNetworks) // checked by ParseConfig
		events := make([]approval.EventType, len(w.Events))
		for j, t := range w.Events {
			events[j] = approval.EventType(t)
		}
		hook := strconv.Itoa(i)
		n, err := approval.NewNotifier(approval.NotifierConfig{URL: w.URL, Secrets: w.secrets, Events: events,
			IncludeArguments: w.IncludeArguments, Guard: egress.New(allow...), RootCAs: ca, Log: g.log, Now: g.now,
			OnResult: func(result string) {
				g.count("toolgate_approval_notifications_total", metrics.Labels("webhook", hook, "result", result),
					"Approval webhook deliveries by result: delivered, failed, dropped, retried.")
			}})
		if err != nil {
			return fmt.Errorf("gateway: approvals.webhooks[%d]: %w", i, err)
		}
		g.notifiers = append(g.notifiers, n)
	}
	if len(g.notifiers) > 0 {
		g.m.Gauge("toolgate_approval_notifications_queued", "Approval webhook events waiting for delivery.", func() float64 {
			n := 0
			for _, nt := range g.notifiers {
				n += nt.Queued()
			}
			return float64(n)
		})
	}
	return nil
}

// notify sends an event about q to every webhook. It never blocks.
func (g *Gateway) notify(t approval.EventType, q approval.Request, actor string) {
	if len(g.notifiers) == 0 {
		return
	}
	e := approval.NewEvent(t, q, actor, g.now())
	for _, n := range g.notifiers {
		n.Enqueue(e)
	}
}

// webhookDrain bounds how long Close delivers queued events.
const webhookDrain = 5 * time.Second

func (g *Gateway) stopWebhooks() error {
	ctx, cancel := context.WithTimeout(context.Background(), webhookDrain)
	defer cancel()
	var errs []error
	for _, n := range g.notifiers {
		if err := n.Close(ctx); err != nil {
			errs = append(errs, fmt.Errorf("approval webhook %s: %d events undelivered: %w", n.URL(), n.Queued(), err))
		}
	}
	return errors.Join(errs...)
}
