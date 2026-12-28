//go:build race || secretscan

package gateway

// budgetsSkip says why the allocation budgets are not held in this build: the
// race detector makes sync.Pool drop a share of what it is given, and the
// secret scan reads every audit record the gateway writes, so both change the
// counts the budgets are for.
const budgetsSkip = "allocation budgets are measured without -race and -tags secretscan"
