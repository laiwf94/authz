// Package attacks is the product's attack corpus (#102): one table of
// attacks against sign-in (the sign-on gateway), checks (the
// authorization API) and tool calls (the MCP gateway), each run against
// the real component over HTTP and each naming the control that stops it.
//
// The package has no code of its own; everything is in its tests.
// corpus_test.go holds the classes, the controls (each anchored to the
// code that implements it, which the tests check still exists) and the
// rules every case must meet; signin_test.go, checks_test.go and
// tools_test.go hold the cases. Run it with
//
//	go test -v -run TestAttackCorpus ./test/attacks
//
// to see every case with the control that stopped it.
//
// report_test.go publishes the corpus: docs/ATTACKS.md lists every case
// and control, and the threat model in docs/DESIGN.md links each threat to
// its cases. Both are written from these tables, and TestAttackDocs fails
// when either is out of date; rewrite them with
//
//	go test ./test/attacks -run TestAttackDocs -update
package attacks
