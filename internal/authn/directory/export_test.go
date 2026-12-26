package directory

// SetAfterHold makes SetSchema call fn between holding writes to the new
// schema and checking the records.
func SetAfterHold(d *Directory, fn func()) { d.afterHold = fn }
