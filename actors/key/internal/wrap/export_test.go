package wrap

// Info is what a wrap of the context is bound to, for the tests.
func Info(c Context) []byte { return c.info() }
