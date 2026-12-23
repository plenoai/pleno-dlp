package crash

import (
	"fmt"
	"runtime/debug"
	"strings"
)

// Recover runs fn and converts a main-goroutine panic into a spooled
// "recovered" report followed by Exit(2). Because the panic is recovered, no
// runtime dump reaches the crash monitor and the crash is reported exactly
// once. The reprinted panic is this client's own output, so it carries the
// redacted message and stack of the report rather than the raw value.
// With EnvChild set it does nothing.
func (rt *Runtime) Recover(args []string, fn func() error) (err error) {
	if rt.Getenv(EnvChild) != "" {
		return fn()
	}
	defer func() {
		v := recover()
		if v == nil {
			return
		}
		report := rt.handle(KindRecovered, fmt.Sprintf("panic: %v", v), string(debug.Stack()), args).Report
		fmt.Fprintf(rt.Stderr, "%s\n\n%s\n", report.Message, strings.TrimRight(report.Stack, "\n"))
		rt.Exit(2)
	}()
	return fn()
}
