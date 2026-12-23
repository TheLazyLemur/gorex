//go:build !unix

package rex

// fsCase has no fifos and modes to try rex.fs with here.
func fsCase() cliCase { return e("return 'rex.fs: a fixture folder needs a Unix system'") }
