// Command xarchive is the single binary entry point. All server and CLI
// behaviour lives in internal/app.
package main

import "xarchive/internal/app"

func main() {
	app.Run()
}
