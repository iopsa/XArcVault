// Command xarcvault is the single binary entry point. All server and CLI
// behaviour lives in internal/app.
package main

import "xarcvault/internal/app"

func main() {
	app.Run()
}
