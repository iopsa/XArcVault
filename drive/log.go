package drive

import "log"

func logErr(msg string, args ...interface{}) {
	log.Printf("%s %v", msg, args)
}
