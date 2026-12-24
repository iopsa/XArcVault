package config

import "drivestash/internal/app/logsafe"

// errForLog / pathForLog render errors and filesystem
// paths for the application log without leaking raw
// values (round 39 low): config error text and journal
// paths can embed credential locations or secret-bearing
// filenames. Delegates to logsafe so refs match the
// drive/handlers rendering of the same value.
func errForLog(err error) string { return logsafe.ErrStatus(err) }

func pathForLog(path string) string { return logsafe.LogRef(path) }
