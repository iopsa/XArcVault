package crypto

import (
	"testing"
	"time"
)

// A bcrypt hash with cost outside 4-16 is rejected by dummy compare,
// never by comparing against the real (cost-31) hash.
func TestCompareHashPasswordRejectsOutOfRangeCost(t *testing.T) {
	for _, hash := range []string{
		"$2a$31$abcdefghijklmnopqrstuuVZp6FqJ0J0J0J0J0J0J0J0J0J0J0J",
		"$2a$17$abcdefghijklmnopqrstuuVZp6FqJ0J0J0J0J0J0J0J0J0J0J0J",
		"$2a$03$abcdefghijklmnopqrstuuVZp6FqJ0J0J0J0J0J0J0J0J0J0J0J",
	} {
		done := make(chan bool, 1)
		go func() { done <- CompareHashPassword(hash, "hunter2-hunter2") }()
		select {
		case ok := <-done:
			if ok {
				t.Errorf("out-of-range cost hash %q matched", hash[:7])
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("compare against %q did not dummy-reject promptly", hash[:7])
		}
	}
}
