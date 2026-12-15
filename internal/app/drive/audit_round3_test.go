package drive

import "testing"

// ClearAllHealth invalidates stamps for pooled accounts with no
// health mark, accounts with only a generation entry, and accounts
// with a mark — via the epoch bump plus per-key generation bumps.
func TestClearAllHealthInvalidatesAllStamps(t *testing.T) {
	p := guardTestPool(t)
	p.SetClient("pooled@example.com", nil)
	p.ClearHealth("genonly@example.com") // generation entry, no health
	p.markHealth("marked@example.com", HealthReconnectRequired, "dead")

	stamps := map[string]HealthStamp{
		"pooled@example.com":  p.CaptureHealthStamp("pooled@example.com"),
		"genonly@example.com": p.CaptureHealthStamp("genonly@example.com"),
		"marked@example.com":  p.CaptureHealthStamp("marked@example.com"),
		"unknown@example.com": p.CaptureHealthStamp("unknown@example.com"),
	}
	p.ClearAllHealth()
	for email, stamp := range stamps {
		p.markHealthStamp(stamp, HealthReconnectRequired, "stale")
		p.HandleAuthError(stamp, errString("invalid_grant"))
		if status, _ := p.AccountHealth(email); status != HealthOK {
			t.Errorf("%s: stale stamp marked health %s after ClearAllHealth", email, status)
		}
	}
	// Fresh stamps after the clear work normally.
	p.markHealthStamp(p.CaptureHealthStamp("pooled@example.com"), HealthReconnectRequired, "dead")
	if status, _ := p.AccountHealth("pooled@example.com"); status != HealthReconnectRequired {
		t.Fatalf("fresh stamp did not mark: %s", status)
	}
	// ClearHealth invalidates only that account's stamp.
	stale := p.CaptureHealthStamp("pooled@example.com")
	other := p.CaptureHealthStamp("genonly@example.com")
	p.ClearHealth("pooled@example.com")
	p.markHealthStamp(stale, HealthReconnectRequired, "stale")
	if status, _ := p.AccountHealth("pooled@example.com"); status != HealthOK {
		t.Fatalf("ClearHealth did not invalidate stamp: %s", status)
	}
	p.markHealthStamp(other, HealthError, "probe")
	if status, _ := p.AccountHealth("genonly@example.com"); status != HealthError {
		t.Fatalf("ClearHealth invalidated another account: %s", status)
	}
}
