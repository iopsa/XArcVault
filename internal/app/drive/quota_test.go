package drive

import (
	"testing"
	"time"
)

func TestChooseBestAccountSubtractsReservations(t *testing.T) {
	results := []AccountQuota{
		{Email: "a@example.com", Free: 100},
		{Email: "b@example.com", Free: 80},
	}
	// Without reservations the freer account wins.
	if email, free := chooseBestAccount(results, nil, 0); email != "a@example.com" || free != 100 {
		t.Fatalf("got %s/%d, want a@example.com/100", email, free)
	}
	// A big in-flight upload on A pushes the next upload to B.
	reserved := map[string]int64{"a@example.com": 50}
	if email, free := chooseBestAccount(results, reserved, 0); email != "b@example.com" || free != 80 {
		t.Fatalf("got %s/%d, want b@example.com/80", email, free)
	}
	// A file that fits nowhere is rejected by need.
	if email, _ := chooseBestAccount(results, reserved, 90); email != "" {
		t.Fatalf("got %s, want no account for need=90", email)
	}
}

func TestReserveReleaseUpload(t *testing.T) {
	p, _ := testPool(t)
	p.quotaMu.Lock()
	p.quota["a@example.com"] = quotaEntry{val: AccountQuota{Email: "a@example.com", Free: 100}, expires: time.Now().Add(time.Hour)}
	p.quotaMu.Unlock()

	if !p.ReserveUpload("a@example.com", 60) {
		t.Fatal("first reservation should fit")
	}
	if p.ReserveUpload("a@example.com", 60) {
		t.Fatal("second reservation over free space should fail")
	}
	p.ReleaseUpload("a@example.com", 60)
	if !p.ReserveUpload("a@example.com", 60) {
		t.Fatal("reservation after release should fit")
	}
	p.ReleaseUpload("a@example.com", 60)
}

func TestChooseBestAccountSkipsReconnectRequired(t *testing.T) {
	results := []AccountQuota{
		{Email: "dead@example.com", Free: 1000, Health: HealthReconnectRequired},
		{Email: "ok@example.com", Free: 10, Health: HealthOK},
	}
	if email, _ := chooseBestAccount(results, nil, 0); email != "ok@example.com" {
		t.Fatalf("got %s, want ok@example.com", email)
	}
}

func TestHandleAuthErrorMarksReconnect(t *testing.T) {
	p := &Pool{health: map[string]accountHealth{}, quota: map[string]quotaEntry{}}
	p.HandleAuthError(p.CaptureHealthStamp("a@example.com"), errString("oauth2: cannot fetch token: invalid_grant"))
	if status, _ := p.AccountHealth("a@example.com"); status != HealthReconnectRequired {
		t.Fatalf("health = %s, want reconnect_required", status)
	}
	p.HandleAuthError(p.CaptureHealthStamp("b@example.com"), errString("connection reset"))
	if status, _ := p.AccountHealth("b@example.com"); status != HealthOK {
		t.Fatalf("unrelated error marked health %s, want ok", status)
	}
}

type errString string

func (e errString) Error() string { return string(e) }
