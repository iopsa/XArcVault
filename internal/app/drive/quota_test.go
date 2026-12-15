package drive

import "testing"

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
	p.quota["a@example.com"] = quotaEntry{val: AccountQuota{Email: "a@example.com", Free: 100}}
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
