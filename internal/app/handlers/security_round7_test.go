package handlers

import "testing"

// Round-7 passphrase false accepts must now be weak; false
// rejects must pass.
func TestPassphraseRound7(t *testing.T) {
	weak := []string{
		"January2025!", "Michael2024!", "Computer123!",
		"Freedom2024!", "facebook2024!", "garuda2024!Kx",
		"surabaya2024!", "michael jordan 2024!",
		"one two three four five", "alpha bravo charlie delta",
		"correct horse battery",
		"Tr7!kQ9#mZ2x\u180b", // invisible U+180B
	}
	for _, p := range weak {
		if !backupPassphraseWeak(p) {
			t.Errorf("weak accepted: %q", p)
		}
	}
	strong := []string{
		"correct horse battery staple",
		"correcthorsebatterystaple",
		"the password is a long sentence ok",
		// 37-rune Mandarin sentence (Lo script).
		"这是一个非常长的中文密码短语用来保护我的备份文件安全无忧每天使用",
		// Arabic sentence.
		"هذا كلمة مرور طويلة جدا لحماية النسخ الاحتياطية الخاصة بي",
	}
	for _, p := range strong {
		if backupPassphraseWeak(p) {
			t.Errorf("strong rejected: %q", p)
		}
	}
}

func TestArgon2SlotWeightCPU(t *testing.T) {
	if argon2SlotWeight(3, 64<<10, 4) != 1 {
		t.Fatal("export params should be 1 slot")
	}
	if argon2SlotWeight(10, 64<<10, 16) != 2 {
		t.Fatal("t=10 p=16 envelope should claim both slots")
	}
	if argon2SlotWeight(3, 128<<10, 4) != 2 {
		t.Fatal("large memory should claim both slots")
	}
}

func TestRevokedGrantDenylist(t *testing.T) {
	rememberRevokedGrantTokens("refresh-token-round7", "")
	if !grantTokenRecentlyRevoked("refresh-token-round7") {
		t.Fatal("revoked token not remembered")
	}
	if grantTokenRecentlyRevoked("some-other-token") {
		t.Fatal("unrelated token denylisted")
	}
}
