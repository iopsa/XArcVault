package handlers

import "testing"

// Round-8 passphrase false accepts must now be weak; false
// rejects must pass.
func TestPassphraseRound8(t *testing.T) {
	weak := []string{
		// H1 aggregate dictionary/sequence construction.
		"passwordqwertyiloveyoumichaeljordan",
		"onetwothreefourfivesixseveneight",
		"alphabravocharliedeltaechofoxtrot",
		"satu dua tiga empat lima enam",
		"January2025!February2025!Kx9",
		"thequickbrownfoxjumpsoverthelazydog",
		// H2 word+year variants.
		"Elephant-2025!Kx",
		"2025Elephant!Kx9",
		"Elephant20255!Kx",
		"Elephant1899!Kx9",
		"May2025!Kx9#mQ2",
		"Budi2025!Kx9#mQ",
		"Elephant٢٠٢٥!Kx", // Arabic-Indic digits
		"Elephant２０２５!Kx", // fullwidth digits
		"Elephant२०२५!Kx", // Devanagari digits
		// M4 invisible/density.
		"Tr7!kQ9#mZ2x\u180f",
		"Tr7!kQ9#mZ2x\u034f",
		"Tr7!kQ9#mZ2x\u17b4",
		"Tr7!kQ9#mZ2x\u17b5",
		"Tr7!kQ9#\ue000\ue001\ue002\ue003",    // PUA padding
		"Kx\u200dmQ\u200d9z\u200dP2\u200dvL7", // joiner density
		// M5 all-words separators/cliff.
		"correct-horse-battery",
		"correct horse battery!",
		"cat dog bird fish",
		// M6 reverse/ordinal/color/ID sequences.
		"eightsevensixfivefour",
		"firstsecondthirdfourth",
		"redorangeyellowgreen",
		"januarifebruarimaretapril",
		"seninselasarabukamis",
		// M7 one token Lo rune mints no class.
		"abcdefghij1\u4e2d",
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
		"correct backup passphrase",
		"Xkqzvpr mQwztbn", // random-looking 2 tokens
		"Tr7!kQ9#mZ2$xW",
		// Lo-dominant spaceless, 14 distinct runes.
		"中文密码短语保护备份文件安全无忧",
		// Emoji ZWJ + VS16 sequences are legitimate text.
		"👨‍👩‍👧Kx9!mQ2#zP7&nB4",
		"❤️Kx9!mQ2#zP7&nB4$v",
		// 37-rune Mandarin sentence (Lo script).
		"这是一个非常长的中文密码短语用来保护我的备份文件安全无忧每天使用",
	}
	for _, p := range strong {
		if backupPassphraseWeak(p) {
			t.Errorf("strong rejected: %q", p)
		}
	}
}

func TestArgon2SlotWeightWork(t *testing.T) {
	if argon2SlotWeight(3, 64<<10, 4) != 1 {
		t.Fatal("export params should be 1 slot")
	}
	if argon2SlotWeight(10, 64<<10, 1) != 2 {
		t.Fatal("t=10 p=1 m=64MiB is 3.3x export work, should claim both slots")
	}
	if argon2SlotWeight(1, 8<<10, 16) != 1 {
		t.Fatal("t=1 p=16 m=8MiB is little work, should claim 1 slot")
	}
	if argon2SlotWeight(3, 128<<10, 4) != 2 {
		t.Fatal("large memory should claim both slots")
	}
}
