package handlers

import (
	"strings"
	"testing"
)

// Round-9 passphrase false accepts must now be weak; the
// established accepted shapes and legitimate marked scripts
// must still pass.
func TestPassphraseRound9(t *testing.T) {
	weak := map[string]string{
		// H1: every dictionary word mutated by one character
		// was waived per-word with zero aggregate coverage.
		"H1 substitution aggregate":  "passwprdqwertxiloveyoxmichaex",
		"H1 insertion aggregate":     "passxwordqwerxtyilovexyoumichxael",
		"H1 titlecase mutated words": "Passwprd Qwertx Iloveyox Michaex",
		"H1 reversed mutated words":  "drowssaxytrewxuoyevolxleahcix",
		// H2: combining marks padding length/distinct/entropy
		// and minting the symbol class.
		"H2 one mark per base":  "x\u0308k\u0308q\u0308z\u0308v\u0308p\u0308r\u0308m\u0308",
		"H2 two marks per base": "x\u0308\u0301k\u0308\u0301q\u0308\u0301z\u0308\u0301v\u0308\u0301p\u0308\u0301r\u0308\u0301m\u0308\u0301",
		"H2 marks mint class":   "x\u0308k\u0308q\u0308z\u0308v\u0308p\u0308r\u0308m\u03081\u03082\u03083\u03084\u0308",
		"H2 keycap marks":       "x\u20e3k\u20e3q\u20e3z\u20e3v\u20e3p\u20e3r\u20e3m\u20e31\u20e32\u20e33\u20e34\u20e3",
		// H3: all-words with other separators / token counts /
		// titlecase.
		"H3 dot separators":    "correct.horse.battery",
		"H3 slash separators":  "correct/horse/battery",
		"H3 digit separators":  "correct1horse1battery",
		"H3 trailing ellipsis": "correct horse battery...",
		"H3 symbol prefix":     "!correct horse battery",
		"H3 five short tokens": "cat dog bird fish frog",
		"H3 titlecase tokens":  "Correct Giraffe Penguin",
		"H3 long separators":   "correct----horse----battery",
		// M9: word+year evasions.
		"M9 two separators":     "Elephant--2025!Kx",
		"M9 three separators":   "Elephant---2025!Kx",
		"M9 long symbol prefix": "!!!!Elephant2025!Kx",
		"M9 split core":         "Ele phant2025!Kx",
		"M9 split year":         "Elephant20-25!Kx",
		"M9 symbol prefix":      "!Elephant2025!Kx",
		"M9 eight digit date":   "Elephant20250101!Kx",
		"M9 split date":         "Elephant2025-01-01!Kx",
		"M9 superscript digits": "Elephant\u00b2\u2070\u00b2\u2075!Kx",
		"M9 circled digits":     "Elephant\u2461\u24ea\u2461\u2464!Kx",
		"M9 indic core marks":   "किताब2025!Kx",
		"M9 thai core marks":    "กำเนิด2025!Kx",
		"M9 two letter core":    "Al2025!Kx9#mQ2",
		"M9 aggregate diluted":  "January2025!February2025!Kx9#mQ2#zP7&nB4$vL7",
		// M10: sequence aggregate / inserted filler /
		// abbreviations / Indonesian colors / digit separators.
		"M10 two sequences summed": "onetwothreefourKx9#mQ2#zP7&nB4$vL7&januaryfebruarymarchaprilXk9#mQ2#zP7&nB4",
		"M10 xx inserted":          "onexx twoxx threexx fourxx",
		"M10 xxx inserted":         "onexxx twoxxx threexxx fourxxx",
		"M10 month abbreviations":  "janfebmarapr",
		"M10 day abbreviations":    "montuewedthu",
		"M10 indonesian colors":    "merahjinggakuninghijau",
		"M10 digit separators":     "one1two1three1four",
		// M11: dictionary coverage diluted by sequential
		// month-abbreviation filler.
		"M11 abbrev filler": "passwordqwertyjanfebmaraprKx9#mQ2#zP7&nB4$vL7",
		// M12: Lo sequences waived by Lo-dominance, and two
		// token Lo runes minting a class without proportion.
		"M12 chinese numerals":   "一二三四五六七八九十百千",
		"M12 hangul syllables":   "가나다라마바사아자차카타",
		"M12 hangul jamo":        "ㄱㄴㄷㄹㅁㅂㅅㅇㅈㅊㅋㅌ",
		"M12 spaced gojuon":      "あ い う え お か き く け こ さ し",
		"M12 two token lo runes": "correcthorsebattery中文",
	}
	for name, p := range weak {
		if !backupPassphraseWeak(p) {
			t.Errorf("%s: weak accepted: %q", name, p)
		}
	}
	strong := map[string]string{
		"diceware four words":    "correct horse battery staple",
		"three long words":       "correct backup passphrase",
		"random two tokens":      "Xkqzvpr mQwztbn",
		"sentence with common":   "the password is a long sentence ok",
		"random mixed":           "Tr7!kQ9#mZ2$xW",
		"mandarin sentence":      "这是一个非常长的中文密码短语用来保护我的备份文件安全无忧每天使用",
		"arabic sentence":        "هذا كلمة مرور طويلة جدا لحماية النسخ الاحتياطية الخاصة بي",
		"thai marked text":       "สวัสดีชาวโลกนี่คือรหัสผ่านที่ปลอดภัย",
		"hebrew pointed text":    "שָׁלוֹם עוֹלָם זֶה סִיסְמָה חֲזָקָה מְאוֹד",
		"arabic marked text":     "هٰذَا كَلِمَةُ مُرُورٍ طَوِيلَةٌ جِدًّا لِحِمَايَةِ النُّسَخِ الاِحْتِيَاطِيَّةِ",
		"year in long sentence":  "Elephant2025 is a long sentence ok",
		"sequence in a sentence": "one two three is a counting phrase ok",
	}
	for name, p := range strong {
		if backupPassphraseWeak(p) {
			t.Errorf("%s: strong rejected: %q", name, p)
		}
	}
	// The duplicate "jordan" list entry must not inflate
	// distinctCovered: a long passphrase whose only listed
	// word is jordan (twice in the list) plus enough other
	// text stays accepted.
	if backupPassphraseWeak("jordan " + strings.TrimSpace(strings.Repeat("xkqzvprmwztbn ", 3))) {
		t.Error("duplicate jordan entry inflated aggregate distinct count")
	}
}
