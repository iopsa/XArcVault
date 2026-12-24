// Backup passphrase strength checker, split out of app.js
// (round 34) and lazy-loaded by app.js only when the backup
// export passphrase dialog opens: ~47 KB that every panel load
// used to download/parse for a check most sessions never run.
// Classic script (CSP script-src 'self'), no modules: the whole
// checker stays inside this IIFE and only the entry point is
// published. Bump ?v= in app.js (PASSPHRASE_CHECK_SRC) on change.
//
// NOTE (backend): this file needs its own static route, like
// theme-init.js — GET /passphrase-check.js serving
// static/passphrase-check.js via handlers.StaticFile (which
// gives ?v=1 the immutable cache), plus the floodExempt entry.
// Without the route the load 404s and app.js fails safe: the
// dialog stays open with an error and no export starts.
(() => {
"use strict";
// backupPassphraseWeak mirrors the backend rule EXACTLY
// (handlers/backup.go backupPassphraseWeak + helpers, same order,
// round 9 spec): NFC, invisible padding + padding density
// (Cf/Cc/Cn/noncharacters, single interior ASCII spaces only,
// 3+ stacked marks, >2 private-use, joiner density; ZWNJ/ZWJ
// allowed between letters or emoji bases, VS16 after an emoji
// base), exact + near repetition (unit >= 4,
// mismatches <= max(1, n/10)), common list (317 words) on the
// NFKC + homoglyph (small capitals included) +
// leet/separator-folded form including reversed words,
// <=2-insertion subsequences either direction, and
// edit-distance-1 (substitution/deletion) for alphabetic words
// of 6+ letters, with the >=28-rune per-word waiver but NO
// aggregate waiver: exact/reverse intervals plus
// adjacency-supported mutated intervals (another listed word's
// interval within 2 runes, distinct deduplicated by word
// string) combined with word-sequence runs (18 lists incl.
// month/weekday abbreviations and Indonesian colors, forward
// AND reverse, gaps of 1 rune or 2-3 identical runes,
// non-overlapping runs picked longest-first) — combined union
// >=60%, or >=50% with 2+ words/runs, or >=40% with 3+, or a
// sequence union >=50% / 2+ runs >=40%, or any 3+ run under 28
// runes, is weak however long. Then the generalized word+year
// shape + aggregate (any n, Nd/No digits in any script, cores
// and digit runs split by separators/marks, 2-8 digits),
// caseless-script sequences (loSequences: Chinese numerals,
// Hangul order, gojuon; 4+ items, gaps of 0-3 non-letters),
// all-words phrases however separated (2-3 tokens need 23+
// letters, 4+ tokens 20+, unless every token looks random —
// titlecase does not), core+reverse palindrome, length-scaled
// classes on the effective (counted) length — marks and
// private-use mint no class and are excluded from counted,
// distinct and entropy; digit is Nd or No; caseless Lo is its
// own class only at >=2 runes AND >=10% of letters;
// Lo-dominant + longVaried waivers — sequence (step 1-4) +
// keyboard row/column runs at limits 4/6/8 by counted length,
// keyboard-graph walk (main + numpad adjacency and column/row
// jumps) at limit 6 (counted < 20) / 8, distinct >= 6 and
// entropy >= 40 (36 for exactly 12 counted runes with 4
// classes) over the counted runes (marks/joiners/VS16/
// private-use excluded).
// All metrics rune-based (code points). Checked here so the
// admin learns before burning a both-factors step-up on a
// doomed export. Import never weak-checks.
const HOMOGLYPH_FOLD = {
  "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
  "\u0441": "c", "\u0443": "y", "\u0445": "x", "\u043a": "k",
  "\u043c": "m", "\u043d": "h", "\u0442": "t", "\u0432": "b",
  "\u0455": "s", "\u0456": "i", "\u0458": "j", "\u0501": "d",
  "\u0261": "g", "\u217c": "l", "\u03bf": "o", "\u03b1": "a",
  "\u03c1": "p", "\u03c4": "t", "\u03c5": "u", "\u03c7": "x",
  "\u03ba": "k", "\u03bd": "v", "\u03b9": "i",
  // Small capitals (NFKC leaves them alone; no small-capital X,
  // U+02E3 modifier small x NFKC-folds to x already).
  "\u1d00": "a", "\u0299": "b", "\u1d04": "c", "\u1d05": "d",
  "\u1d07": "e", "\ua730": "f", "\u0262": "g", "\u029c": "h",
  "\u026a": "i", "\u1d0a": "j", "\u1d0b": "k", "\u029f": "l",
  "\u1d0d": "m", "\u0274": "n", "\u1d0f": "o", "\u1d18": "p",
  "\ua7af": "q", "\u0280": "r", "\ua731": "s", "\u1d1b": "t",
  "\u1d1c": "u", "\u1d20": "v", "\u1d21": "w", "\u028f": "y",
  "\u1d22": "z",
};

function foldPassphraseForCommonCheck(passphrase) {
  let out = "";
  // NFKC first: fullwidth/compatibility forms fold to ASCII.
  // Then homoglyphs NFKC leaves alone map to the Latin letter.
  // Lowercase PER RUNE like Go strings.ToLower: whole-string
  // JS toLowerCase is context-sensitive (final Sigma -> ς),
  // which broke core+reverse detection for Greek passphrases
  // the backend rejects (round 7).
  for (let r of passphrase.normalize("NFKC")) {
    r = r === "\u0130" ? "i" : [...r.toLowerCase()][0];
    if (HOMOGLYPH_FOLD[r]) r = HOMOGLYPH_FOLD[r];
    switch (r) {
      case "@": case "4": out += "a"; break;
      case "0": out += "o"; break;
      case "1": case "!": case "|": out += "i"; break;
      case "3": out += "e"; break;
      case "5": case "$": out += "s"; break;
      case "7": out += "t"; break;
      case "8": out += "b"; break;
      default:
        if (/\p{L}|\p{Nd}/u.test(r)) out += r;
        // Separators/punctuation are dropped entirely.
    }
  }
  return out;
}

function longestSequenceRun(folded) {
  if (!folded.length) return 0;
  let best = 1, run = 1, step = 0;
  for (let i = 1; i < folded.length; i++) {
    const d = folded[i].codePointAt(0) - folded[i - 1].codePointAt(0);
    if (d !== 0 && d >= -4 && d <= 4) {
      if (d === step) run++; else { run = 2; step = d; }
      if (run > best) best = run;
    } else { run = 1; step = 0; }
  }
  return best;
}

const KEYBOARD_RUN_ROWS = ["1234567890", "qwertyuiop", "asdfghjkl",
  "zxcvbnm", "1qaz", "2wsx", "3edc", "4rfv", "5tgb", "6yhn", "7ujm",
  "8ik", "9ol", "0p"].map((row) => {
    const pos = new Map();
    [...row].forEach((r, ci) => pos.set(r, ci));
    return pos;
  });
function longestKeyboardRun(folded) {
  let best = 0;
  for (const pos of KEYBOARD_RUN_ROWS) {
    let run = 0, dir = 0, prev = -2;
    for (const r of folded) {
      const col = pos.get(r);
      if (col === undefined) { run = 0; dir = 0; prev = -2; continue; }
      if (col - prev === 1 || col - prev === -1) {
        const d = col - prev;
        if (d === dir) run++; else { run = 2; dir = d; }
      } else { run = 1; dir = 0; }
      prev = col;
      if (run > best) best = run;
    }
  }
  return best;
}

// insertionIntervals: every span where needle appears in
// haystack as a subsequence with at most maxExtra extra runes
// inserted inside the span. Greedy matching from each start,
// as the span must stay local. Mirrors handlers/backup.go.
function insertionIntervals(h, n, maxExtra) {
  const out = [];
  if (!n.length || h.length < n.length) return out;
  for (let start = 0; start < h.length; start++) {
    if (h[start] !== n[0]) continue;
    let matched = 1, extra = 0, end = start + 1;
    for (let i = start + 1; i < h.length && matched < n.length; i++) {
      if (h[i] === n[matched]) matched++;
      else if (++extra > maxExtra) break;
      end = i + 1;
    }
    if (matched === n.length) out.push([start, end]);
  }
  return out;
}

// substitutionIntervals: every same-length window differing
// from needle in exactly one position ("passwprd" for
// "password"). Exact matches are the plain occurrence check.
function substitutionIntervals(h, n) {
  const out = [];
  if (n.length < 2 || h.length < n.length) return out;
  for (let start = 0; start + n.length <= h.length; start++) {
    if (h[start] !== n[0] && h[start + 1] !== n[1]) continue;
    let mismatches = 0;
    for (let i = 0; i < n.length; i++) {
      if (h[start + i] !== n[i] && ++mismatches > 1) break;
    }
    if (mismatches === 1) out.push([start, start + n.length]);
  }
  return out;
}

// deletionIntervals: every occurrence of needle with exactly
// one rune deleted ("pasword" for "password"), from the
// precomputed deletion variants. Identical variants (repeated
// letters) count once.
function deletionIntervals(haystack, deletions) {
  const out = [];
  const seen = new Set();
  for (const variant of deletions) {
    if (seen.has(variant)) continue;
    seen.add(variant);
    out.push(...runeOccurrences(haystack, [...variant]));
  }
  return out;
}

// isCorePlusReverse: normalized form, after trimming at most 4
// runes from its two ends combined, is a palindrome of length
// >= 12 (core of 6+ runes followed by its reverse).
function isCorePlusReverse(normalized) {
  const runes = [...normalized];
  if (runes.length < 12) return false;
  for (let trimLeft = 0; trimLeft <= 4; trimLeft++) {
    for (let trimRight = 0; trimLeft + trimRight <= 4; trimRight++) {
      const s = runes.slice(trimLeft, runes.length - trimRight);
      if (s.length < 12) continue;
      let palindrome = true;
      for (let i = 0, j = s.length - 1; i < j; i++, j--) {
        if (s[i] !== s[j]) { palindrome = false; break; }
      }
      if (palindrome) return true;
    }
  }
  return false;
}

// Keyboard walk (round 6): adjacent-key steps on the main
// QWERTY block and the numpad (Chebyshev distance 1 on either
// layout, after shift-folding), plus column/row jump
// transitions ("1qaz" -> "2wsx", numpad "147" -> "258").
// Same key twice breaks the walk, as does any rune not on a
// layout (spaces included). Mirrors longestKeyboardWalk in
// handlers/backup.go, layouts and jump segments included.
const KEYBOARD_SHIFT_FOLD = {
  "~": "`", "!": "1", "@": "2", "#": "3", "$": "4", "%": "5",
  "^": "6", "&": "7", "*": "8", "(": "9", ")": "0", "_": "-",
  "+": "=", "{": "[", "}": "]", "|": "\\", ":": ";", "\"": "'",
  "<": ",", ">": ".", "?": "/"
};
const KEYBOARD_LAYOUTS = [
  ["`1234567890-=", "qwertyuiop[]\\", "asdfghjkl;'", "zxcvbnm,./"],
  ["789", "456", "123", "0."]
];
const KEYBOARD_JUMP_SEGMENTS = [
  ["1qaz", "2wsx", "3edc", "4rfv", "5tgb", "6yhn", "7ujm", "8ik", "9ol", "0p"],
  ["zaq1", "xsw2", "cde3", "vfr4", "bgt5", "nhy6", "mju7", "ki8", "lo9", "p0"],
  ["qaz", "wsx", "edc", "rfv", "tgb", "yhn", "ujm", "ik", "ol", "p"],
  ["zaq", "xsw", "cde", "vfr", "bgt", "nhy", "mju", "ki", "lo", "p"],
  ["147", "258", "369"],
  ["741", "852", "963"],
  ["789", "456", "123"],
  ["987", "654", "321"]
];
const KEYBOARD_ADJACENT = (() => {
  const adjacent = new Set();
  const pair = (a, b) => a + "\u0000" + b;
  for (const layout of KEYBOARD_LAYOUTS) {
    const pos = new Map();
    layout.forEach((row, y) => {
      [...row].forEach((r, x) => pos.set(r, [x, y]));
    });
    for (const [a, pa] of pos) {
      for (const [b, pb] of pos) {
        if (a === b) continue;
        if (Math.abs(pa[0] - pb[0]) <= 1 && Math.abs(pa[1] - pb[1]) <= 1) {
          adjacent.add(pair(a, b));
        }
      }
    }
  }
  for (const segments of KEYBOARD_JUMP_SEGMENTS) {
    for (let i = 0; i + 1 < segments.length; i++) {
      const from = [...segments[i]], to = [...segments[i + 1]];
      adjacent.add(pair(from[from.length - 1], to[0]));
    }
  }
  return adjacent;
})();
const KEYBOARD_KEYS = new Set(
  KEYBOARD_LAYOUTS.flatMap((layout) => layout.flatMap((row) => [...row])));

function longestKeyboardWalk(folded) {
  let best = 0, run = 0, prev = "";
  for (const r of folded) {
    const k = KEYBOARD_SHIFT_FOLD[r] || r;
    if (run > 0 && k !== prev &&
        KEYBOARD_ADJACENT.has(prev + "\u0000" + k)) {
      run++;
    } else if (KEYBOARD_KEYS.has(k)) {
      run = 1;
    } else {
      run = 0;
    }
    prev = k;
    if (run > best) best = run;
  }
  return best;
}


// Word sequences (round 9): counting words, ordinals, NATO
// alphabet, months/weekdays, colors, Indonesian counting /
// months / weekdays / colors, and month/weekday abbreviations
// in order — forward or reverse, separator-tolerant — are
// sequences, not passphrases. Mirrors wordSequences in
// handlers/backup.go, copied exactly.
const WORD_SEQUENCES = [
  ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve"],
  ["first", "second", "third", "fourth", "fifth", "sixth", "seventh", "eighth", "ninth", "tenth", "eleventh", "twelfth"],
  ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india", "juliett", "kilo", "lima", "mike", "november", "oscar", "papa", "quebec", "romeo", "sierra", "tango", "uniform", "victor", "whiskey", "xray", "yankee", "zulu"],
  ["january", "february", "march", "april", "may", "june", "july", "august", "september", "october", "november", "december"],
  ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"],
  ["red", "orange", "yellow", "green", "blue", "indigo", "violet"],
  ["satu", "dua", "tiga", "empat", "lima", "enam", "tujuh", "delapan", "sembilan", "sepuluh"],
  ["januari", "februari", "maret", "april", "mei", "juni", "juli", "agustus", "september", "oktober", "november", "desember"],
  ["senin", "selasa", "rabu", "kamis", "jumat", "sabtu", "minggu"],
  // Month/weekday abbreviations (English + Indonesian).
  ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"],
  ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sept", "oct", "nov", "dec"],
  ["mon", "tue", "wed", "thu", "fri", "sat", "sun"],
  ["mon", "tues", "wed", "thurs", "fri", "sat", "sun"],
  ["jan", "feb", "mar", "apr", "mei", "jun", "jul", "agu", "sep", "okt", "nov", "des"],
  ["jan", "feb", "mar", "apr", "mei", "jun", "jul", "ags", "sep", "okt", "nov", "des"],
  ["sen", "sel", "rab", "kam", "jum", "sab", "min"],
  // Indonesian rainbow colors.
  ["merah", "jingga", "kuning", "hijau", "biru", "nila", "ungu"],
  ["merah", "oranye", "kuning", "hijau", "biru", "nila", "ungu"]
];

// pickSequenceRuns selects non-overlapping runs, longest
// (most items, then longest span, then earliest start) first,
// and returns [intervals, union length, largest item count].
// Shared by word sequences and Lo sequences so two separate
// sequences sum in aggregate while overlapping alternatives
// for the same span count once. Mirrors handlers/backup.go.
function pickSequenceRuns(runs, total) {
  runs.sort((a, b) => {
    if (a.words !== b.words) return b.words - a.words;
    if (a.end - a.start !== b.end - b.start) {
      return (b.end - b.start) - (a.end - a.start);
    }
    return a.start - b.start;
  });
  const covered = new Array(total).fill(false);
  const intervals = [];
  let union = 0, maxItems = 0;
  for (const run of runs) {
    let overlap = false;
    for (let i = run.start; i < run.end; i++) {
      if (covered[i]) { overlap = true; break; }
    }
    if (overlap) continue;
    intervals.push([run.start, run.end]);
    if (run.words > maxItems) maxItems = run.words;
    for (let i = run.start; i < run.end; i++) {
      covered[i] = true;
      union++;
    }
  }
  return [intervals, union, maxItems];
}

// wordSequenceRuns returns the picked non-overlapping runs of
// 3+ consecutive sequence words (either direction) in
// normalized (rune array), their union coverage and the
// longest run's word count. Between consecutive words a gap
// of one rune (any: the "1" in "one1two", folded to i) or 2-3
// identical runes ("onexx twoxx", "one11two11") is tolerated.
// The span includes the gaps. Mirrors handlers/backup.go.
function wordSequenceRuns(normalized) {
  const runs = [];
  for (const seq of WORD_SEQUENCES) {
    for (const dir of [1, -1]) {
      for (let start = 0; start < seq.length; start++) {
        for (const occ of runeOccurrences(normalized, [...seq[start]])) {
          let bestWords = 1, bestEnd = occ[1];
          const extend = (idx, pos, words) => {
            if (words > bestWords ||
                (words === bestWords && pos > bestEnd)) {
              bestWords = words;
              bestEnd = pos;
            }
            const next = idx + dir;
            if (next < 0 || next >= seq.length) return;
            const nextWord = [...seq[next]];
            for (let gap = 0; gap <= 3; gap++) {
              const s = pos + gap;
              const e = s + nextWord.length;
              if (e > normalized.length) continue;
              if (gap >= 2) {
                let same = true;
                for (let k = pos + 1; k < pos + gap; k++) {
                  if (normalized[k] !== normalized[pos]) same = false;
                }
                if (!same) continue;
              }
              let match = true;
              for (let k = 0; k < nextWord.length; k++) {
                if (normalized[s + k] !== nextWord[k]) {
                  match = false;
                  break;
                }
              }
              if (match) extend(next, e, words + 1);
            }
          };
          extend(start, occ[1], 1);
          if (bestWords >= 3) {
            runs.push({ start: occ[0], end: bestEnd, words: bestWords });
          }
        }
      }
    }
  }
  return pickSequenceRuns(runs, normalized.length);
}

// Caseless-script sequences (round 9): ordered alphabets /
// numerals whose consecutive runs are sequences, not text:
// Chinese numerals, Hangul jamo and syllable order, hiragana
// and katakana gojuon. Mirrors loSequences in
// handlers/backup.go, copied exactly.
const LO_SEQUENCES = [
  [..."零一二三四五六七八九十百千万"],
  [..."ㄱㄴㄷㄹㅁㅂㅅㅇㅈㅊㅋㅌㅍㅎ"],
  [..."가나다라마바사아자차카타파하"],
  [..."あいうえおかきくけこさしすせそたちつてとなにぬねのはひふへほまみむめもやゆよらりるれろわをん"],
  [..."アイウエオカキクケコサシスセソタチツテトナニヌネノハヒフヘホマミムメモヤユヨラリルレロワヲン"]
];

// loSequenceWeak: a caseless-script sequence run — 4+
// consecutive list items (either direction, up to 3
// non-letter runes between items, so spaced lists count) —
// whose length is large for the effective (non-padding)
// length (limits 4/6/8), or picked runs covering half the
// effective length, or 2+ picked runs covering 40%.
// Lo-dominance must not waive the alphabet in order.
// Mirrors handlers/backup.go.
function loSequenceWeak(runes) {
  const isPadding = (r) => {
    const cp = r.codePointAt(0);
    return cp === 0x200c || cp === 0x200d || cp === 0xfe0f ||
      /\p{M}|\p{Co}/u.test(r);
  };
  let effective = 0;
  for (const r of runes) if (!isPadding(r)) effective++;
  if (effective === 0) return false;
  let limit = 4;
  if (effective >= 20) limit = 6;
  if (effective >= 32) limit = 8;
  const runs = [];
  for (const seq of LO_SEQUENCES) {
    for (const dir of [1, -1]) {
      for (let start = 0; start < seq.length; start++) {
        for (let pos = 0; pos < runes.length; pos++) {
          if (runes[pos] !== seq[start]) continue;
          let bestItems = 1, bestEnd = pos + 1;
          const extend = (idx, end, items) => {
            if (items > bestItems ||
                (items === bestItems && end > bestEnd)) {
              bestItems = items;
              bestEnd = end;
            }
            const next = idx + dir;
            if (next < 0 || next >= seq.length) return;
            for (let gap = 0; gap <= 3; gap++) {
              const s = end + gap;
              if (s >= runes.length || runes[s] !== seq[next]) continue;
              let gapOK = true;
              for (let k = end; k < s; k++) {
                if (/\p{L}/u.test(runes[k])) { gapOK = false; break; }
              }
              if (gapOK) extend(next, s + 1, items + 1);
            }
          };
          extend(start, pos + 1, 1);
          if (bestItems >= 4) {
            runs.push({ start: pos, end: bestEnd, words: bestItems });
          }
        }
      }
    }
  }
  const [intervals, , maxItems] = pickSequenceRuns(runs, runes.length);
  if (maxItems >= limit) return true;
  // Coverage over effective runes only: padding between items
  // must not dilute it.
  let union = 0;
  for (const [from, to] of intervals) {
    for (let i = from; i < to; i++) {
      if (!isPadding(runes[i])) union++;
    }
  }
  return union * 2 >= effective ||
    (intervals.length >= 2 && union * 5 >= effective * 2);
}

// isPassphraseDigit: category Nd in any script, or No
// (superscript, circled and similar digits). Mirrors
// handlers/backup.go.
function isPassphraseDigit(r) {
  return /\p{Nd}|\p{No}/u.test(r);
}

// scanLetterChunk scans a letter chunk starting at start:
// letters with combining marks attached (Indic/Thai/Hebrew/
// Arabic cores are split by marks, not ended by them).
// Returns [end index, letter count] (marks do not count).
function scanLetterChunk(runes, start) {
  let i = start, letters = 0;
  while (i < runes.length &&
      (/\p{L}/u.test(runes[i]) ||
       (letters > 0 && /\p{M}/u.test(runes[i])))) {
    if (/\p{L}/u.test(runes[i])) letters++;
    i++;
  }
  return [i, letters];
}

// isCoreSeparator: a rune that can separate core, digits and
// split chunks — neither letter, digit nor mark.
function isCoreSeparator(r) {
  return !/\p{L}/u.test(r) && !isPassphraseDigit(r) &&
    !/\p{M}/u.test(r);
}

// skipCoreSeparators skips up to max separator runes.
function skipCoreSeparators(runes, start, max) {
  let i = start;
  while (i < runes.length && i - start < max &&
      isCoreSeparator(runes[i])) {
    i++;
  }
  return i;
}

// letterCoreCandidates returns the letter core starting at
// start, plain and split by 1-2 separators into two chunks
// ("Ele phant", "Ele-phant"): splitting the core is the same
// word. The split candidate comes first.
function letterCoreCandidates(runes, start) {
  const [end, letters] = scanLetterChunk(runes, start);
  if (letters === 0) return [];
  const out = [{ end, letters }];
  const sepEnd = skipCoreSeparators(runes, end, 2);
  if (sepEnd > end && sepEnd < runes.length &&
      /\p{L}/u.test(runes[sepEnd])) {
    const [end2, letters2] = scanLetterChunk(runes, sepEnd);
    out.unshift({ end: end2, letters: letters + letters2 });
  }
  return out;
}

// parseDigitRun scans a digit run starting at start: digits
// (Nd/No, marks attached as in keycap sequences) optionally
// split by 1-2 separators into up to three chunks ("20-25",
// "2025-01-01"). Returns [end index, digit count].
function parseDigitRun(runes, start) {
  let i = start, digits = 0;
  for (let splits = 0; ; splits++) {
    let chunk = 0;
    while (i < runes.length &&
        (isPassphraseDigit(runes[i]) ||
         (chunk > 0 && /\p{M}/u.test(runes[i])))) {
      if (isPassphraseDigit(runes[i])) { digits++; chunk++; }
      i++;
    }
    if (chunk === 0) break;
    const sepEnd = skipCoreSeparators(runes, i, 2);
    if (splits < 2 && sepEnd > i && sepEnd < runes.length &&
        isPassphraseDigit(runes[sepEnd])) {
      i = sepEnd; // the split separators
      continue;
    }
    break;
  }
  return [i, digits];
}

// isWordYearShape (round 9): word+year/digits shape anchored
// to the whole passphrase, either order, optional symbol
// prefix (up to 6 runes), up to three separators between core
// and digits, small tail — judged on the original runes at
// ANY length. Cores/digit runs may be split by separators or
// combining marks; 2-letter cores count; 2-8 digits (Nd/No,
// any script). Mirrors isWordYearShape in handlers/backup.go.
function isWordYearShape(runes) {
  const n = runes.length;
  const start = skipCoreSeparators(runes, 0, 6);
  // Core-first: core, up to three separators, digits, tail.
  for (const core of letterCoreCandidates(runes, start)) {
    if (core.letters < 2) continue;
    const j = skipCoreSeparators(runes, core.end, 3);
    const [end, digits] = parseDigitRun(runes, j);
    if (digits >= 2 && digits <= 8) {
      const tail = n - end;
      if (tail <= 3 || (core.letters <= 5 && digits >= 4 && tail <= 8)) {
        return true;
      }
    }
  }
  // Digits-first: digits, up to three separators, core, tail.
  const [end, digits] = parseDigitRun(runes, start);
  if (digits >= 2 && digits <= 8) {
    const j = skipCoreSeparators(runes, end, 3);
    for (const core of letterCoreCandidates(runes, j)) {
      if (core.letters < 2) continue;
      const tail = n - core.end;
      if (tail <= 4 || (core.letters <= 5 && digits >= 4 && tail <= 8)) {
        return true;
      }
    }
  }
  return false;
}

// wordYearAggregateWeak: 2+ occurrences of (core, up to three
// separators, 2-8 digits) covering at least half the
// passphrase, or 3+ covering at least 40% — filler dilution
// does not save it. A 2-letter core needs a 4+ digit run in
// aggregate. Scanned left to right, non-overlapping.
// Mirrors handlers/backup.go.
function wordYearAggregateWeak(runes) {
  const n = runes.length;
  let occurrences = 0, covered = 0;
  for (let i = 0; i < n;) {
    if (!/\p{L}/u.test(runes[i])) { i++; continue; }
    let matched = false;
    for (const core of letterCoreCandidates(runes, i)) {
      if (core.letters < 2) continue;
      const j = skipCoreSeparators(runes, core.end, 3);
      const [end, digits] = parseDigitRun(runes, j);
      if (digits >= 2 && digits <= 8 &&
          (core.letters >= 3 || digits >= 4)) {
        occurrences++;
        covered += end - i;
        i = end;
        matched = true;
        break;
      }
    }
    if (!matched) {
      const [end] = scanLetterChunk(runes, i);
      i = end;
    }
  }
  return (occurrences >= 2 && covered * 2 >= n) ||
    (occurrences >= 3 && covered * 5 >= n * 2);
}

// allWordsWeak judges the all-letter-tokens shape, however
// separated: tokens are letter chunks (marks attached, not
// counted as letters) and every separator run must look like
// a word separator — a single non-letter rune (space,
// punctuation, symbol or digit: "correct.horse.battery",
// "correct1horse1battery"), or 2-4 runes of space/
// punctuation, all digits, or one repeated rune. Leading/
// trailing separator runs of up to 6 runes count. 2-3 tokens
// need 23+ total letters unless every token looks random;
// 4+ tokens need 20+ total letters unless every token looks
// random. Mirrors handlers/backup.go.
function allWordsWeak(runes) {
  const tokens = [];
  const tokenLetters = [];
  let i = 0, leading = 0;
  while (i < runes.length && !/\p{L}/u.test(runes[i])) {
    i++;
    leading++;
  }
  if (leading > 6) return false;
  while (i < runes.length) {
    const start = i;
    const [end, letters] = scanLetterChunk(runes, i);
    tokens.push(runes.slice(start, end));
    tokenLetters.push(letters);
    i = end;
    if (i >= runes.length) break;
    const sepStart = i;
    while (i < runes.length && !/\p{L}/u.test(runes[i])) i++;
    const sep = runes.slice(sepStart, i);
    if (i >= runes.length) {
      if (sep.length > 6) return false;
      break;
    }
    if (!allWordsSeparatorOK(sep)) return false;
  }
  if (tokens.length < 2) return false;
  const total = tokenLetters.reduce((sum, c) => sum + c, 0);
  if (tokens.length <= 3) {
    if (total >= 23) return false;
    for (let idx = 0; idx < tokens.length; idx++) {
      if (tokenLetters[idx] < 6 || !tokenLooksRandom(tokens[idx])) {
        return true;
      }
    }
    return false;
  }
  if (total >= 20) return false;
  for (let idx = 0; idx < tokens.length; idx++) {
    if (tokenLetters[idx] < 3 || !tokenLooksRandom(tokens[idx])) {
      return true;
    }
  }
  return false;
}

// allWordsSeparatorOK: see allWordsWeak.
function allWordsSeparatorOK(sep) {
  if (sep.length === 1) return true;
  if (sep.length > 4) return false;
  let spacePunct = true, digits = true, same = true;
  for (const r of sep) {
    if (!/\p{White_Space}|\p{P}/u.test(r)) spacePunct = false;
    if (!isPassphraseDigit(r)) digits = false;
    if (r !== sep[0]) same = false;
  }
  return spacePunct || digits || same;
}

// tokenLooksRandom: non-titlecase mixed case (an uppercase
// letter after the first, with lowercase present), or a vowel
// ratio at most 20% (vowels aeiou, either case) — "Xkqzvpr"
// and "mQwztbn" yes, "Correct" (titlecase is just a
// capitalized word) and "correct" no.
function tokenLooksRandom(tok) {
  let lower = false, upperAfterFirst = false, vowels = 0, letters = 0;
  for (const r of tok) {
    if (!/\p{L}/u.test(r)) continue;
    if (/\p{Ll}/u.test(r)) lower = true;
    if (/\p{Lu}/u.test(r) && letters > 0) upperAfterFirst = true;
    letters++;
    if ("aeiouAEIOU".includes(r)) vowels++;
  }
  return (lower && upperAfterFirst) || vowels * 5 <= letters;
}

// isEmojiBase: can flank a ZWJ / carry VS16 in a legitimate
// emoji sequence (category So, misc-symbols/dingbats block, or
// the pictographic planes). Mirrors handlers/backup.go.
function isEmojiBase(r) {
  const cp = r.codePointAt(0);
  return /\p{So}/u.test(r) ||
    (cp >= 0x2600 && cp <= 0x27bf) ||
    (cp >= 0x1f000 && cp <= 0x1faff);
}

// runeOccurrences: every [start, end) interval where needle
// (rune array) occurs in haystack (rune array), overlapping
// included. Mirrors handlers/backup.go.
function runeOccurrences(haystack, needle) {
  const out = [];
  if (!needle.length || haystack.length < needle.length) return out;
  for (let i = 0; i + needle.length <= haystack.length; i++) {
    let match = true;
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) { match = false; break; }
    }
    if (match) out.push([i, i + needle.length]);
  }
  return out;
}

// Common-word table, precomputed once (round 9 perf): the
// list mirrors commonPassphraseWords in handlers/backup.go
// exactly (order + duplicates); reversed forms, rune arrays
// and deletion variants are built once instead of per check.
const COMMON_PASSPHRASE_WORDS = [
    "password", "passwd", "qwerty", "letmein", "welcome", "admin",
    "changeme", "drivestash", "xarcvault", "xarchive", "123456", "654321", "123456789",
    "987654321", "abc123", "iloveyou", "monkey", "dragon", "football",
    "sunshine", "master", "shadow", "hello", "jakarta", "bismillah",
    "indonesia", "superman", "batman", "princess", "qwertyuiop", "asdfghjkl",
    "zxcvbnm", "abcdef", "fedcba", "january", "february", "march", "april",
    "august", "september", "october", "november", "december", "januari",
    "februari", "maret", "agustus", "oktober", "desember", "monday",
    "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday",
    "senin", "selasa", "kamis", "jumat", "sabtu", "minggu", "michael",
    "jordan", "james", "robert", "david", "william", "richard", "joseph",
    "thomas", "charles", "daniel", "matthew", "anthony", "donald", "steven",
    "andrew", "joshua", "kevin", "brian", "george", "edward", "ronald",
    "timothy", "jason", "jeffrey", "jacob", "nicholas", "jonathan",
    "stephen", "larry", "justin", "scott", "frank", "brandon", "benjamin",
    "samuel", "gregory", "alexander", "patrick", "dennis", "jerry", "tyler",
    "aaron", "nathan", "henry", "douglas", "zachary", "ethan", "jeremy",
    "harold", "keith", "christian", "roger", "terry", "austin", "gerald",
    "jordan", "bryan", "billy", "bruce", "albert", "willie", "wayne",
    "elijah", "randy", "patricia", "jennifer", "linda", "elizabeth",
    "barbara", "susan", "jessica", "sarah", "karen", "nancy", "betty",
    "margaret", "sandra", "ashley", "kimberly", "emily", "michelle",
    "amanda", "melissa", "deborah", "stephanie", "rebecca", "sharon",
    "laura", "cynthia", "kathleen", "angela", "shirley", "brenda", "pamela",
    "nicole", "helen", "samantha", "katherine", "christine", "debra",
    "rachel", "carolyn", "janet", "maria", "olivia", "heather", "diane",
    "julie", "joyce", "victoria", "kelly", "christina", "lauren", "evelyn",
    "judith", "andrea", "hannah", "megan", "cheryl", "jacqueline", "martha",
    "madison", "teresa", "gloria", "janice", "grace", "julia", "theresa",
    "beverly", "denise", "marilyn", "amber", "danielle", "abigail",
    "brittany", "diana", "natalie", "sophia", "alexis", "kayla", "bambang",
    "slamet", "sutrisno", "supardi", "suparman", "suryadi", "wahyudi",
    "hidayat", "nugroho", "pratama", "saputra", "saputri", "lestari",
    "rahmawati", "fitriani", "anggraini", "puspita", "yanti", "surabaya",
    "bandung", "medan", "semarang", "makassar", "palembang", "tangerang",
    "depok", "bekasi", "bogor", "yogyakarta", "jogja", "malang", "batam",
    "pekanbaru", "denpasar", "lombok", "garuda", "merdeka", "pancasila",
    "nusantara", "archipelago", "sayang", "cinta", "kasih", "selamat",
    "bahagia", "sejahtera", "makmur", "sentosa", "abadi", "facebook",
    "google", "youtube", "instagram", "twitter", "tiktok", "whatsapp",
    "telegram", "netflix", "amazon", "apple", "microsoft", "samsung",
    "tokopedia", "shopee", "gojek", "computer", "internet", "freedom",
    "liberty", "victory", "champion", "warrior", "hunter", "killer",
    "golden", "silver", "diamond", "crystal", "thunder", "lightning",
    "storm", "ocean", "river", "mountain", "forest", "garden", "flower",
    "rainbow", "sunset", "sunrise", "winter", "summer", "autumn", "spring",
    "season", "holiday", "birthday", "family", "friend", "forever", "always",
    "never", "secret", "private", "public", "access", "system", "server",
    "network", "security", "quick", "brown", "jumps", "lazy",
    "elephant"].map((word) => {
  const runes = [...word];
  const reversedRunes = [...runes].reverse();
  const deletions = (arr) => arr.map((_, i) =>
    arr.slice(0, i).join("") + arr.slice(i + 1).join(""));
  return {
    word,
    runes,
    reversed: reversedRunes.join(""),
    reversedRunes,
    wordRunes: runes.length,
    alpha: /^\p{L}+$/u.test(word),
    deletions: deletions(runes),
    reversedDeletions: deletions(reversedRunes)
  };
});

function backupPassphraseWeak(passphrase) {
  // Raw-length cap before normalize/spread (round 8 perf): a
  // giant paste must not freeze the tab. 8192 UTF-16 units is
  // far above any 1024-code-point passphrase that could pass.
  if (passphrase.length > 8192) return true;
  passphrase = passphrase.normalize("NFC");
  const runes = [...passphrase];
  const n = runes.length;
  if (n === 0) return true;
  // Length cap before the O(n^2) repetition scans: a giant paste
  // must not freeze the tab (backend cap note for integrator).
  if (n > 1024) return true;
  // Invisible padding: format characters, variation selectors,
  // soft hyphens, line/paragraph separators, and leading/
  // trailing whitespace inflate length without guesswork.
  // Go strings.TrimSpace, not JS trim(): Go also strips U+0085
  // (NEL), which JS trim leaves — that divergence let a
  // NEL-padded passphrase pass here and burn a step-up on the
  // backend's 400 (round 6).
  const goTrimmed = passphrase.replace(
    /^[\t\n\v\f\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+|[\t\n\v\f\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+$/g, "");
  if (goTrimmed !== passphrase) return true;
  // Padding density (round 8): private-use runes and joiners
  // between letters are legitimate in small numbers but
  // inflate length/distinct/entropy when stacked; emoji
  // ZWJ/VS16 sequences are legitimate text. Stacked combining
  // marks (3+ in a row) likewise inflate without guesswork.
  let letters = 0, joiners = 0, privateUse = 0, markRun = 0;
  for (let i = 0; i < n; i++) {
    const r = runes[i];
    const cp = r.codePointAt(0);
    if (/\p{L}/u.test(r)) letters++;
    if (/\p{M}/u.test(r)) {
      if (++markRun >= 3) return true;
    } else {
      markRun = 0;
    }
    if (cp === 0x200c || cp === 0x200d) {
      // ZWNJ/ZWJ: legitimate between letters (a mark may
      // precede, as in Indic consonant+virama+ZWJ+consonant)
      // or between emoji bases; at an end or next to
      // digits/symbols/spaces they are padding again.
      if (i === 0 || i === n - 1) return true;
      const prev = runes[i - 1], next = runes[i + 1];
      if (isEmojiBase(prev) && isEmojiBase(next)) continue;
      if ((/\p{L}|\p{M}/u.test(prev)) && /\p{L}/u.test(next)) {
        joiners++;
        continue;
      }
      return true;
    }
    if (cp === 0xfe0f) {
      // VS16: emoji presentation selector, only after an
      // emoji base.
      if (i > 0 && isEmojiBase(runes[i - 1])) continue;
      return true;
    }
    if (/\p{Co}/u.test(r)) {
      if (++privateUse > 2) return true;
      continue;
    }
    if (/\p{White_Space}/u.test(r)) {
      // Only single interior ASCII spaces: tabs, newlines,
      // NBSP and doubled spaces are invisible length.
      if (r !== " " || (i > 0 && runes[i - 1] === " ")) return true;
      continue;
    }
    if (/\p{Cf}|\p{Cc}|\p{Cn}/u.test(r) ||
        (cp >= 0xfe00 && cp <= 0xfe0e) ||
        (cp >= 0xe0100 && cp <= 0xe01ef) ||
        (cp >= 0x180b && cp <= 0x180f) ||
        (cp >= 0xfdd0 && cp <= 0xfdef) ||
        (cp & 0xfffe) === 0xfffe ||
        cp === 0x00ad || cp === 0x034f || cp === 0x17b4 ||
        cp === 0x17b5 || cp === 0x2028 || cp === 0x2029 ||
        cp === 0x2800 || cp === 0xfffc || cp === 0x115f ||
        cp === 0x1160 || cp === 0x3164 || cp === 0xffa0) {
      return true;
    }
  }
  if (3 * joiners > letters) return true;
  // Repetition of a shorter unit, exact or case-folded. Fold
  // per rune like Go strings.ToLower: JS toLowerCase expands
  // U+0130 (İ) to two code points, shifting the repetition
  // scan and missing an exact repeat (round 6).
  const folded = runes.map((r) => {
    if (r === "\u0130") return "i";
    const lower = [...r.toLowerCase()];
    return lower.length === 1 ? lower[0] : lower[0];
  });
  for (let unit = 1; unit * 2 <= n; unit++) {
    if (n % unit !== 0) continue;
    let repeats = true;
    for (let i = unit; i < n; i++) {
      if (folded[i] !== folded[i % unit]) { repeats = false; break; }
    }
    if (repeats) return true;
  }
  // Near-repetition: unit >= 4 repeated with a few characters
  // changed, mismatch budget max(1, n/10).
  for (let unit = 4; unit * 2 <= n; unit++) {
    let mismatches = 0;
    for (let i = unit; i < n; i++) {
      if (folded[i] !== folded[i % unit]) mismatches++;
    }
    if (mismatches <= Math.max(1, Math.floor(n / 10))) return true;
  }
  // Common patterns on the NFKC + homoglyph + leet/separator-
  // folded form, including reversed words and words with up to
  // two inserted characters.
  const normalized = foldPassphraseForCommonCheck(passphrase);
  const normalizedArr = [...normalized];
  const normalizedRunes = normalizedArr.length;
  // NFKC expansion cap (round 9 perf): a 1024-rune paste of
  // compatibility ligatures expands ~11x in the folded form
  // and the 317-word fuzzy scans froze the tab for seconds.
  // Such a passphrase is padding-shaped anyway; fail it here
  // (before any step-up) instead of scanning it.
  if (normalizedRunes > 4096) return true;
  // Aggregate dictionary coverage (rounds 8-9): the per-word
  // waiver judges each listed word alone, so a passphrase
  // CONSTRUCTED from listed words (exact or mutated by one
  // character each) waived every word individually.
  // Exact/reverse AND mutated (insertion / edit-1) occurrence
  // intervals are collected and judged in aggregate after the
  // loop, with no waiver. A mutated interval counts only when
  // adjacency-supported — another listed word's interval
  // (exact or mutated, different word) starts within 2 runes
  // after it ends or ends within 2 runes before it starts, as
  // tiling a construction does. Distinct counting is
  // deduplicated by word string (the list contains "jordan"
  // twice).
  const exactIntervals = [];
  const mutatedIntervals = [];
  for (const entry of COMMON_PASSPHRASE_WORDS) {
    const exact = [
      ...runeOccurrences(normalizedArr, entry.runes),
      ...runeOccurrences(normalizedArr, entry.reversedRunes)];
    const mutated = [
      ...insertionIntervals(normalizedArr, entry.runes, 2),
      ...insertionIntervals(normalizedArr, entry.reversedRunes, 2)];
    if (entry.word.length >= 6 && entry.alpha) {
      // Edit distance 1 (substitution/deletion), either
      // direction, alphabetic words of 6+ letters only.
      mutated.push(
        ...substitutionIntervals(normalizedArr, entry.runes),
        ...substitutionIntervals(normalizedArr, entry.reversedRunes),
        ...deletionIntervals(normalizedArr, entry.deletions),
        ...deletionIntervals(normalizedArr, entry.reversedDeletions));
    }
    if (exact.length + mutated.length === 0) continue;
    // Waiver: a long passphrase merely containing a common
    // word, where the word covers at most 30% of the folded
    // form and at least 20 folded runes remain outside it.
    // Waived words still count toward aggregate coverage.
    const wordRunes = entry.wordRunes;
    if (n < 28 || wordRunes > 0.30 * normalizedRunes ||
        normalizedRunes - wordRunes < 20) {
      return true;
    }
    for (const [from, to] of exact) {
      exactIntervals.push({ word: entry.word, start: from, end: to });
    }
    for (const [from, to] of mutated) {
      mutatedIntervals.push({ word: entry.word, start: from, end: to });
    }
  }
  const covered = new Array(normalizedRunes).fill(false);
  let coveredRunes = 0, distinctCovered = 0;
  const distinctCoveredWords = new Set();
  const coverInterval = (iv) => {
    if (!distinctCoveredWords.has(iv.word)) {
      distinctCoveredWords.add(iv.word);
      distinctCovered++;
    }
    for (let i = iv.start; i < iv.end; i++) {
      if (!covered[i]) { covered[i] = true; coveredRunes++; }
    }
  };
  for (const iv of exactIntervals) coverInterval(iv);
  // Adjacency support for mutated intervals, via the words of
  // intervals starting/ending at each position.
  const startWords = new Map();
  const endWords = new Map();
  for (const iv of [...exactIntervals, ...mutatedIntervals]) {
    if (!startWords.has(iv.start)) startWords.set(iv.start, new Set());
    startWords.get(iv.start).add(iv.word);
    if (!endWords.has(iv.end)) endWords.set(iv.end, new Set());
    endWords.get(iv.end).add(iv.word);
  }
  for (const iv of mutatedIntervals) {
    let supported = false;
    for (let d = 0; d <= 2 && !supported; d++) {
      for (const word of startWords.get(iv.end + d) || []) {
        if (word !== iv.word) supported = true;
      }
      for (const word of endWords.get(iv.start - d) || []) {
        if (word !== iv.word) supported = true;
      }
    }
    if (supported) coverInterval(iv);
  }
  // Word sequences, judged in aggregate (round 9): two
  // sequences summed, or a sequence used as predictable filler
  // diluting dictionary coverage, is the same construction as
  // one long run. Short passphrases are condemned by any
  // 3-word run; longer ones by coverage.
  const [seqIntervals, seqUnion, seqMaxWords] =
    wordSequenceRuns(normalizedArr);
  if (seqMaxWords >= 3 && n < 28) return true;
  if (normalizedRunes > 0) {
    const combined = [...covered];
    let combinedRunes = coveredRunes;
    for (const [from, to] of seqIntervals) {
      for (let i = from; i < to; i++) {
        if (!combined[i]) { combined[i] = true; combinedRunes++; }
      }
    }
    // >= 60% dictionary/sequence-built; >= 50% with at least
    // two contributing words/runs; 3+ distinct listed words /
    // sequence runs covering >= 40%; a sequence union alone
    // covering >= 50%, or 2+ sequence runs covering >= 40%:
    // construction, not coincidence.
    if (combinedRunes * 5 >= normalizedRunes * 3 ||
        (distinctCovered + seqIntervals.length >= 2 &&
          combinedRunes * 2 >= normalizedRunes) ||
        (distinctCovered + seqIntervals.length >= 3 &&
          combinedRunes * 5 >= normalizedRunes * 2) ||
        seqUnion * 2 >= normalizedRunes ||
        (seqIntervals.length >= 2 &&
          seqUnion * 5 >= normalizedRunes * 2)) {
      return true;
    }
  }
  // Step 5b (round 9): word+year/digit shape generically (any
  // core word, listed or not, either order, Nd/No digits in
  // any script, split cores/years) at any length, plus the
  // occurrence aggregate; caseless-script sequences;
  // all-words phrases however separated.
  if (isWordYearShape(runes) || wordYearAggregateWeak(runes)) {
    return true;
  }
  if (loSequenceWeak(runes)) return true;
  if (allWordsWeak(runes)) return true;
  // Core+reverse palindrome on the normalized form.
  if (isCorePlusReverse(normalized)) return true;
  // Character classes, length-scaled by effective length.
  // Caseless letters (category Lo: CJK, Arabic, Hebrew, Thai,
  // Hangul, ...) are their own letter class, not "symbol",
  // but only when Lo runes >= 2 AND >= 10% of letters: token
  // Lo runes among Latin/digits do not mint a class.
  // Combining marks mint no class at all (round 9): a mark
  // after every base rune inflated length, distinct count,
  // entropy and the symbol class without guesswork. Marks are
  // padding-excluded universally — classes, distinct, entropy
  // and effective length — while legitimate pointed Hebrew/
  // Arabic, Thai and Indic text is judged on its base
  // letters. Private-use runes likewise mint no class.
  // Digits are Nd or No.
  let lower = false, upper = false, digit = false, symbol = false;
  let loRunes = 0;
  for (const r of runes) {
    if (/\p{M}/u.test(r)) { /* padding: no class credit */ }
    else if (/\p{Ll}/u.test(r)) lower = true;
    else if (/\p{Lu}/u.test(r)) upper = true;
    else if (isPassphraseDigit(r)) digit = true;
    else if (/\p{Lo}/u.test(r)) loRunes++;
    else if (/\p{Co}/u.test(r)) { /* padding: no class credit */ }
    else symbol = true;
  }
  const caseless = loRunes >= 2 && letters > 0 &&
    loRunes * 10 >= letters;
  const classes = [lower, upper, digit, symbol, caseless]
    .filter(Boolean).length;
  const words = passphrase.split(
    /[\t\n\v\f\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+/u)
    .filter(Boolean).length;
  // Distinct/entropy and the effective length (counted)
  // exclude padding runes (marks, joiners, VS16, private-use):
  // they must not inflate any of those metrics, nor push the
  // passphrase over a length threshold.
  const counts = new Map();
  let counted = 0;
  for (const r of runes) {
    const cp = r.codePointAt(0);
    if (cp === 0x200c || cp === 0x200d || cp === 0xfe0f ||
        /\p{M}|\p{Co}/u.test(r)) {
      continue;
    }
    counts.set(r, (counts.get(r) || 0) + 1);
    counted++;
  }
  // A long passphrase with many distinct runes carries its
  // strength in length+variety even in one class and with no
  // spaces; Lo-dominant text (spaceless CJK phrase) is judged
  // on length+distinct+entropy, not Latin class counts.
  // Entropy below still applies to both.
  const distinctRunes = counts.size;
  const longVaried = counted >= 24 && distinctRunes >= 12;
  const loDominant = letters > 0 && loRunes * 5 >= letters * 3 &&
    counted >= 12 && distinctRunes >= 10;
  if (counted < 16 && classes < 3 && !loDominant) return true;
  if (counted < 24 && classes < 2 && !longVaried && !loDominant) {
    return true;
  }
  if (counted >= 24 && classes < 2 && words < 4 && !longVaried &&
      !loDominant) return true;
  // Sequence runs, length-scaled by effective length.
  let seqLimit = 4;
  if (counted >= 20) seqLimit = 6;
  if (counted >= 32) seqLimit = 8;
  if (longestSequenceRun(folded) >= seqLimit) return true;
  if (longestKeyboardRun(folded) >= seqLimit) return true;
  // Keyboard walk limit deliberately does not scale like
  // seqLimit (a column is at most 4 keys): 6 for short
  // passphrases, 8 from counted >= 20.
  if (longestKeyboardWalk(folded) >= (counted >= 20 ? 8 : 6)) {
    return true;
  }
  // Distinct runes + per-rune Shannon entropy over the
  // counted (non-padding) runes.
  if (counts.size < 6 || counted === 0) return true;
  let entropyPerRune = 0;
  for (const c of counts.values()) {
    const p = c / counted;
    entropyPerRune -= p * Math.log2(p);
  }
  // Exactly 12 counted runes with 4 classes: sample-entropy
  // ceiling is ~43 bits, so the floor relaxes to 36 for that
  // shape only.
  const entropyFloor = (counted === 12 && classes === 4) ? 36 : 40;
  return entropyPerRune * counted < entropyFloor;
}

window.__drivestashPassphraseWeak = backupPassphraseWeak;
})();
