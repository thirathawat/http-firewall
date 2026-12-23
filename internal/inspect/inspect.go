// Package inspect collects the texts of a request that can carry an attack, and decodes
// them, or the text of a response, in the ways that a receiver might.
package inspect

import (
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// maxPercentDecodings also finds text that a client encodes once more than usual to hide it.
const maxPercentDecodings = 2

// Texts returns the path, query, host, header values, and body of r in every form from
// [Forms]. It ignores the declared type of the body, which an attacker could choose so
// that the body isn't decoded.
func Texts(r *http.Request, body []byte) []string {
	parts := []string{r.URL.EscapedPath(), r.URL.RawQuery, r.Host}
	for _, values := range r.Header {
		parts = append(parts, values...)
	}
	for _, cookie := range r.Header["Cookie"] {
		parts = append(parts, decodeCookieEscapes(cookie))
	}

	texts := Forms(string(body))
	for _, part := range parts {
		texts = append(texts, Forms(part)...)
		if strings.ContainsAny(part, "%+") {
			// Outside of queries, most applications don't read a plus sign as a space.
			texts = append(texts, decodeInSteps(part, "+")...)
		}
	}
	return texts
}

// Forms returns text as it is, and then the different results of decoding it as an
// application might: percent-encoding with plus signs for spaces, JSON escapes, and both
// in any order. Decoding skips invalid escapes, because some applications accept them.
// Each of these forms is also there without NUL bytes, which turns ASCII characters in
// UTF-16 and UTF-32 into plain ones.
//
// It returns each step instead of only the last one, because decoding too much can hide
// an attack too.
func Forms(text string) []string { return decodeInSteps(text, " ") }

// decodeInSteps is [Forms] with a choice of what a plus sign stands for.
func decodeInSteps(text, plus string) []string {
	var forms []string
	add := func(texts ...string) {
		for _, text := range texts {
			for _, form := range []string{text, removeNUL(text)} {
				if !slices.Contains(forms, form) {
					forms = append(forms, form)
				}
			}
		}
	}
	replacePlus := func(text string) string { return strings.ReplaceAll(text, "+", plus) }
	keep := func(text string) string { return text }
	// Some applications remove NUL bytes only at the end, others before the next step.
	for _, clean := range []func(string) string{keep, removeNUL} {
		text := clean(text)
		// Only the first step still has its JSON escapes. Few applications decode them twice.
		steps := []string{text, clean(decodeJSONEscapes(text))}
		add(steps...)
		for range maxPercentDecodings {
			for i, step := range steps {
				steps[i] = clean(DecodePercent(replacePlus(step)))
			}
			steps = append(steps, clean(decodeJSONEscapes(steps[0])))
			add(steps...)
		}
		if strings.Contains(text, "%u") {
			decoded := clean(decodePercentUnicode(replacePlus(text)))
			add(decoded, decodeJSONEscapes(decoded))
		}
	}
	return forms
}

func removeNUL(text string) string { return strings.ReplaceAll(text, "\x00", "") }

// DecodePercent decodes percent-encoded bytes once. It skips invalid escapes.
func DecodePercent(text string) string { return replaceEscapes(text, "%", decodeByte) }

// decodePercentUnicode decodes percent-encoded bytes, and also characters such as %u003c,
// which only ASP.NET and few others accept.
func decodePercentUnicode(text string) string {
	return replaceEscapes(text, "%", func(escape string) (string, int) {
		if decoded, size := decodeByte(escape); size > 0 {
			return decoded, size
		}
		return decodeUnicodeEscape(escape, "%")
	})
}

// decodeByte decodes the two hexadecimal digits of a byte at the start of text. It returns
// the length of what it decoded, or 0 if there are no such digits.
func decodeByte(text string) (decoded string, size int) {
	value, ok := parseNumber(text, 2, 16)
	if !ok {
		return "", 0
	}
	return string([]byte{byte(value)}), 2
}

// decodeCookieEscapes decodes a cookie in quotation marks like the standard library of
// Python: a backslash is before three octal digits, or before any other character.
func decodeCookieEscapes(text string) string {
	return replaceEscapes(text, `\`, func(escape string) (string, int) {
		if escape == "" {
			return "", 0
		}
		if value, ok := parseNumber(escape, 3, 8); ok && value <= math.MaxUint8 {
			return string([]byte{byte(value)}), 3
		}
		return escape[:1], 1
	})
}

// decodeJSONEscapes decodes the escapes of JSON strings anywhere in text. It doesn't
// parse the JSON, so an error in the JSON doesn't end the search.
func decodeJSONEscapes(text string) string {
	return replaceEscapes(text, `\`, func(escape string) (string, int) {
		if escape == "" {
			return "", 0
		}
		if decoded, ok := shortJSONEscapes[escape[0]]; ok {
			return decoded, 1
		}
		return decodeUnicodeEscape(escape, `\`)
	})
}

// shortJSONEscapes maps the character after a backslash to its meaning.
var shortJSONEscapes = map[byte]string{
	'"': `"`, '\\': `\`, '/': "/", 'b': "\b", 'f': "\f", 'n': "\n", 'r': "\r", 't': "\t",
}

// replaceEscapes decodes each escape in text. The function decode gets the text after a
// marker, and returns the decoded start of it and the length of that start. If the length
// is 0, the marker isn't part of an escape and stays.
func replaceEscapes(text, marker string, decode func(escape string) (decoded string, size int)) string {
	before, after, found := strings.Cut(text, marker)
	if !found {
		return text
	}
	var result strings.Builder
	for found {
		result.WriteString(before)
		decoded, size := decode(after)
		if size == 0 {
			result.WriteString(marker)
		}
		result.WriteString(decoded)
		before, after, found = strings.Cut(after[size:], marker)
	}
	result.WriteString(before)
	return result.String()
}

// decodeUnicodeEscape decodes an escape such as u003c at the start of text, or two of them
// with a marker between them that are one character in UTF-16. It returns the length of
// what it decoded, or 0 if there is no escape.
func decodeUnicodeEscape(text, marker string) (decoded string, size int) {
	const escapeSize = len("u003c")
	first, ok := parseUnicodeEscape(text)
	if !ok {
		return "", 0
	}
	if next, ok := strings.CutPrefix(text[escapeSize:], marker); ok {
		if second, ok := parseUnicodeEscape(next); ok {
			if pair := utf16.DecodeRune(first, second); pair != utf8.RuneError {
				return string(pair), 2*escapeSize + len(marker)
			}
		}
	}
	return string(first), escapeSize
}

// parseUnicodeEscape returns the value of an escape such as u003c at the start of text.
func parseUnicodeEscape(text string) (value rune, ok bool) {
	digits, ok := strings.CutPrefix(text, "u")
	if !ok {
		return 0, false
	}
	parsed, ok := parseNumber(digits, 4, 16)
	return rune(parsed), ok
}

// parseNumber returns the value of the first count characters of text, which must all be
// digits in base.
func parseNumber(text string, count, base int) (value uint64, ok bool) {
	if len(text) < count {
		return 0, false
	}
	value, err := strconv.ParseUint(text[:count], base, 16)
	return value, err == nil
}
