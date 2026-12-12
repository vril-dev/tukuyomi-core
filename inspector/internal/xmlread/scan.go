package xmlread

import "unicode/utf8"

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n' }

// space skips the white space of XML from i on.
func (p *reader) space(i int) int {
	for i < len(p.b) && isSpace(p.b[i]) {
		i++
	}
	return i
}

// expect reads the text s at i, which has to be there, and gives the place
// after it. The input may end inside it (errEnd) but not differ from it.
func (p *reader) expect(i int, s string) (int, error) {
	for k := 0; k < len(s); k++ {
		if i+k >= len(p.b) {
			return 0, errEnd
		}
		if p.b[i+k] != s[k] {
			return 0, ErrInvalid
		}
	}
	return i + len(s), nil
}

// char reads the character that begins at i, which has to be one of XML 1.0:
// it gives its length. The input may end inside a UTF-8 character (errEnd);
// a byte sequence that is not UTF-8, U+FFFE and U+FFFF and the control
// characters other than tab and the line ends are errors.
func (p *reader) char(i int) (int, error) {
	c := p.b[i]
	if c < utf8.RuneSelf {
		if c >= 0x20 || c == '\t' || c == '\n' || c == '\r' {
			return 1, nil
		}
		return 0, ErrInvalid
	}
	r, n := utf8.DecodeRune(p.b[i:])
	switch {
	case r == utf8.RuneError && n <= 1:
		if !utf8.FullRune(p.b[i:]) {
			return 0, errEnd
		}
		return 0, ErrInvalid
	case r == 0xFFFE || r == 0xFFFF:
		return 0, ErrInvalid
	}
	return n, nil
}

// nameRanges are the characters that a name may begin with beyond the ASCII
// ones (XML 1.0 fifth edition), and nameMore those that it may go on with.
var (
	nameRanges = [...][2]rune{
		{0xC0, 0xD6}, {0xD8, 0xF6}, {0xF8, 0x2FF}, {0x370, 0x37D}, {0x37F, 0x1FFF}, {0x200C, 0x200D},
		{0x2070, 0x218F}, {0x2C00, 0x2FEF}, {0x3001, 0xD7FF}, {0xF900, 0xFDCF}, {0xFDF0, 0xFFFD}, {0x10000, 0xEFFFF},
	}
	nameMore = [...][2]rune{{0xB7, 0xB7}, {0x300, 0x36F}, {0x203F, 0x2040}}
)

func nameRune(r rune, first bool) bool {
	if r < utf8.RuneSelf {
		return 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || r == '_' || r == ':' ||
			!first && ('0' <= r && r <= '9' || r == '-' || r == '.')
	}
	for _, x := range nameRanges {
		if x[0] <= r && r <= x[1] {
			return true
		}
	}
	if !first {
		for _, x := range nameMore {
			if x[0] <= r && r <= x[1] {
				return true
			}
		}
	}
	return false
}

// name reads the name that begins at i and gives the place after it and where
// its colon is (-1: none). A name has at most one colon, with a name before it
// and one after it (a prefix and a local part), and ends at the first byte or
// character that a name does not have. The input ending first is the end of a
// construct: the name may go on.
func (p *reader) name(i int) (end, colon int, err error) {
	colon = -1
	first := true
	for j := i; ; {
		if j >= len(p.b) {
			return 0, 0, errEnd
		}
		r, n := rune(p.b[j]), 1
		if r >= utf8.RuneSelf {
			if r, n = utf8.DecodeRune(p.b[j:]); r == utf8.RuneError && n <= 1 {
				if !utf8.FullRune(p.b[j:]) {
					return 0, 0, errEnd
				}
				return 0, 0, ErrInvalid
			}
		}
		if !nameRune(r, first) {
			if first { // no name, or no name after the colon
				return 0, 0, ErrInvalid
			}
			return j, colon, nil
		}
		if r == ':' {
			if colon >= 0 || j == i {
				return 0, 0, ErrInvalid
			}
			colon, first = j, true
		} else {
			first = false
		}
		j += n
	}
}

// lineEnd puts the line end that starts at i (CR, or CR LF) in dst as the one
// LF that XML makes of it, and gives the place after it.
func (p *reader) lineEnd(dst *[]byte, i int) int {
	*dst = append(*dst, '\n')
	if i+1 < len(p.b) && p.b[i+1] == '\n' {
		return i + 2
	}
	return i + 1
}

// entities are the five that XML predefines (with the ";" that ends them).
var entities = [...]struct {
	name string
	val  byte
}{{"lt;", '<'}, {"gt;", '>'}, {"amp;", '&'}, {"apos;", '\''}, {"quot;", '"'}}

// ref resolves the reference that begins at i (an & ) once, puts what it is in
// dst and gives the place after it. A number is checked before it becomes a
// character: it has to be a character of XML 1.0, which a surrogate or a value
// past U+10FFFF is not. A name has to be one of the five entities, so the first
// byte that none of them goes on with is the error. The input ending in the
// middle of a reference is its end.
func (p *reader) ref(i int, dst *[]byte) (int, error) {
	b := p.b
	rest := b[i+1:]
	if len(rest) > 0 && rest[0] == '#' {
		j, base, n, digits := i+2, rune(10), rune(0), 0
		if j < len(b) && b[j] == 'x' {
			base, j = 16, j+1
		}
		for ; j < len(b); j++ {
			d := rune(-1)
			switch c := b[j]; {
			case '0' <= c && c <= '9':
				d = rune(c - '0')
			case base == 16 && 'a' <= c && c <= 'f':
				d = rune(c-'a') + 10
			case base == 16 && 'A' <= c && c <= 'F':
				d = rune(c-'A') + 10
			}
			if d < 0 {
				break
			}
			if n = n*base + d; n > utf8.MaxRune {
				return 0, ErrInvalid
			}
			digits++
		}
		switch {
		case j >= len(b):
			return 0, errEnd
		case b[j] != ';' || digits == 0:
			return 0, ErrInvalid
		case !(n == '\t' || n == '\n' || n == '\r' || 0x20 <= n && n <= 0xD7FF || 0xE000 <= n && n <= 0xFFFD || 0x10000 <= n):
			return 0, ErrInvalid
		}
		*dst = utf8.AppendRune(*dst, n)
		return j + 1, nil
	}
	ends := false
	for _, e := range entities {
		if len(rest) >= len(e.name) && string(rest[:len(e.name)]) == e.name {
			*dst = append(*dst, e.val)
			return i + 1 + len(e.name), nil
		}
		if len(rest) < len(e.name) && string(rest) == e.name[:len(rest)] {
			ends = true
		}
	}
	if ends {
		return 0, errEnd
	}
	return 0, ErrInvalid
}
