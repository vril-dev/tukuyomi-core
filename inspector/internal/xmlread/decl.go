package xmlread

import "strings"

// declItems are the items of the XML declaration, in their order, with
// what each may be.
var declItems = [...]struct {
	name string
	ok   func(string) bool
}{
	{"version", func(v string) bool { return v == "1.0" }},
	{"encoding", func(v string) bool { return strings.EqualFold(v, "utf-8") }},
	{"standalone", func(v string) bool { return v == "yes" || v == "no" }},
}

// decl reads the XML declaration from after its "<?xml": white space, version,
// then encoding and standalone if they are there, each once and in this order
// and after white space, and "?>".
func (p *reader) decl(i int) error {
	b := p.b
	for next := 0; ; {
		j := p.space(i)
		if j >= len(b) {
			return errEnd
		}
		if b[j] == '?' && next > 0 {
			end, err := p.expect(j, "?>")
			if err != nil {
				return err
			}
			p.i = end
			return nil
		}
		item := -1
		for k, it := range declItems {
			if b[j] == it.name[0] {
				item = k
			}
		}
		if j == i || item < next || next == 0 && item != 0 { // no white space, or out of order
			return ErrInvalid
		}
		var err error
		if i, err = p.declItem(j, item); err != nil {
			return err
		}
		next = item + 1
	}
}

// declItem reads one item of the declaration: its name, "=" (white space may
// stand around it) and a value in single or double quotes. It gives the place
// after the value.
func (p *reader) declItem(i, item int) (int, error) {
	b := p.b
	i, err := p.expect(i, declItems[item].name)
	if err != nil {
		return 0, err
	}
	if i = p.space(i); i >= len(b) {
		return 0, errEnd
	} else if b[i] != '=' {
		return 0, ErrInvalid
	}
	if i = p.space(i + 1); i >= len(b) {
		return 0, errEnd
	}
	q := b[i]
	if q != '"' && q != '\'' {
		return 0, ErrInvalid
	}
	v := i + 1
	for i = v; i >= len(b) || b[i] != q; i++ {
		if i >= len(b) {
			return 0, errEnd
		}
		if c := b[i]; !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '.' || c == '-') {
			return 0, ErrInvalid
		}
	}
	if !declItems[item].ok(string(b[v:i])) {
		return 0, ErrInvalid
	}
	return i + 1, nil
}
