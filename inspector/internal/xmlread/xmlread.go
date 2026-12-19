// Package xmlread reads the body of a request that is XML, once, from its first
// byte to its last, and gives what the rules of the WAF look at: the character
// values and the attribute values. It is not encoding/xml, which cannot tell an
// error in the text from the end of the input, converts character references
// and drops what stood between the tokens before they can be checked.
//
// What it reads is UTF-8 and XML 1.0 without a DTD. These are errors: a DOCTYPE
// or any other declaration, an entity other than the five predefined, a
// character that XML 1.0 does not allow (also in a comment, an instruction, a
// CDATA section and a character reference), a name or a tag that is not well
// formed, tags that do not match, no root or a second one, text outside the
// root, a repeated attribute (also after the prefixes are resolved), a prefix
// that is not declared, a wrong use of xml and xmlns, a declaration that is not
// first or not version="1.0" encoding="UTF-8" standalone="yes|no" (the last two
// are optional), and more open elements, character values or attribute values
// than the limits say. It goes from byte to byte without recursion: the time
// follows the size of the body and the memory the limits.
//
// The character data of an element is one value: text, CDATA and references
// between two tags (a comment or an instruction does not cut it), trimmed once
// by strings.TrimSpace, none when nothing is left. A reference is resolved once,
// and a CR or a CR LF is one LF, as XML has it. An attribute is a value of its
// own (declarations of namespaces and empty values too). Names, comments and
// instructions are no values. After an error there are no values at all.
//
// A body that was cut stops where the client did not. When the input ends in the
// middle of a construct that is no error, and what was read is a value as usual.
// An unfinished CDATA section joins the data of the element. An unfinished
// comment, instruction or declaration adds nothing: for the application they
// stay what they are. An unfinished tag (attributes too), a form that is not yet
// decided (<, <!, <!-, <![CDA), a reference or a UTF-8 character is one more
// character value, from its first byte on, as the bytes are. An error is found
// at the first byte that no well formed body goes on with (a DOCTYPE at its third
// character, <1 at its second, &bad; at the first byte that no entity begins
// with, </s while r is open), so a mistake is never taken for the end. That is
// so in the text and the tags, which are what the rules see. In the name of an
// instruction, in the declaration (its values too) and in a name that stops in
// the middle of a UTF-8 character or of a byte order mark, the first byte that
// cannot go on is not looked for: the input that ends there is the end, and the
// bytes after the cut are not inspected anyway. What depends on the whole tag
// (a repeated attribute, a prefix) is found when it ends.
package xmlread

import (
	"bytes"
	"errors"
	"strings"
)

// Limits are what a body may have: open elements at once (Depth), and character
// values and attribute values, each of the two (Values).
type Limits struct{ Depth, Values int }

var (
	// ErrInvalid is the one error of Read: nothing of the body is in it.
	ErrInvalid = errors.New("invalid XML")
	// errEnd is the end of the input in the middle of a construct.
	errEnd = errors.New("the input ends in a construct")
)

// openElem is an element that is open: its name as written (b[s:e]) and the
// length of reader.undo when it opened.
type openElem struct{ s, e, mark int }

// attr is an attribute of the tag that is read: its name as written
// (b[s:e]), where the colon of the name is (-1: none) and its value.
type attr struct {
	s, e, colon int
	value       string
}

// reader reads one body. i is where it is, tail where the raw part of a cut
// body starts: the construct that it reads, the character reference or the
// incomplete UTF-8 character that ended the text, or the end (none).
type reader struct {
	b       []byte
	i, tail int
	cut     bool
	lim     Limits
	rooted  bool   // the root has been opened
	text    []byte // the character data of the element, not yet a value
	val     []byte // the value of the attribute that is read
	attrs   []string
	content []string
	open    []openElem
	tag     []attr
	undo    []string         // the prefixes that open elements declare, innermost last
	uris    map[string]int   // the namespaces declared so far, each with a number: a long one is hashed once
	ns      map[string][]int // prefix -> the numbers of its namespaces, innermost last; "" is the default
}

// Read reads the body b (one UTF-8 byte order mark in front is taken off). With
// cut, the end of the input in the middle of a construct is no error (see the
// top of the file). It gives the attribute values and the character values, or
// ErrInvalid and no values.
func Read(b []byte, cut bool, lim Limits) (attrs, content []string, err error) {
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	p := &reader{b: b, cut: cut, lim: lim, uris: map[string]int{}, ns: map[string][]int{}}
	err = p.read()
	switch {
	case err == errEnd && cut:
		if err = p.flush(); err == nil {
			err = p.value(string(b[p.tail:]))
		}
	case err == nil && (cut || len(p.open) == 0 && p.rooted):
		err = p.flush()
	default:
		err = ErrInvalid
	}
	if err != nil {
		return nil, nil, ErrInvalid
	}
	return p.attrs, p.content, nil
}

// read goes through the input construct by construct: character data, a tag,
// a comment, a processing instruction or a CDATA section.
func (p *reader) read() error {
	for p.i < len(p.b) {
		p.tail = p.i
		var err error
		switch {
		case p.b[p.i] != '<':
			err = p.chars()
		case p.i+1 >= len(p.b):
			err = errEnd
		case p.b[p.i+1] == '/':
			err = p.endTag()
		case p.b[p.i+1] == '?':
			err = p.pi()
		case p.b[p.i+1] == '!':
			err = p.bang()
		default:
			err = p.startTag()
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// flush makes the character data that was read a value.
func (p *reader) flush() error {
	s := strings.TrimSpace(string(p.text))
	p.text = p.text[:0]
	return p.value(s)
}

// value adds a character value (none for ""), within the limit.
func (p *reader) value(s string) error {
	if s == "" {
		return nil
	}
	if len(p.content) >= p.lim.Values {
		return ErrInvalid
	}
	p.content = append(p.content, s)
	return nil
}

// chars reads the character data up to the next tag or other markup. Outside
// the root there is white space only.
func (p *reader) chars() error {
	b, i := p.b, p.i
	for i < len(b) && b[i] != '<' {
		c := b[i]
		switch {
		case len(p.open) == 0:
			if !isSpace(c) {
				return ErrInvalid
			}
			i++
		case c == '&':
			p.tail = i
			var err error
			if i, err = p.ref(i, &p.text); err != nil {
				return err
			}
		case c == '\r':
			i = p.lineEnd(&p.text, i)
		case c == '>' && i >= 2 && b[i-1] == ']' && b[i-2] == ']': // not allowed in text
			return ErrInvalid
		default:
			n, err := p.char(i)
			if err != nil {
				p.tail = i
				return err
			}
			p.text = append(p.text, b[i:i+n]...)
			i += n
		}
	}
	p.i = i
	return nil
}

// bang reads what begins with <!: a comment or, in the root, a CDATA section.
// Whatever else follows is an error at the byte after the "<!", a DOCTYPE too.
func (p *reader) bang() error {
	i := p.i + 2
	if i >= len(p.b) {
		return errEnd
	}
	switch p.b[i] {
	case '-':
		i, err := p.expect(i, "--")
		if err != nil {
			return err
		}
		return p.comment(i)
	case '[':
		if len(p.open) == 0 { // none outside the root
			return ErrInvalid
		}
		i, err := p.expect(i, "[CDATA[")
		if err != nil {
			return err
		}
		return p.cdata(i)
	}
	return ErrInvalid
}

// comment reads a comment from after its "<!--" to the "-->". The characters
// are checked as everywhere and "--" is only the end.
func (p *reader) comment(i int) error {
	b := p.b
	p.tail = len(b) // nothing of a comment is added
	for i < len(b) {
		if b[i] == '-' && i+1 < len(b) && b[i+1] == '-' {
			if i+2 >= len(b) {
				return errEnd
			}
			if b[i+2] != '>' {
				return ErrInvalid
			}
			p.i = i + 3
			return nil
		}
		n, err := p.char(i)
		if err != nil {
			return err
		}
		i += n
	}
	return errEnd
}

// cdata reads a CDATA section from after its "<![CDATA[" to the "]]>". Its
// characters join the data of the element, those of an unfinished one too (a "]"
// or "]]" at the end among them); only a UTF-8 character that is not finished is
// left out, for the raw part.
func (p *reader) cdata(i int) error {
	b := p.b
	p.tail = len(b)
	for i < len(b) {
		if b[i] == ']' && i+2 < len(b) && b[i+1] == ']' && b[i+2] == '>' {
			p.i = i + 3
			return nil
		}
		if b[i] == '\r' {
			i = p.lineEnd(&p.text, i)
			continue
		}
		n, err := p.char(i)
		if err != nil {
			p.tail = i
			return err
		}
		p.text = append(p.text, b[i:i+n]...)
		i += n
	}
	return errEnd
}

// pi reads a processing instruction. Its content is no value. A name that is
// xml in any case is an error, but the declaration at the very start.
func (p *reader) pi() error {
	b := p.b
	p.tail = len(b) // nothing of an instruction, or of the declaration, is added
	i, colon, err := p.name(p.i + 2)
	if err != nil {
		return err
	}
	if colon >= 0 { // the target of an instruction is a name without a colon (a prefix is not its thing)
		return ErrInvalid
	}
	if target := b[p.i+2 : i]; bytes.EqualFold(target, []byte("xml")) {
		if p.i != 0 || string(target) != "xml" {
			return ErrInvalid
		}
		return p.decl(i)
	}
	if b[i] == '?' { // no content: ?> follows
		if i+1 >= len(b) {
			return errEnd
		}
		if b[i+1] != '>' {
			return ErrInvalid
		}
		p.i = i + 2
		return nil
	}
	if !isSpace(b[i]) {
		return ErrInvalid
	}
	for i < len(b) {
		if b[i] == '?' && i+1 < len(b) && b[i+1] == '>' {
			p.i = i + 2
			return nil
		}
		n, err := p.char(i)
		if err != nil {
			return err
		}
		i += n
	}
	return errEnd
}

// attrValue reads the value of an attribute from after its opening quote q to
// the closing one. A "<" is not allowed in it, a reference is resolved once.
func (p *reader) attrValue(i int, q byte) (string, int, error) {
	b := p.b
	p.val = p.val[:0]
	for i < len(b) {
		var err error
		switch c := b[i]; {
		case c == q:
			return string(p.val), i + 1, nil
		case c == '<':
			return "", 0, ErrInvalid
		case c == '&':
			i, err = p.ref(i, &p.val)
		case c == '\r':
			i = p.lineEnd(&p.val, i)
		default:
			var n int
			if n, err = p.char(i); err == nil {
				p.val = append(p.val, b[i:i+n]...)
				i += n
			}
		}
		if err != nil {
			return "", 0, err
		}
	}
	return "", 0, errEnd
}

// startTag reads a start tag or an empty-element tag. The attributes are told
// apart by the white space before each (and none else is allowed), and are
// counted as they come, so a tag with more than the limit is no cost to read.
// Nothing of the tag is kept until it ends: when the input ends in it, it is
// the raw part.
func (p *reader) startTag() error {
	b := p.b
	if len(p.open) == 0 && p.rooted || len(p.open) >= p.lim.Depth { // a second root, too deep
		return ErrInvalid
	}
	i, colon, err := p.name(p.i + 1)
	if err != nil {
		return err
	}
	s, e := p.i+1, i
	p.tag = p.tag[:0]
	for empty := false; ; {
		j := p.space(i)
		if j >= len(b) {
			return errEnd
		}
		if b[j] == '>' || b[j] == '/' {
			if empty = b[j] == '/'; empty {
				if j+1 >= len(b) {
					return errEnd
				}
				if b[j+1] != '>' {
					return ErrInvalid
				}
				j++
			}
			p.i = j + 1
			return p.element(s, e, colon, empty)
		}
		if j == i || len(p.attrs)+len(p.tag) >= p.lim.Values {
			return ErrInvalid
		}
		a := attr{s: j}
		if a.e, a.colon, err = p.name(j); err != nil {
			return err
		}
		if i = p.space(a.e); i >= len(b) {
			return errEnd
		} else if b[i] != '=' {
			return ErrInvalid
		}
		if i = p.space(i + 1); i >= len(b) {
			return errEnd
		} else if b[i] != '"' && b[i] != '\'' {
			return ErrInvalid
		}
		if a.value, i, err = p.attrValue(i+1, b[i]); err != nil {
			return err
		}
		p.tag = append(p.tag, a)
	}
}

// element opens the element of the tag that was read, name b[s:e], or opens
// and closes it (empty). It is checked against the depth and the root, then the
// namespaces: the declarations of the tag hold for its own name and its other
// attributes wherever in the tag they stand.
func (p *reader) element(s, e, colon int, empty bool) error {
	if err := p.flush(); err != nil {
		return err
	}
	mark := len(p.undo)
	for _, a := range p.tag {
		if err := p.declare(a); err != nil {
			return err
		}
	}
	if _, ok := p.namespace(s, colon, true); !ok {
		return ErrInvalid
	}
	if err := p.distinct(); err != nil {
		return err
	}
	for _, a := range p.tag {
		p.attrs = append(p.attrs, a.value)
	}
	p.rooted = true
	if empty {
		p.unbind(mark)
	} else {
		p.open = append(p.open, openElem{s, e, mark})
	}
	return nil
}

// endTag reads an end tag. It has to be the name of the element that is open,
// as written, and the first byte that is not goes down as an error, so an end
// tag that cannot be the one of the open element is an error before it ends.
func (p *reader) endTag() error {
	if len(p.open) == 0 {
		return ErrInvalid
	}
	o := p.open[len(p.open)-1]
	i, err := p.expect(p.i+2, string(p.b[o.s:o.e]))
	if err != nil {
		return err
	}
	if i = p.space(i); i >= len(p.b) {
		return errEnd
	} else if p.b[i] != '>' {
		return ErrInvalid
	}
	if err := p.flush(); err != nil {
		return err
	}
	p.unbind(o.mark)
	p.open = p.open[:len(p.open)-1]
	p.i = i + 1
	return nil
}
