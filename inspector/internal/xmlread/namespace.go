package xmlread

const (
	nsXML   = "http://www.w3.org/XML/1998/namespace"
	nsXMLNS = "http://www.w3.org/2000/xmlns/"
)

// The numbers of the namespaces that are not declared (the others are 1, 2, ...): none, that of xml, and the
// one that the declarations themselves are in.
const (
	noSpace    = 0
	xmlSpace   = -1
	xmlnsSpace = -2
)

// declare takes the declaration of a namespace that an attribute of the tag
// is, if it is one: xmlns="uri" for the default, xmlns:p="uri" for a prefix.
// xmlns is never declared, xml only as its own namespace and nothing else is
// that namespace, nothing is the namespace of the xmlns prefix, and a prefix
// is not undeclared (the default may be).
func (p *reader) declare(a attr) error {
	prefix, ok := p.declares(a)
	if !ok {
		return nil
	}
	switch {
	case prefix == "xmlns", a.value == nsXMLNS, (prefix == "xml") != (a.value == nsXML), prefix != "" && a.value == "":
		return ErrInvalid
	}
	id := noSpace
	if a.value != "" {
		if id = p.uris[a.value]; id == 0 {
			id = len(p.uris) + 1
			p.uris[a.value] = id
		}
	}
	p.ns[prefix] = append(p.ns[prefix], id)
	p.undo = append(p.undo, prefix)
	return nil
}

// declares reports whether the attribute is a declaration of a namespace, and
// of which prefix ("" for the default).
func (p *reader) declares(a attr) (prefix string, ok bool) {
	switch {
	case a.colon < 0:
		return "", string(p.b[a.s:a.e]) == "xmlns"
	case string(p.b[a.s:a.colon]) == "xmlns":
		return string(p.b[a.colon+1 : a.e]), true
	}
	return "", false
}

// namespace gives the number of the namespace of a name (b[s:colon] is its
// prefix, colon < 0 when it has none): ok is false when the prefix is not
// declared or is xmlns. The default namespace is the one of an element without
// prefix, not of an attribute.
func (p *reader) namespace(s, colon int, element bool) (id int, ok bool) {
	if colon < 0 {
		if u := p.ns[""]; element && len(u) > 0 {
			return u[len(u)-1], true
		}
		return noSpace, true
	}
	switch string(p.b[s:colon]) {
	case "xml":
		return xmlSpace, true
	case "xmlns":
		return 0, false
	}
	u := p.ns[string(p.b[s:colon])]
	if len(u) == 0 {
		return 0, false
	}
	return u[len(u)-1], true
}

// distinct checks the attributes of the tag: the prefix of each is declared,
// and no two are the same name, which is the namespace of the prefix and the
// local part (a declaration is the name as written, in a namespace of its own).
// The names are put in a map, so the time is not that of comparing each pair,
// and the namespace is a number, so a long one is not hashed for each attribute.
func (p *reader) distinct() error {
	type name struct {
		space int
		local string
	}
	var seen map[name]bool
	if len(p.tag) > 1 {
		seen = make(map[name]bool, len(p.tag))
	}
	for _, a := range p.tag {
		space, local := xmlnsSpace, a.s // a declaration is its name as written
		if _, ok := p.declares(a); !ok {
			var ok bool
			if space, ok = p.namespace(a.s, a.colon, false); !ok {
				return ErrInvalid
			}
			if local = a.s; a.colon >= 0 { // the part after the colon
				local = a.colon + 1
			}
		}
		if seen != nil {
			n := name{space, string(p.b[local:a.e])}
			if seen[n] {
				return ErrInvalid
			}
			seen[n] = true
		}
	}
	return nil
}

// unbind takes back the declarations that elements made after mark.
func (p *reader) unbind(mark int) {
	for len(p.undo) > mark {
		k := len(p.undo) - 1
		prefix := p.undo[k]
		if u := p.ns[prefix]; len(u) > 1 {
			p.ns[prefix] = u[:len(u)-1]
		} else {
			delete(p.ns, prefix)
		}
		p.undo = p.undo[:k]
	}
}
