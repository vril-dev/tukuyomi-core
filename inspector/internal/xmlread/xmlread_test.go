package xmlread

import (
	"reflect"
	"strings"
	"testing"
)

var lim = Limits{Depth: 64, Values: 1000}

func readXML(b []byte, cut bool) (attrs, content []string, err error) { return Read(b, cut, lim) }

// What the reader gives for bodies that it reads to the end: the character
// values and the attribute values, with the data of an element joined across
// comments, processing instructions and CDATA sections, cut at a child, and
// trimmed once; names, comments and the contents of instructions are no values.
func TestValues(t *testing.T) {
	for _, c := range []struct {
		name, in       string
		attrs, content []string
	}{
		{"declaration, references, quotes",
			"\xef\xbb\xbf<?xml version = '1.0' encoding=\"utf-8\" standalone=\"no\" ?>\r\n<r a=\"1&amp;2\" b='x'> x &lt; &#66;&#x43;\r\n&quot;&apos; </r>",
			[]string{"1&2", "x"}, []string{"x < BC\n\"'"}},
		{"joined across a comment, an instruction and CDATA", "<r>A<!-- c -->B<?p x?>C<![CDATA[ <D&amp; ]]>E</r>", nil, []string{"ABC <D&amp; E"}},
		{"cut at a child, empty values are none", "<r> <a>1</a> x<b/> y <c>  </c></r>", nil, []string{"1", "x", "y"}},
		{"a reference is resolved once", "<r>&amp;#x41;<![CDATA[&#x41;]]></r>", nil, []string{"&#x41;&#x41;"}},
		{"declarations are values, empty ones too", `<r xmlns="u" xmlns:p="v" p:a="" xml:lang="ja"/>`, []string{"u", "v", "", "ja"}, nil},
		{"a declaration after its use, a default undone in a child", `<r p:a="1" xmlns:p="u"><s xmlns="u"><t xmlns=""/></s></r>`, []string{"1", "u", "u", ""}, nil},
		{"the default namespace is not the one of an attribute", `<r xmlns="u" xmlns:p="u" a="1" p:a="2"/>`, []string{"u", "u", "1", "2"}, nil},
		{"instructions and comments before and after the root", "<?xml-stylesheet href=\"a\"?><!-- c --><r>x</r><?p x?><!-- d -->\n", nil, []string{"x"}},
		{"a prefix that comes back to its namespace when the child that declared it is closed",
			`<r xmlns:p="u" xmlns:q="v"><s xmlns:p="v"/><t p:a="1" q:a="2"/></r>`, []string{"u", "v", "v", "1", "2"}, nil},
		{"names of the fifth edition", "<\u3042\U00020bb7 \u00e9=\"1\"/>", []string{"1"}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			attrs, content, err := readXML([]byte(c.in), false)
			if err != nil || !reflect.DeepEqual(attrs, c.attrs) || !reflect.DeepEqual(content, c.content) {
				t.Fatalf("attributes %q, characters %q, %v; want %q, %q", attrs, content, err, c.attrs, c.content)
			}
		})
	}
}

// What the reader refuses, with no value given. (A cut body is no exception to
// a mistake that is before its end: see TestCut.)
func TestErrors(t *testing.T) {
	long := func(n int, s string) string { return strings.Repeat(s, n) }
	for _, c := range []struct{ name, in string }{
		{"DOCTYPE", "<!DOCTYPE r><r/>"},
		{"entity", `<!ENTITY e "x"><r/>`},
		{"declaration other than comment and CDATA", "<r><!X></r>"},
		{"CDATA outside the root", "<r/><![CDATA[ ]]>"},
		{"name of an entity that is not predefined", "<r>&nbsp;</r>"},
		{"reference with no number", "<r>&#;</r>"},
		{"reference to NUL", "<r>&#0;</r>"},
		{"reference to a surrogate", "<r>&#xD800;</r>"},
		{"reference to a value past U+10FFFF", "<r>&#x110000;</r>"},
		{"reference to U+FFFE in an attribute", `<r a="&#xFFFE;"/>`},
		{"capital X in a reference", "<r>&#X41;</r>"},
		{"NUL in text", "<r>a\x00b</r>"},
		{"NUL in a comment", "<r><!-- \x00 --></r>"},
		{"control character in an instruction", "<r><?p \x01?></r>"},
		{"bytes that are not UTF-8 in CDATA", "<r><![CDATA[\xff]]></r>"},
		{"surrogate in UTF-8", "<r>\xed\xa0\x80</r>"},
		{"UTF-16", "\xff\xfe<\x00r\x00/\x00>\x00"},
		{"two byte order marks", "\xef\xbb\xbf\xef\xbb\xbf<r/>"},
		{"no root", "<!-- c -->"},
		{"second root", "<r/><r/>"},
		{"text after the root", "<r/>x"},
		{"no-break space before the root", "\u00a0<r/>"},
		{"tags that do not match", "<r></s>"},
		{"a name longer in the end tag", "<r></rr>"},
		{"end tag with nothing open", "<r/></r>"},
		{"open element at the end", "<r><a></a>"},
		{"]]> in text", "<r>]]></r>"},
		{"-- in a comment", "<r><!-- a -- b --></r>"},
		{"< in an attribute value", `<r a="<"/>`},
		{"attribute without a value", "<r a/>"},
		{"attribute without white space before it", `<r a="1"b="2"/>`},
		{"unquoted value", "<r a=1/>"},
		{"name that begins with a digit", "<1/>"},
		{"colon at the end of a name", "<r:/>"},
		{"colon in the target of an instruction", "<r><?p:q d?></r>"},
		{"two colons in a name", "<a:b:c/>"},
		{"the same attribute twice", `<r a="1" a="2"/>`},
		{"the same attribute by two prefixes that are one namespace again after a child", `<r xmlns:p="u" xmlns:q="u"><s xmlns:p="v"/><t p:a="1" q:a="2"/></r>`},
		{"the same attribute by two prefixes of one namespace", `<r xmlns:p="u" xmlns:q="u" p:a="1" q:a="2"/>`},
		{"prefix that is not declared", "<p:r/>"},
		{"prefix of an attribute that is not declared", `<r p:a="1"/>`},
		{"prefix declared in a sibling", `<r><a xmlns:p="u"/><p:b/></r>`},
		{"xmlns as a prefix", `<r xmlns:xmlns="u"/>`},
		{"xml bound to another namespace", `<r xmlns:xml="u"/>`},
		{"the namespace of xml bound to another prefix", `<r xmlns:p="http://www.w3.org/XML/1998/namespace"/>`},
		{"the namespace of xmlns bound", `<r xmlns:p="http://www.w3.org/2000/xmlns/"/>`},
		{"prefix undeclared", `<r xmlns:p=""/>`},
		{"declaration after white space", " <?xml version=\"1.0\"?><r/>"},
		{"declaration after the root starts", "<r><?xml version=\"1.0\"?></r>"},
		{"declaration in capitals", "<?XML version=\"1.0\"?><r/>"},
		{"version 1.1", "<?xml version=\"1.1\"?><r/>"},
		{"encoding other than UTF-8", "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><r/>"},
		{"declaration without a version", "<?xml encoding=\"UTF-8\"?><r/>"},
		{"declaration items in another order", "<?xml version=\"1.0\" standalone=\"yes\" encoding=\"UTF-8\"?><r/>"},
		{"declaration items with no white space", "<?xml version=\"1.0\"encoding=\"UTF-8\"?><r/>"},
		{"standalone with another value", "<?xml version=\"1.0\" standalone=\"maybe\"?><r/>"},
		{"depth 65", long(65, "<a>") + long(65, "</a>")},
		{"1001 character values", "<r>" + long(1001, "<a>x</a>") + "</r>"},
		{"1001 attribute values", "<r>" + long(1001, `<a b="1"/>`) + "</r>"},
		{"1001 attributes in one tag", "<r" + attrsOf(1001) + "/>"},
	} {
		t.Run(c.name, func(t *testing.T) {
			attrs, content, err := readXML([]byte(c.in), false)
			if err == nil || attrs != nil || content != nil {
				t.Fatalf("read to attributes %q, characters %q, %v", attrs, content, err)
			}
		})
	}
}

// attrsOf is the attributes a0="1" a1="1" up to n of them, in one tag.
func attrsOf(n int) string {
	var sb strings.Builder
	for i := 0; i < n; i++ {
		sb.WriteString(" a" + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + string(rune('a'+(i/26)%26)) + string(rune('a'+(i/676)%26)) + "=\"1\"")
	}
	return sb.String()
}

// The limits are met at their value and past it: 64 open elements, 1000
// character values and 1000 attribute values, each counted on its own (a
// declaration of a namespace is an attribute value).
func TestLimits(t *testing.T) {
	long := strings.Repeat
	for _, c := range []struct {
		name, in string
		ok       bool
	}{
		{"depth 64", long("<a>", 64) + long("</a>", 64), true},
		{"depth 65, empty element", long("<a>", 64) + "<b/>" + long("</a>", 64), false},
		{"1000 character values", "<r>" + long("<a>x</a>", 1000) + "</r>", true},
		{"1000 attribute values and 1000 character values", "<r>" + long(`<a b="1">x</a>`, 998) + `<a b="1" c="2">x</a>y</r>`, true},
		{"1001 character values with 1000 attribute values", "<r>" + long(`<a b="1">x</a>`, 1000) + `y</r>`, false},
		{"1000 attribute values in one tag", "<r" + attrsOf(1000) + "/>", true},
		{"1001 attribute values in one tag", "<r" + attrsOf(1001) + "/>", false},
		{"1001 attribute values with declarations", "<r" + attrsOf(999) + ` xmlns="u" xmlns:p="v"/>`, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, _, err := readXML([]byte(c.in), false); (err == nil) != c.ok {
				t.Fatalf("read: %v, want ok %v", err, c.ok)
			}
		})
	}
}

// A body that was cut is read as far as it goes. What came before the end is a
// value as usual. A tag (with its attributes), a form that is not yet decided,
// a reference or a UTF-8 character that is not finished is one more value, in
// its bytes, from its first byte on; an unfinished CDATA section joins the data
// of the element; an unfinished comment, instruction or declaration adds
// nothing. Every prefix of a body that is read to the end is read as a cut body.
// The same bytes without the cut are an error.
func TestCut(t *testing.T) {
	for _, c := range []struct {
		name, in string
		content  []string
	}{
		{"in text", "<r>a", []string{"a"}},
		{"after a child", "<r>a<b/>c", []string{"a", "c"}},
		{"in an end tag", "<r>a</r", []string{"a", "</r"}},
		{"in a start tag", "<r>a<b", []string{"a", "<b"}},
		{"in an attribute value", `<r>a<b c="d`, []string{"a", `<b c="d`}},
		{"in a comment, nothing is added", "<r>a<!-- b", []string{"a"}},
		{"in CDATA, it joins the text", "<r>a<![CDATA[b", []string{"ab"}},
		{"in CDATA, with brackets at the end", "<r>x<![CDATA[y]]", []string{"xy]]"}},
		{"in CDATA, the words are joined", "<r>UNI<![CDATA[ON SELECT", []string{"UNION SELECT"}},
		{"in CDATA, in a UTF-8 character", "<r><![CDATA[a\xe3\x81", []string{"a", "\xe3\x81"}},
		{"in an instruction, nothing is added", "<r>a<?p b", []string{"a"}},
		{"in the name of an instruction", "<r>a<?p", []string{"a"}},
		{"before the root, in a comment", "<!-- b", nil},
		{"in the declaration", `<?xml version="1.0"`, nil},
		{"not yet decided: <", "<r>a<", []string{"a", "<"}},
		{"not yet decided: <!", "<r>a<!", []string{"a", "<!"}},
		{"not yet decided: <![CDA", "<r>a<![CDA", []string{"a", "<![CDA"}},
		{"in a reference, what is before it is a value", "<r>a&am", []string{"a", "&am"}},
		{"after a reference", "<r>a&#x42;&", []string{"aB", "&"}},
		{"in a UTF-8 character", "<r>a\xe3\x81", []string{"a", "\xe3\x81"}},
		{"after the root, in a comment", "<r/><!-", []string{"<!-"}},
		{"nothing is unfinished", "<r><a>b</a>", []string{"b"}},
		{"nothing before the root", " \n", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, content, err := readXML([]byte(c.in), true)
			if err != nil || !reflect.DeepEqual(content, c.content) {
				t.Fatalf("cut: characters %q, %v; want %q", content, err, c.content)
			}
			if _, _, err := readXML([]byte(c.in), false); err == nil && !strings.HasSuffix(c.in, "<r/>") && c.in != "<r>a</r>" {
				t.Fatal("the same bytes were read without the cut")
			}
		})
	}
	// What a tag that was closed before the end holds is kept, and the one that is not closed is the raw part.
	attrs, content, err := readXML([]byte(`<r a="1"><s b="2"/><t c="3`), true)
	if err != nil || !reflect.DeepEqual(attrs, []string{"1", "2"}) || !reflect.DeepEqual(content, []string{`<t c="3`}) {
		t.Errorf("attributes %q, characters %q, %v", attrs, content, err)
	}
	// A mistake before the end is not the end, whatever stands after it.
	for _, in := range []string{
		"<r><!D", "<r><!DOCTYPE r", "<r><![CX", "<r><!-x", "<r><1", "<r></s", "<r>&bad", "<r>&#0;", "<r>&#xD800;&", "<r>a\xffb",
		"<r>a\x00", "<r>a<b c=1", "<r/><r", "<r/>x", "<?xml encoding", "<r><?XML ", "<r>]]>",
	} {
		if _, _, err := readXML([]byte(in), true); err == nil {
			t.Errorf("%q cut: read", in)
		}
	}
	// The unfinished part is a value too: it counts for the limit.
	if _, _, err := readXML([]byte("<r>"+strings.Repeat("<a>x</a>", 1000)+"</"), true); err == nil {
		t.Error("1001 values with the unfinished part: read")
	}
	if _, _, err := readXML([]byte("<r>"+strings.Repeat("<a>x</a>", 999)+"</"), true); err != nil {
		t.Errorf("1000 values with the unfinished part: %v", err)
	}
	doc := "\xef\xbb\xbf<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n<!-- h --><?pi d?><s:E xmlns:s=\"u\" xmlns=\"v\" s:a='1' b=\"x&amp;y\">\n" +
		" <s:B>t &lt; &#65; \u3042\U00020bb7 <![CDATA[ <raw> ]]> m<!-- x -->t<e a=\"\"/><f>&quot;</f></s:B></s:E>\n<!-- end -->\n"
	if _, _, err := readXML([]byte(doc), false); err != nil {
		t.Fatal(err)
	}
	for i := 3; i < len(doc); i++ {
		if _, _, err := readXML([]byte(doc[:i]), true); err != nil {
			t.Fatalf("cut after %q: %v", doc[:i], err)
		}
	}
}
