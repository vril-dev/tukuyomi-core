// The request body processor of XML. The one that Coraza has under the name
// xml reads loosely: it takes a DOCTYPE, it does not look at the charset of the
// Content-Type, and it takes the end of a body that stops in the middle for no
// error (it ignores "unexpected EOF", whether the body was cut or not). This one takes its
// place when the process starts. It has the body read by package xmlread (what
// is read, and what is an error, is told there), refuses a Content-Type that
// names a character set other than UTF-8, and gives the values to the rules in
// the two collections that the processor of Coraza fills: XML:/* the character
// values, XML://@* the attribute values. Nothing is given after an error (the
// processor of Coraza gives nothing either, when it fails on a real error).
//
// A body that was cut (bodyCutVar, which begin put on the transaction after the
// rules of phase 1) is read as far as it goes, and an error in it sets
// xmlErrorVar for rule 4000004: rule 4000001 does not block the parse failure of
// a cut body. Any other error is the parse failure that rule 4000001 blocks.
package main

import (
	"errors"
	"io"
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"

	"tukuyomi-core/inspector/internal/xmlread"
)

// xmlLimits are what a body of XML may have: the depth of JSON (see
// reservedDirectives), and the character values and the attribute values, each.
var xmlLimits = xmlread.Limits{Depth: 64, Values: 1000}

// errXMLBody is the one error that the rules and the log get: nothing of the
// request is in it.
var errXMLBody = errors.New("invalid XML request body")

func init() {
	plugins.RegisterBodyProcessor("xml", func() plugintypes.BodyProcessor { return &xmlBodyProcessor{} })
}

type xmlBodyProcessor struct{}

// ProcessRequest reads the body and puts what it holds in the two collections.
func (*xmlBodyProcessor) ProcessRequest(
	r io.Reader, v plugintypes.TransactionVariables, o plugintypes.BodyProcessorOptions,
) error {
	g := v.TX().Get(bodyCutVar)
	cut := len(g) == 1 && g[0] == "1"
	body, err := io.ReadAll(io.LimitReader(r, maxDeclared+1))
	if err == nil && len(body) <= maxDeclared && xmlCharsetOK(o.Mime) {
		var attrs, content []string
		if attrs, content, err = xmlread.Read(body, cut, xmlLimits); err == nil {
			// Each value is added with a string of its own for the key. Coraza (v3.8.1) keeps what a
			// transformation made of a value by the address of the string of its key, the place of the
			// value in the list and the variable. Set gives all the values of a key the same string, and
			// the list of a rule on the whole of XML (a map: its order changes) is not the list of a rule
			// on XML:/*, so a value could get what was made of another one. A clone is a new address.
			col := v.RequestXML()
			for _, a := range attrs {
				col.Add(strings.Clone("//@*"), a)
			}
			for _, c := range content {
				col.Add(strings.Clone("/*"), c)
			}
			return nil
		}
	}
	if cut {
		v.TX().Set(xmlErrorVar, []string{"1"})
	}
	return errXMLBody
}

func (*xmlBodyProcessor) ProcessResponse(
	io.Reader, plugintypes.TransactionVariables, plugintypes.BodyProcessorOptions,
) error {
	return nil
}

// xmlCharsetOK reports whether the Content-Type names no character set other
// than UTF-8: no charset parameter, or one that is UTF-8. It also refuses what
// no reader can take to be a list of parameters, for the application may read
// it otherwise than the WAF: a name that is not an HTTP token (a no-break space
// in front of charset is no blank to the WAF, and is one to an upstream), a
// parameter without "=", a quoted string that is not closed or goes on after
// its quote, a value that is not quoted and has a blank, "=", a quote, a
// control character or a byte that is not ASCII in it (it would hold another
// parameter), two charset parameters (also two that are the same) and the
// extended form (charset*). Empty items between the ";" are skipped. A
// parameter ends at the ";" that is not in a quoted string, so a ";" in the
// action of a SOAP type does not make one.
func xmlCharsetOK(mime string) bool {
	_, s, found := strings.Cut(mime, ";")
	seen := false
	for found {
		if s = strings.TrimLeft(s, " \t"); s == "" {
			break
		} else if s[0] == ';' { // an empty item
			s = s[1:]
			continue
		}
		var name, value string
		var ok bool
		if name, value, s, ok = xmlParam(s); !ok {
			return false
		}
		if strings.HasPrefix(name, "charset*") {
			return false
		}
		if name == "charset" {
			if seen || !strings.EqualFold(value, "utf-8") {
				return false
			}
			seen = true
		}
	}
	return true
}

// xmlParam reads the first parameter of s, which is not empty: its name in lower
// case (an HTTP token), its value (unquoted, with the escapes taken out) and what
// follows its ";". ok is false for a parameter that is not formed.
func xmlParam(s string) (name, value, rest string, ok bool) {
	name, s, found := strings.Cut(s, "=")
	name = strings.TrimRight(name, " \t")
	if !found || name == "" || strings.IndexFunc(name, xmlNotToken) >= 0 {
		return "", "", "", false
	}
	name = strings.ToLower(name)
	s = strings.TrimLeft(s, " \t")
	if !strings.HasPrefix(s, `"`) {
		raw, rest, _ := strings.Cut(s, ";")
		raw = strings.TrimRight(raw, " \t")
		if raw == "" || strings.IndexFunc(raw, xmlNotPlain) >= 0 {
			return "", "", "", false
		}
		return name, raw, rest, true
	}
	var v strings.Builder
	for i := 1; i < len(s); i++ {
		switch {
		case s[i] == '\\' && i+1 < len(s):
			i++
			v.WriteByte(s[i])
		case s[i] == '"':
			s = strings.TrimLeft(s[i+1:], " \t")
			if s != "" && s[0] != ';' { // the value goes on after its quote
				return "", "", "", false
			}
			return name, v.String(), strings.TrimPrefix(s, ";"), true
		default:
			v.WriteByte(s[i])
		}
	}
	return "", "", "", false // the quote is not closed
}

// xmlNotToken reports whether r is not a character of an HTTP token.
func xmlNotToken(r rune) bool {
	return !('a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9' ||
		r < 0x7f && strings.ContainsRune("!#$%&'*+-.^_`|~", r))
}

// xmlNotPlain reports whether r cannot be in a value that is not quoted: a blank or other control character,
// a byte that is not ASCII, "=" or a quote.
func xmlNotPlain(r rune) bool { return r <= ' ' || r >= 0x7f || r == '=' || r == '"' }
