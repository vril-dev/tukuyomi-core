package main

import (
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/types/variables"
)

func TestXMLCharset(t *testing.T) {
	for in, want := range map[string]bool{
		"application/xml":          true,
		"application/xml;":         true,
		"text/xml; charset=utf-8;": true,
		"text/xml; charset=utf-8":  true,
		`application/soap+xml; charset="UTF-8"; action="urn:a;b"`:     true,
		`application/soap+xml; action="urn:a;charset=utf-7"`:          true,
		`application/soap+xml; action=urn:a`:                          true,
		"application/xml; charset=iso-2022-jp":                        false,
		`application/xml; charset="utf-7"`:                            false,
		"application/xml; charset=utf-8; charset=utf-8":               false,
		"application/xml; CharSet=UTF-8; charset=utf-16":              false,
		"application/xml; charset*=UTF-8''utf-8":                      false,
		"application/xml; charset*0=utf-; charset*1=8":                false,
		`application/soap+xml; action="a\";charset=utf-7"; charset=x`: false,
		// What is not formed as a list of parameters is not taken, whatever it hides.
		`application/soap+xml; action="urn:a; charset=utf-16`: false,
		"application/xml; action":                             false,
		"application/xml; =x":                                 false,
		`application/xml; a="b"c; charset=utf-7`:              false,
		`application/xml; a=b"c`:                              false,
		"application/xml; charset=":                           false,
		// A name that is no token, and a value that is not quoted and holds what ends a parameter or starts another.
		"application/xml;\u00a0charset=iso-8859-1": false,
		"application/xml; a=b charset=shift_jis":   false,
		"application/xml; a=b=c":                   false,
		"application/xml; a=b\x01":                 false,
		"application/xml; a=\u00e9":                false,
		"application/xml; a b=c":                   false,
		// Empty items are skipped, and a URL that is not quoted is a value.
		`application/soap+xml; ;action="urn:a"; charset=utf-8`:   true,
		`application/soap+xml; ;action="urn:a"; ; charset=utf-7`: false,
		"application/soap+xml; action=http://example.test/a;;":   true,
	} {
		if got := xmlCharsetOK(in); got != want {
			t.Errorf("%q: %v, want %v", in, got, want)
		}
	}
}

// ---- the processor in the WAF ----

// The rules look at the character values (9205) and at the attribute values (9207) each on its own, so that a
// value in the wrong collection is seen; 9206 looks into the character values.
const (
	xmlProbeRule   = `SecRule XML:/* "@streq block" "id:9205,phase:2,deny,status:403"` + "\n" + xmlAttrRule
	xmlAttrRule    = `SecRule XML://@* "@streq block" "id:9207,phase:2,deny,status:403"` + "\n"
	xmlContainRule = `SecRule XML:/* "@contains block" "id:9206,phase:2,deny,status:403"` + "\n"
)

func xmlHeaders(ctype string) [][2]string { return jsonHeaders(ctype) }

// The body goes to the rules by the processor that replaced the one of Coraza:
// both collections, each its own values, the data of an element joined, an
// error in the body is rule 4000001 with no value given, also for the values
// that were read before it (the processor of Coraza reads a DOCTYPE), and a
// charset that is not UTF-8, or a Content-Type that is not formed, is an error.
func TestXMLBodies(t *testing.T) {
	for _, c := range []struct {
		name, ctype, body string
		rule              int64
	}{
		{"a character value", "application/xml", "<r><a>block</a></r>", 9205},
		{"an attribute value", "text/xml", `<r a="block"/>`, 9207},
		{"a reference", "application/soap+xml; charset=utf-8", `<?xml version="1.0"?><r>&#98;lock</r>`, 9205},
		{"split by a comment", "application/xml", "<r>blo<!-- x -->ck</r>", 9205},
		{"split by CDATA", "application/xml", "<r>b<![CDATA[loc]]>k</r>", 9205},
		{"split by a child", "application/xml", "<r>blo<b/>ck</r>", 0},
		{"no match", "application/xml", "<r>fine</r>", 0},
		{"DOCTYPE", "application/xml", "<!DOCTYPE r><r>block</r>", 4000001},
		{"an error after a value", "application/xml", "<r>block</a>", 4000001},
		{"an error after the values of both kinds", "application/xml", `<r a="block"><s>block</s></x>`, 4000001},
		{"a charset that is not UTF-8", "application/xml; charset=shift_jis", "<r>fine</r>", 4000001},
		{"a quoted string that is not closed", `application/soap+xml; action="urn:a; charset=utf-16`, "<r>fine</r>", 4000001},
		{"a no-break space before charset", "application/xml;\u00a0charset=iso-8859-1", "<r>fine</r>", 4000001},
		{"a value that holds another parameter", "application/xml; a=b charset=shift_jis", "<r>fine</r>", 4000001},
		{"an empty item and a SOAP action", `application/soap+xml; ;action="urn:a"`, "<r>block</r>", 9205},
		{"an unfinished tag without the cut", "application/xml", "<r>fine<b", 4000001},
	} {
		t.Run(c.name, func(t *testing.T) {
			o, msg := bodyReply(t, xmlProbeRule, xmlHeaders(c.ctype), c.body)
			expectRule(t, o, msg, c.rule)
		})
	}
}

// A rule that looks at the whole of XML and one that looks at XML:/* (or XML://@*) after it, both with a
// transformation, see each value as it is: Coraza (v3.8.1) keeps what a transformation made of a value by the
// address of the string of its key, the place in the list and the variable, and the list of the whole of XML is in
// the order of a map, so the values of one key must not share the string of the key (see ProcessRequest).
// The order of the map changes from one request to the next: the same request is played many times.
func TestXMLValuesAreNotMixedUpByTheTransformations(t *testing.T) {
	const whole = `SecRule XML "@streq never" "id:101,phase:2,pass,t:lowercase"` + "\n"
	for _, c := range []struct{ name, rule, body string }{
		{"characters", `SecRule XML:/* "@streq block" "id:102,phase:2,deny,status:403,t:lowercase"` + "\n", `<r a="x">fine<s/>BLOCK</r>`},
		{"attributes", `SecRule XML://@* "@streq block" "id:102,phase:2,deny,status:403,t:lowercase"` + "\n", `<r a="x" b="BLOCK">fine</r>`},
	} {
		t.Run(c.name, func(t *testing.T) {
			for range 40 {
				o, msg := bodyReply(t, whole+c.rule, xmlHeaders("application/xml"), c.body)
				expectRule(t, o, msg, 102)
			}
		})
	}
}

// For a body that was cut the end is no error, a tag that is unfinished is a
// value in its bytes, an unfinished CDATA section is text, and a mistake before
// the end is rule 4000004 (not 4000001, which lets a parse failure of a cut body
// pass).
func TestXMLCutBodies(t *testing.T) {
	for _, c := range []struct {
		name, body string
		cut        bool
		rule       int64
	}{
		{"the end of a body that is fine", "<r><a>fine</a><b>x", true, 0},
		{"an attack in the unfinished CDATA", "<r><a>fine</a><![CDATA[ block", true, 9206},
		{"an attack split by the end of the CDATA that is not finished", "<r>blo<![CDATA[ck", true, 9206},
		{"an unfinished comment is not looked at", "<r><a>fine</a><!-- block", true, 0},
		{"an unfinished instruction is not looked at", "<r><a>fine</a><?p block", true, 0},
		{"an attack in the unfinished tag", `<r><a>fine</a><b c="block`, true, 9206},
		{"a DOCTYPE that does not end", "<r><!DOCTYPE r [<!ENTITY e", true, 4000004},
		{"a mistake before the end", "<r>a</b>", true, 4000004},
		{"a mistake after the values of both kinds", `<r a="block"><s>block</s></x>`, true, 4000004},
		{"the same mistake, not cut", "<r>a</b>", false, 4000001},
		{"a charset that is not UTF-8", "<r>a", true, 4000004},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctype := "application/xml"
			if strings.HasPrefix(c.name, "a charset") {
				ctype += "; charset=utf-7"
			}
			o, msg := cutReply(t, c.cut, xmlContainRule+xmlAttrRule, xmlHeaders(ctype), c.body)
			expectRule(t, o, msg, c.rule)
		})
	}
	t.Run("detect only", func(t *testing.T) {
		for _, c := range []struct {
			cut  bool
			rule int64
		}{{true, 4000004}, {false, 4000001}} {
			b := defaultBegin(uint64(len("<r>a</b>")))
			b.headers = xmlHeaders("application/xml")
			o, msg := flagCase{begin: b, body: "<r>a</b>", cut: c.cut}.send(t, detectHarness(t, baseRules+"SecRequestBodyLimit 1024\n"))
			expectVerdict(t, o, 1, msg, 2, true)
			if o.rule != c.rule || o.stat != 403 {
				t.Fatalf("cut %v: %+v", c.cut, o)
			}
		}
	})
}

// Rule 4000004 can be taken away or skipped like the others, and what the
// operator's rules plant on the transaction is not believed: the mistake in a
// cut body is no Continue then (ERROR code 25), the end of a body that was not
// cut is no end because a rule put the mark of a cut on it, and a name of the
// reserved ones in the rules stops the build.
func TestXMLReservedRule(t *testing.T) {
	const bad = "<r>a</b>"
	post := `SecRule REQUEST_METHOD "@streq POST" "id:1,phase:1,pass,nolog,`
	// The rules of these tests pass the checks of the start-up (checkRules): the operator may write them.
	for name, rules := range map[string]string{
		"ruleRemoveById": post + "ctl:ruleRemoveById=4000004\"\n",
		"allow":          post + "allow\"\n",
	} {
		t.Run(name, func(t *testing.T) {
			if err := checkRules(rules); err != nil {
				t.Fatalf("checkRules: %v", err)
			}
			o, msg := cutReply(t, true, rules, xmlHeaders("application/xml"), bad)
			expectError(t, o, 1, msg, classTxFailed, codeIncomplete)
		})
	}
	t.Run("the mark of a cut planted on a body that was not cut", func(t *testing.T) {
		// The name is built by a macro, so that checkRules cannot see it.
		rules := post + "pass,setvar:tx.part=body,setvar:tx.reserved_%{tx.part}_cut=1\"\n"
		if err := checkRules(rules); err != nil {
			t.Fatalf("checkRules: %v", err)
		}
		for _, body := range []string{bad, "<r>fine<b c=\"d"} {
			o, msg := cutReply(t, false, rules, xmlHeaders("application/xml"), body)
			expectRule(t, o, msg, 4000001)
		}
	})
	t.Run("the mark of the failure of a cut body changed in phase 2", func(t *testing.T) {
		// A key that a macro builds is no name for checkRules: the rule passes the start-up check.
		change := `SecAction "id:3,phase:2,pass,nolog,setvar:tx.part=xml,setvar:tx.reserved_%{tx.part}_error=0"` + "\n"
		if err := checkRules(change); err != nil {
			t.Fatalf("checkRules: %v", err)
		}
		o, msg := cutReply(t, true, change, xmlHeaders("application/xml"), bad)
		expectError(t, o, 1, msg, classTxFailed, codeIncomplete)
		// A block of the operator that came first is kept, with its number and status.
		first := `SecRule REQUEST_METHOD "@streq POST" "id:9,phase:2,deny,status:401"` + "\n"
		o, msg = cutReply(t, true, first+change, xmlHeaders("application/xml"), bad)
		expectVerdict(t, o, 1, msg, 2, true)
		if o.rule != 9 || o.stat != 401 {
			t.Fatalf("%+v", o)
		}
	})
	t.Run("the processor that the operator chose for a body of XML is taken back before the body is read", func(t *testing.T) {
		rules := post + "pass,ctl:requestBodyProcessor=URLENCODED\"\n" + xmlProbeRule
		if err := checkRules(rules); err != nil {
			t.Fatalf("checkRules: %v", err)
		}
		o, msg := bodyReply(t, rules, xmlHeaders("application/xml"), "<r>block</r>")
		expectRule(t, o, msg, 9205)
	})
	t.Run("the failure of a cut body does not run the default action of the operator for rule 4000004", func(t *testing.T) {
		// A default action that scores each rule of a chain that matches adds to the score of the one rule of the
		// reserved set that matches (4000001, for the JSON that stops in the middle): not to the score of 4000004,
		// which a failure of XML only brings in.
		rules := `SecDefaultAction "phase:2,log,pass,setvar:tx.blocking_inbound_anomaly_score=+1"` + "\n"
		o, msg := cutReply(t, true, rules, jsonHeaders("application/json"), `{"a":`)
		expectVerdict(t, o, 1, msg, 2, false)
		if o.score != 1 {
			t.Fatalf("score %d, want 1: %+v", o.score, o)
		}
	})
	t.Run("the id and the name are taken", func(t *testing.T) {
		t.Setenv("TMPDIR", t.TempDir())
		if _, err := newWAF(ruleBundle(baseRules + `SecRule REQUEST_METHOD "@streq NOPE" "id:4000004,phase:1,pass"` + "\n")); err == nil {
			t.Error("NewWAF with the id 4000004 of an operator's rule")
		}
		if checkRules(`SecAction "id:1,phase:1,pass,setvar:tx.reserved_xml_error=1"`+"\n") == nil ||
			checkRules(`SecRule TX:Reserved_XML_Error "@eq 0" "id:5,phase:2,pass"`+"\n") == nil {
			t.Error("a rule that names the variable of rule 4000004 is accepted")
		}
	})
	t.Run("another processor chosen by the operator", func(t *testing.T) {
		rules := `SecRule REQUEST_METHOD "@streq POST" "id:1,phase:1,pass,nolog,ctl:requestBodyProcessor=XML"` + "\n"
		form := [][2]string{{"Host", "example.test"}, {"Content-Type", "application/x-www-form-urlencoded"}}
		// An error of XML on a form: the block of rule 4000001 comes before the check of the processor.
		o, msg := bodyReply(t, rules, form, "a=b")
		expectRule(t, o, msg, 4000001)
		o, msg = bodyReply(t, rules+`SecRule REQUEST_METHOD "@streq POST" "id:2,phase:2,pass,nolog,ctl:ruleRemoveById=4000001"`+"\n", form, "a=b")
		expectError(t, o, 1, msg, classTxFailed, codeIncomplete)
		// A body that is XML as well has no failure to show: the processor that is not the one of its type is all.
		o, msg = bodyReply(t, rules, form, "<r/>")
		expectError(t, o, 1, msg, classTxFailed, codeIncomplete)
	})
}

// A body of XML takes the cut mark away before it is read (begin), whoever put
// it there, and gives the processor to the body by its Content-Type.
func TestBeginXML(t *testing.T) {
	waf := productWAFFor(t, baseRules)
	real := waf.NewTransaction().(realTx)
	defer func() { real.ProcessLogging(); real.Close() }()
	m := real.Collection(variables.TX).(collection.Map)
	m.Set(bodyCutVar, []string{"1"})
	b := defaultBegin(5)
	b.headers = xmlHeaders("application/xml")
	o, rep := beginOn(t, real, b, false)
	expectVerdict(t, rep, 1, 1, 1, false)
	if got := m.Get(bodyCutVar); len(got) != 0 || o.wantProc != "XML" {
		t.Errorf("%s is %q, expected processor %q", bodyCutVar, got, o.wantProc)
	}
	if got := real.Collection(variables.ReqbodyProcessor).(collection.Single).Get(); got != "XML" {
		t.Errorf("request body processor %q", got)
	}
}
