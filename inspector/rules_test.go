package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/debuglog"
	"github.com/corazawaf/coraza/v3/experimental/plugins"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

func TestCheckRules(t *testing.T) {
	const act = `SecAction "id:1,phase:1,pass,`
	// One row per guard, and the spellings that only the reduction to logical
	// directives catches. Some rows are false rejects by design (the guard is
	// a textual over-approximation).
	reject := []struct{ name, rules string }{
		{"ctl ruleEngine", act + "ctl:ruleEngine=Off\"\n"},
		{"ctl ruleEngine split by a continuation", act + "ctl:rule\\\nEngine=Off\"\n"},
		{"ctl ruleEngine in a backtick block", "SecAction id:1,phase:1,pass,msg:'`\n',ctl:\nruleEngine=Off,msg:'\n`'\n"},
		{"ctl requestBodyAccess", act + "ctl:requestBodyAccess=Off\"\n"},
		{"Include", "Include /x/extra.conf\n"},
		{"Include with a dotted capital I", "İnclude /x/extra.conf\n"},
		{"Include after a continuation that an empty line ends", "SecRuleRemoveById 5 \\\n\nInclude /x/extra.conf\n"},
		{"Include that an indented line continues", "Include\\\n /x/extra.conf\n"},
		{"ctl in a line that starts with # inside an operator", "SecRule ARGS \"@rx a\\\n#b\" \"id:1,phase:1,pass,ctl:ruleEngine=Off\"\\\n\nSecMarker X\n"},
		{"SecIgnoreRuleCompilationErrors On", "SecIgnoreRuleCompilationErrors On\n"},
		{"SecIgnoreRuleCompilationErrors Off", "SecIgnoreRuleCompilationErrors Off\n"},
		{"SecAuditLog", "SecAuditLog /x\n"},
		{"SecDebugLogLevel (the start of the name decides)", "SecDebugLogLevel 0\n"},
		{"SecUploadDir", "SecUploadDir /x\n"},
		{"@inspectFile", `SecRule ARGS "@inspectFile /x" "id:5,phase:1,pass"` + "\n"},
		{"@rbl", `SecRule REMOTE_ADDR "@rbl sbl.example.net" "id:5,phase:1,pass"` + "\n"},
		{"setenv", act + "setenv:A=B\"\n"},
		{"setenv split by a continuation", act + "set\\\nenv:A=B\"\n"},
		{"ctl requestBodyLimit", act + "ctl:requestBodyLimit=1\"\n"},
		{"setvar of the cut variable", act + "setvar:tx.reserved_body_cut=1\"\n"},
		{"the cut variable as a target, in capitals", `SecRule TX:Reserved_Body_Cut "@eq 0" "id:5,phase:2,pass"` + "\n"},
		{"setvar of the XML error variable", act + "setvar:tx.reserved_xml_error=1\"\n"},
		{"setvar that removes a variable, without a value", act + "setvar:!tx.name\"\n"},
		{"setvar without a value, before an action with =", act + "SetVar : 'tx.name',msg:'a=b'\"\n"},
		{"setvar without a value, before a directive with =", act + "setvar:tx.name\"\nSecRule ARGS \"@rx a=b\" \"id:2,phase:1,pass\"\n"},
		{"the second setvar without a value", act + "setvar:tx.a=1,setvar:tx.b\"\n"},
		{"the macro of JSON", act + "msg:'%{JSON}'\"\n"},
		{"the macro of JSON with a key, in lower case", `SecRule ARGS "@streq %{json.a}" "id:5,phase:2,pass"` + "\n"},
		{"open continuation", "SecRuleEngine On\nSecAction \"id:1,phase:1,pass\" \\"},
		{"open backtick", "SecDataset x `\na\n"},
		{"line over 64 KiB", act + "msg:'" + strings.Repeat("a", 70000) + "'\"\n"},
	}
	for _, c := range reject {
		t.Run("reject/"+c.name, func(t *testing.T) {
			if err := checkRules(c.rules); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	// Accepted: a comment line has no effect in Coraza, the engine and limit
	// directives are replaced by the reserved ones, the file operators are
	// stopped by the root of newWAF, and the other rows hold none of what the
	// guards look for.
	accept := []struct{ name, rules string }{
		{"base rules", baseRules},
		{"comment line", "# " + act + "ctl:ruleEngine=Off\"\n"},
		{"comment line in a continuation", act + "\\\n# ctl:ruleEngine=Off\npass\"\n"},
		{"engine and limit directives", "SecRuleEngine DetectionOnly\nSecRequestBodyLimitAction ProcessPartial\nSecRequestBodyAccess Off\nSecRequestBodyJsonDepthLimit 1024\n"},
		{"other ctl", act + "ctl:requestBodyProcessor=JSON\"\n"},
		{"setvar with a value", act + "setvar:tx.a=1,setvar:'tx.b=+%{tx.a}',setvar:!tx.a=1\"\n"},
		{"JSON as a target", `SecRule &JSON "@eq 1" "id:5,phase:2,pass,msg:'%{MATCHED_VAR}'"` + "\n"},
		{"word include as an argument", "SecRule ARGS \"@contains include\" \"id:5,phase:1,pass\"\n"},
		{"SecAuditEngine", "SecAuditEngine RelevantOnly\n"},
		{"@pmFromFile", "SecRule ARGS \"@pmFromFile /x/words.data\" \"id:5,phase:1,pass\"\n"},
	}
	for _, c := range accept {
		t.Run("accept/"+c.name, func(t *testing.T) {
			if err := checkRules(c.rules); err != nil {
				t.Fatalf("rejected: %v", err)
			}
		})
	}
}

// The guards read a rule file as Coraza does: the directives of logicalDirectives are the ones that Coraza
// evaluates, which its debug log tells. The rows are the ways to break a directive over lines.
func TestLogicalDirectivesAreThoseOfCoraza(t *testing.T) {
	const act = `SecAction "id:1,phase:1,`
	for name, rules := range map[string]string{
		"continuation":                         act + "\\\npass\"\nSecMarker X\n",
		"indented continuation":                act + "\\\n  pass\"\nSecMarker\\\n\tX\n",
		"empty line ends a continuation":       act + "pass\" \\\n \nSecMarker X\n",
		"comment in a continuation":            act + "\\\n# note\npass\"\n",
		"# in an open operator":                "SecRule ARGS \"@rx a\\\n#b\" \"id:1,phase:1,pass\"\n",
		"indented line in an open pattern":     "SecRule ARGS \"@rx a\\\n  b\" \"id:1,phase:1,pass\"\n",
		"indented line in an open list of @pm": "SecRule ARGS \"@pm a\\\n  b\" \"id:1,phase:1,pass\"\n",
		"backtick block":                       "SecDataset d `\na\n# c\n\n\u00a0b\n`\nSecMarker X\n",
	} {
		t.Run(name, func(t *testing.T) {
			var got []string
			log := debuglog.DefaultWithPrinterFactory(func(io.Writer) debuglog.Printer {
				return func(_ debuglog.Level, message, fields string) {
					if message == "Parsing directive" {
						got = append(got, fields)
					}
				}
			}).WithLevel(debuglog.LevelDebug)
			if _, err := coraza.NewWAF(coraza.NewWAFConfig().WithDebugLogger(log).WithDirectives(rules)); err != nil {
				t.Fatal(err)
			}
			want, err := logicalDirectives(rules)
			if err != nil || len(got) != len(want) {
				t.Fatalf("Coraza %q, here %q (%v)", got, want, err)
			}
			for i := range want {
				if !strings.HasSuffix(got[i], "line="+strconv.Quote(want[i])) {
					t.Errorf("Coraza %s, here %q", got[i], want[i])
				}
			}
		})
	}
}

// The rules read no file outside the bundle: newWAF gives them the root of the
// bundle, so a name that it does not hold fails the build, by an absolute name
// and by a relative one (which would be found from the working directory).
func TestNewWAFReadsNoFile(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	words := filepath.Join(t.TempDir(), "words.data")
	if err := os.WriteFile(words, []byte("attack\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, arg := range map[string]string{"absolute": words, "relative": "testdata/v1-golden.txt"} {
		_, err := newWAF(ruleBundle(`SecRule ARGS "@pmFromFile ` + arg + `" "id:5,phase:1,pass"` + "\n"))
		if err == nil || !strings.Contains(err.Error(), "file does not exist") {
			t.Errorf("%s name: %v", name, err)
		}
	}
}

// getQuery runs a GET of /?query through phase 1 and returns the interruption.
func getQuery(waf coraza.WAF, query string) *types.Interruption {
	tx := waf.NewTransaction()
	defer tx.Close()
	tx.ProcessConnection("127.0.0.1", 1, "127.0.0.1", 2)
	tx.ProcessURI("/?"+query, "GET", "HTTP/1.1")
	it := tx.ProcessRequestHeaders()
	tx.ProcessLogging()
	return it
}

// The form of setvar that checkRules leaves for removing a variable removes it.
func TestSetvarRemovesWithValue(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	waf, err := newWAF(ruleBundle(`SecAction "id:1,phase:1,pass,nolog,setvar:tx.name=1"` + "\n" +
		`SecRule TX:name "@eq 1" "id:2,phase:1,pass,nolog,setvar:!tx.name=1,setvar:tx.ran=1"` + "\n" +
		`SecRule TX:ran "@eq 1" "id:3,phase:1,deny,status:403,chain"` + "\n" +
		`SecRule &TX:name "@eq 0"` + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if it := getQuery(waf, "q=1"); it == nil || it.RuleID != 3 {
		t.Fatalf("the variable was not set, or not removed: %+v", it)
	}
}

// The rules read the data file of the bundle that sits in the directory of the
// rule file that names it, and a name that the bundle does not hold fails the
// build. (The data files have names of their own: Coraza keeps what it built
// from a data file by its name for the whole process.)
func TestNewWAFReadsBundleData(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	rule := func(id int, arg string) string {
		return fmt.Sprintf("SecRule ARGS \"@pmFromFile %s\" \"id:%d,phase:1,deny,status:403\"\n", arg, id)
	}
	waf, err := newWAF(testBundle(map[string]string{
		"crs/rules/crs-words.data": "# words\nattack\n",
		"crs/rules/crs-rule.conf":  rule(910001, "crs-words.data"),
		"rules/local-words.data":   "forbidden\n",
		"rules/local-rule.conf":    rule(910002, "local-words.data"),
	}, "crs/rules/crs-rule.conf", "rules/local-rule.conf"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		query string
		rule  int
	}{{"q=attack", 910001}, {"q=forbidden", 910002}, {"q=fine", 0}} {
		it := getQuery(waf, c.query)
		if c.rule == 0 && it != nil || c.rule != 0 && (it == nil || it.RuleID != c.rule) {
			t.Errorf("%s: %+v", c.query, it)
		}
	}
	if _, err := newWAF(ruleBundle(rule(910003, "missing-words.data"))); err == nil || !strings.Contains(err.Error(), "file does not exist") {
		t.Fatalf("a data file that the bundle does not hold: %v", err)
	}
}

// A panic while the WAF is built is a fixed error of newWAF, so the start fails
// with exit 11.
func TestNewWAFPanicIsError(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	plugins.RegisterOperator("panics", func(plugintypes.OperatorOptions) (plugintypes.Operator, error) { panic("operator") })
	waf, err := newWAF(ruleBundle(`SecRule ARGS "@panics" "id:1,phase:1,pass"` + "\n"))
	if waf != nil || err == nil || err.Error() != ruleFile+": the rules made the WAF build panic" {
		t.Fatalf("%v %v", waf, err)
	}
}

// The error of Coraza does not name a file, so newWAF finds the first file
// after which the build fails: the third one here, whose rule repeats the id of
// the first (it is bad only with the files before it). The fourth is never
// reached. A build that fails with no file at all names none, and so does a
// search that has no time left.
func TestFailingFile(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	rule := func(id int) string { return fmt.Sprintf("SecAction \"id:%d,phase:1,pass\"\n", id) }
	files := map[string]string{"rules/a.conf": rule(1), "rules/b.conf": rule(2), "rules/c.conf": rule(1), "rules/d.conf": "SecNoSuchDirective 1\n"}
	load := []string{"rules/a.conf", "rules/b.conf", "rules/c.conf", "rules/d.conf"}
	b := testBundle(files, load...)
	if p := failingFile(b.files, b.load, false, time.Minute); p != "rules/c.conf" {
		t.Fatalf("failing file %q", p)
	}
	if p := failingFile(b.files, b.load, false, 0); p != "" {
		t.Fatalf("with no time left: %q", p)
	}
	if _, err := newWAF(b); err == nil || !strings.HasPrefix(err.Error(), "rules/c.conf: ") {
		t.Fatalf("newWAF: %v", err)
	}
	ro := filepath.Join(t.TempDir(), "ro")
	if err := os.Mkdir(ro, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(ro, 0o700) })
	t.Setenv("TMPDIR", ro)
	b = testBundle(files, load...)
	if _, err := buildWAF(b.files, nil, false); err == nil {
		t.Fatal("the reserved directives build with an unwritable TMPDIR")
	}
	if p := failingFile(b.files, b.load, false, time.Minute); p != "" {
		t.Fatalf("an unwritable TMPDIR blamed %q", p)
	}
}

// The ids of the two rules around the files of a bundle that only detects are
// taken in such a bundle only: a file of the operator that uses one stops the
// build, and the search names that file because it builds with the same rules
// around the files (without detectBegin the id of detectBegin is free, and
// without detectEnd the search would not fail at all).
func TestDetectRuleIDsAreTaken(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	files := func(id int) map[string]string {
		return map[string]string{"rules/a.conf": "SecAction \"id:1,phase:1,pass\"\n", "rules/b.conf": fmt.Sprintf("SecAction \"id:%d,phase:1,pass\"\n", id)}
	}
	for _, id := range []int{4000010, 4000011} {
		for _, detect := range []bool{false, true} {
			b := testBundle(files(id), "rules/a.conf", "rules/b.conf")
			b.detect = detect
			_, err := newWAF(b)
			switch {
			case !detect && err != nil:
				t.Errorf("id %d in a bundle that blocks: %v", id, err)
			case detect && (err == nil || !strings.HasPrefix(err.Error(), "rules/b.conf: ")):
				t.Errorf("id %d in a bundle that only detects: %v", id, err)
			}
		}
	}
}

func TestCheckMarkers(t *testing.T) {
	skipper := func(name string) string {
		return fmt.Sprintf(`SecRule REQUEST_METHOD "@streq GET" "id:1,phase:1,pass,skipAfter:%s"`+"\n", name)
	}
	const noMarker = "skipAfter names no marker after it"
	const unreadable = "a skipAfter or SecMarker cannot be read"
	rows := []struct {
		name  string
		files []string // the rule files, in the order of load
		want  string   // "": accepted; else a part of the error
		in    int      // the number of the file that the error names
	}{
		{name: "form of the rule set", files: []string{skipper("END-X") + "SecMarker \"END-X\"\n"}},
		{name: "marker in a later file", files: []string{skipper("X"), "SecMarker X\n"}},
		{name: "no marker", files: []string{skipper("NOWHERE")}, want: noMarker, in: 1},
		{name: "marker before", files: []string{"SecMarker X\n" + skipper("X")}, want: noMarker, in: 1},
		{name: "skipAfter in SecDefaultAction", files: []string{`SecDefaultAction "phase:1,log,pass,skipAfter:X"` + "\nSecMarker X\n"}, want: "skipAfter in SecDefaultAction is not allowed", in: 1},
		{name: "SecMarker with two spaces and single quotes", files: []string{skipper("X") + "SecMarker  'X'\n"}},
		{name: "SecMarker with a space in its name", files: []string{skipper("X") + "SecMarker \" X\"\n"}, want: unreadable, in: 1},
		{name: "skipAfter key with U+212A", files: []string{strings.Replace(skipper("X"), "skipAfter", "s\u212aipAfter", 1) + "SecMarker X\n"}, want: unreadable, in: 1},
	}
	for _, c := range rows {
		t.Run(c.name, func(t *testing.T) {
			files := map[string]string{}
			var load []string
			for i, text := range c.files {
				p := fmt.Sprintf("rules/f%d.conf", i+1)
				files[p] = text
				load = append(load, p)
			}
			p, err := checkMarkers(testBundle(files, load...))
			if c.want == "" {
				if err != nil || p != "" {
					t.Fatalf("rejected at %q: %v", p, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v, want a part %q", err, c.want)
			}
			if want := fmt.Sprintf("rules/f%d.conf", c.in); p != want {
				t.Fatalf("stopped at %q, want %q", p, want)
			}
		})
	}
}
