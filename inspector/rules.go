package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// withoutPath drops the path of an *os.PathError, so that the start-up
// diagnostic does not print where the bundle directory is.
func withoutPath(err error) error {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

// bodyCutVar is the TX variable that the owner puts on the transaction of a
// body that was cut and that rule 4000001 reads (see reservedDirectives). It
// is in lower case: the TX collection folds the case of its keys, and
// checkRules looks for the name in lower case text.
const bodyCutVar = "reserved_body_cut"

// responseVar is the TX variable that the owner puts on a transaction that is
// made for a response, before its first phase, and that rules 4000012 and
// 4000013 read (see responseRules). It is in lower case for the same reason.
const responseVar = "reserved_response"

// xmlErrorVar is the TX variable that the XML processor puts on the transaction
// of a body that was cut when it finds an error in it, and that rule 4000004
// reads (see reservedDirectives). It is in lower case for the same reason.
const xmlErrorVar = "reserved_xml_error"

// reservedDirectives follow the operator's rules in a separate WithDirectives
// call. Coraza parses every call apart from the others (no continuation
// or backtick state is carried over), and a later SecRuleEngine,
// SecRequestBodyAccess, SecRequestBodyLimitAction or
// SecRequestBodyJsonDepthLimit replaces an earlier one.
// So the engine is On, the body is accessible, a body over the limit is
// rejected and a JSON body nests at most 64 levels, whatever the operator's
// rules or a recommended configuration set (the recommended one sets 1024,
// and the JSON processor reads the nested parts of a body again at every
// level, so a deep body costs much more than a flat one).
// The last SecRuleEngine On also avoids the switch of the body limit action to
// ProcessPartial that NewWAF makes for DetectionOnly. A parse failure of the
// body (a JSON body nested deeper than the limit is one), a dropped argument
// and an unparsable URI become a block of phase 2. Coraza reports an argument of
// the body that it dropped as a parse failure too, so rule 4000002 comes before
// rule 4000001: the rule that blocks tells the reason.
// A body that was cut ends inside what the client sent, so its parser can fail
// on a body that is fine up to the cut. The owner puts bodyCutVar on the
// transaction of such a body (markCut), and rule 4000001 is a chain that
// blocks a parse failure only when the variable is absent. Rules 4000002 and
// 4000003 block whatever the variable says.
// Coraza reads a multipart body that applications read in different ways (a
// boundary that is not quoted and has an apostrophe, a file named by filename*
// only) and marks it, so the rules may have seen another field than the
// application does. Rule 4000005 blocks such a body. It is a chain like rule
// 4000001, for a body that was cut has no closing boundary and gets the mark too.
// A body of XML that was cut is read as far as it goes (its end is no error) but
// an error in what was read is one that the cut did not cause, and rule 4000001
// does not block it. The processor of XML puts xmlErrorVar on the transaction
// then, and rule 4000004, a chain of that variable, the processor and the body
// failure, blocks with status 403. The variable comes first, so that the rule
// goes no further on any other request: a chain that ran its first rule on every
// body that fails would run the actions (setvar) that a SecDefaultAction of the
// operator gives to each rule of the chain that matches, and change what a
// record of a failed body says. For a body that was not cut rule 4000001 blocks.
// The response is read by the same directives. The body of a response is
// accessible, and inspected only as far as the first bytes that the host sends
// (maxRespBody, so the limit of 1 MiB is never reached, and the limit of
// Coraza counts a body that reaches it as one that is over); a type that is
// not in the list is not inspectable (respInspectable), except the types of a
// structured syntax (+json, +xml), which are read as the type of the syntax
// (alignType). The list is the one of the kernel (limits::response_type) and
// of the proxy. Nothing here costs a request anything: its phases 3 and 4
// never run.
// Ids 4000001 to 4000005 are reserved for these rules (4000010 and 4000011 for
// the rules of detectBegin and detectEnd, 4000012 and 4000013 for responseRules). The start path rejects
// SecIgnoreRuleCompilationErrors (checkRules) before newWAF, so a rule of the
// operator with one of these ids stops NewWAF instead of displacing a reserved rule
// silently. The same guard rejects a rule that names bodyCutVar. The rules can
// still be skipped at run time (allow, skipAfter, ctl:ruleRemoveById), and a
// key that a macro builds at run time escapes the guard, so the owner reads the
// flags itself before a phase 2 Continue (requestComplete): a parse failure
// of a body that was not cut is no Continue, whatever the variable says.
// t:none keeps the rules independent of a default transformation (Coraza
// refuses one in SecDefaultAction anyway).
const reservedDirectives = `SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimitAction Reject
SecRequestBodyJsonDepthLimit 64
SecResponseBodyAccess On
SecResponseBodyLimit 1048576
SecResponseBodyLimitAction Reject
SecResponseBodyMimeTypesClear
SecResponseBodyMimeType text/html text/plain text/xml application/json application/xml application/xhtml+xml
SecRule ARGUMENTS_LIMIT_REACHED "!@eq 0" "id:4000002,phase:2,t:none,deny"
SecRule REQBODY_ERROR "!@eq 0" "id:4000001,phase:2,t:none,deny,chain"
SecRule &TX:` + bodyCutVar + ` "@eq 0" "t:none"
SecRule MULTIPART_STRICT_ERROR "!@eq 0" "id:4000005,phase:2,t:none,deny,chain"
SecRule &TX:` + bodyCutVar + ` "@eq 0" "t:none"
SecRule URI_PARSE_ERROR "!@eq 0" "id:4000003,phase:2,t:none,deny"
SecRule TX:` + xmlErrorVar + ` "@streq 1" "id:4000004,phase:2,t:none,deny,status:403,chain"
SecRule REQBODY_PROCESSOR "@streq XML" "t:none,chain"
SecRule REQBODY_ERROR "!@eq 0" "t:none"
`

// A bundle that only detects (detect of the bundle) puts two rules around the
// files of the operator, each in a WithDirectives of its own like the reserved
// directives. detectBegin runs first in phase 1 and makes the engine of the
// transaction DetectionOnly: a rule of the operator that would block keeps its
// first match in the transaction (DetectionOnlyInterruption) and the request
// goes on. detectEnd runs after the rules of the operator in phase 2 and makes
// the engine On again, so the reserved rules that follow block. The engine of
// the WAF stays On (see reservedDirectives), so the limit of the body rejects
// as before. A rule of the operator can still remove or skip these two, so the
// owner reads the matched rules before a phase 2 Continue (detectionOf). The
// two ids are the ones in the two texts.
const (
	detectBeginID = 4000010
	detectEndID   = 4000011
	detectBegin   = `SecAction "id:4000010,phase:1,pass,nolog,ctl:ruleEngine=DetectionOnly"` + "\n"
	detectEnd     = `SecAction "id:4000011,phase:2,pass,nolog,ctl:ruleEngine=On"` + "\n"
)

// A transaction that is made for a response (flagResponse) has a request that
// is only what the response rules may look at, and that request must not decide
// anything: responseRules go before the files of the operator, in a
// WithDirectives of their own like detectBegin, and read responseVar, which only
// such a transaction has. Rule 4000012 makes the engine DetectionOnly in phase 1,
// so no rule of phase 1 or 2 interrupts (the first match is kept and the phases
// go on), and rule 4000013 makes it On again before the rules of phase 3, so
// that the rules of the response decide. A rule of the operator can remove or
// skip them, so the owner reads the matched rules after phase 1 and after phase 3
// (responseBegan, respBegin) and a response that cannot be judged is an ERROR.
// The same rules serve a bundle that only detects: the owner turns an
// interruption of a response phase into the Continue that carries it
// (owner.found), so no response phase is run in DetectionOnly, where the first
// interruption of the request phases would be the one that was kept.
const (
	responseBeginID  = 4000012
	responseResumeID = 4000013
	responseRules    = `SecRule TX:` + responseVar + ` "@eq 1" "id:4000012,phase:1,t:none,pass,nolog,ctl:ruleEngine=DetectionOnly"
SecRule TX:` + responseVar + ` "@eq 1" "id:4000013,phase:3,t:none,pass,nolog,ctl:ruleEngine=On"
`
)

// The ids from reservedIDFirst to reservedIDLast are the inspector's own
// rules: the reserved directives, the two rules around the files of a bundle
// that only detects and the two of responseRules.
const (
	reservedIDFirst = 4000001
	reservedIDLast  = 4000013
)

// reservedID reports whether the id is one of them.
func reservedID(id int) bool { return id >= reservedIDFirst && id <= reservedIDLast }

// markResponse puts responseVar on the transaction of a response, before its
// first phase. A transaction or collection that is not of the expected type is
// not marked.
func markResponse(tx types.Transaction) bool {
	ts, ok := tx.(plugintypes.TransactionState)
	if !ok {
		return false
	}
	m, ok := ts.Collection(variables.TX).(collection.Map)
	if !ok {
		return false
	}
	m.Set(responseVar, []string{"1"})
	return true
}

// markCut puts bodyCutVar on the transaction of a body that was cut, which tells
// rules 4000001 and 4000005 that a failure to parse the body is no reason to
// block (and the processor of XML that the body was cut). When the body was not cut it takes
// the variable away: that is for a body of XML, whose processor reads it, and a
// rule of the operator in phase 1 may have put it there (checkRules cannot see a
// key that a macro builds). A transaction or collection that is not of the
// expected type is not marked.
func markCut(tx types.Transaction, cut bool) bool {
	ts, ok := tx.(plugintypes.TransactionState)
	if !ok {
		return false
	}
	m, ok := ts.Collection(variables.TX).(collection.Map)
	if !ok {
		return false
	}
	if cut {
		m.Set(bodyCutVar, []string{"1"})
	} else {
		m.Remove(bodyCutVar)
	}
	return true
}

// requestComplete is the guard before a Continue of phase 1 or 2: the rules
// of the operator may have switched the rule engine or the body access off for
// this transaction, may have replaced the request body processor, and a rule
// of the reserved set (id 4000001 to 4000005) may have been skipped or
// dropped, so nothing is assumed from the rules. A rule engine Off or a body
// that is not accessible make the inspection incomplete. Before the Continue
// of phase 2 the raw value of each flag that the reserved rules test must be
// empty or "0", except the parse failure of the body (REQBODY_ERROR and
// MULTIPART_STRICT_ERROR) when the body was cut (cut): the cut causes it, and
// rules 4000001 and 4000005 let it pass then. For a body that was not cut it stays a flag whatever bodyCutVar says, so a rule
// that sets the variable on such a transaction by a key that a macro builds
// (which checkRules cannot see) does not turn the block into a Continue. A body
// of XML (wantProc XML) is no exception when it was cut: the processor reads it
// as far as it goes and a failure of it is an error that the cut did not cause,
// which rule 4000004 blocks.
// For a request with a body (declared > 0) the request body
// processor must equal wantProc, the one that the first Content-Type selects
// (URLENCODED and MULTIPART: Coraza picks them; JSON, for application/json
// and application/<name>+json, and XML, for application/xml, text/xml and
// application/<name>+xml: begin sets them; empty when it is none of these,
// or when there is none), and wantProc must not be empty. Otherwise the body
// was not parsed as the Content-Type says: a rule of the operator replaced the
// processor (ctl:requestBodyProcessor), forced one
// (ctl:forceRequestBodyVariable sets URLENCODED when the processor is empty),
// or left it empty (an empty processor parses nothing and sets no error). For
// JSON and XML a replacement in phase 1 is undone by begin, and Coraza refuses one in
// phase 2. A transaction or collection that is not of the expected type is
// incomplete.
// The assertions use the experimental plugin interface of the pinned Coraza
// version; the Transaction that its WAF returns implements it. The callers
// ask only for a Continue: a Block keeps its VERDICT.
func requestComplete(tx types.Transaction, phase2 bool, declared uint64, wantProc string, cut bool) bool {
	if tx.IsRuleEngineOff() || !tx.IsRequestBodyAccessible() {
		return false
	}
	if !phase2 {
		return true
	}
	ts, ok := tx.(plugintypes.TransactionState)
	if !ok {
		return false
	}
	for _, v := range [...]variables.RuleVariable{
		variables.ReqbodyError, variables.MultipartStrictError, variables.ArgumentsLimitReached, variables.URIParseError,
	} {
		s, ok := ts.Collection(v).(collection.Single)
		if !ok {
			return false
		}
		if cut && (v == variables.MultipartStrictError || v == variables.ReqbodyError && wantProc != "XML") {
			continue
		}
		if g := s.Get(); g != "" && g != "0" {
			return false
		}
	}
	if declared == 0 {
		return true
	}
	s, ok := ts.Collection(variables.ReqbodyProcessor).(collection.Single)
	if !ok {
		return false
	}
	return wantProc != "" && s.Get() == wantProc
}

// locateBudget bounds the search of failingFile. The process that starts the
// inspector waits a limited time for the HELLO; a search that outlasts it would
// end with the process killed, not with exit 11 and this diagnostic.
const locateBudget = 2 * time.Second

// newWAF builds the WAF from the bundle: the rule files of load in their
// order (inside detectBegin and detectEnd for a bundle that only detects), then
// the reserved directives. Coraza reads the files while it builds
// the WAF only, so the bundle lets go of the bytes when newWAF returns. The
// error of Coraza does not name a file, so when the build fails the error
// starts with the path of the file that failingFile finds, if any.
func newWAF(b *bundle) (coraza.WAF, error) {
	defer func() { b.files = nil }()
	waf, err := buildWAF(b.files, b.load, b.detect)
	if err != nil {
		if p := failingFile(b.files, b.load, b.detect, locateBudget); p != "" {
			err = fmt.Errorf("%s: %w", p, err)
		}
		return nil, err
	}
	return waf, nil
}

// buildWAF builds the WAF from the files of load, in their order, then the
// reserved directives; responseRules come before the files, and with detect,
// detectBegin comes before them too and detectEnd after them. The rules get the files as their root (bundleFS):
// without a root Coraza reads files from the operating system, and the root is
// set before any rule is read. Every rule file is read through that root, one
// call each, so Coraza closes its continuation and backtick state at the end of
// every file, as checkRules assumes. A panic inside Coraza becomes a fixed
// error, so the start fails for good with exit 11 and not with the exit code 2
// of a panic; the panic value is dropped.
func buildWAF(files map[string][]byte, load []string, detect bool) (waf coraza.WAF, err error) {
	defer func() {
		if recover() != nil {
			waf, err = nil, errors.New("the rules made the WAF build panic")
		}
	}()
	cfg := coraza.NewWAFConfig().WithRootFS(bundleFS{files: files}).WithDirectives(responseRules)
	if detect {
		cfg = cfg.WithDirectives(detectBegin)
	}
	for _, p := range load {
		cfg = cfg.WithDirectivesFromFile(p)
	}
	if detect {
		cfg = cfg.WithDirectives(detectEnd)
	}
	return coraza.NewWAF(cfg.WithDirectives(reservedDirectives))
}

// failingFile returns the first file of load that makes the build fail: it
// builds again with load[:i], from none to all, and the first build that fails
// names load[i-1]. Every build has the same detect as the one that failed, so
// the rules around the files are in the search. It returns "" when the build
// fails with no file (the reserved directives alone, for example when TMPDIR
// cannot be written), when every build succeeds, and when the search is not
// finished within budget.
func failingFile(files map[string][]byte, load []string, detect bool, budget time.Duration) string {
	start := time.Now()
	for i := 0; i <= len(load); i++ {
		if time.Since(start) >= budget {
			return ""
		}
		if _, err := buildWAF(files, load[:i], detect); err != nil {
			if i == 0 {
				return ""
			}
			return load[i-1]
		}
	}
	return ""
}

// checkRules is the start-up guard for one rule file of the operator. A ctl
// action can switch the rule engine or the request body access of one
// transaction (DetectionOnly never interrupts, so a match would read as Allow),
// Include reads a file that this guard does not run on, and with
// SecIgnoreRuleCompilationErrors On a rule that fails to build (for example
// one with a duplicate id) is dropped silently: a deny rule of the operator
// can be missing, and nothing added after the operator's rules can bring it
// back. checkRules rejects rules that may contain any of the three.
//
// It also rejects what lets a rule reach outside the process or change the
// body limit of a transaction. A directive whose name starts with
// SecAuditLog, SecDebugLog or SecUpload creates or writes files, sends the
// audit log to a remote server or changes where uploads are kept.
// @inspectFile starts a program, @rbl asks a DNS server, setenv changes the
// environment of the whole process, and ctl:requestBodyLimit sets the body
// limit of one transaction. A rule that names bodyCutVar could set it on the
// transaction of a body that was not cut, or remove it from one that was, and
// so turn the block of rules 4000001 and 4000005 off or on; one that names
// xmlErrorVar could do the same to rule 4000004. A setvar without a value (setvar:!tx.name too) and
// a macro of the variable JSON ended the process for every request in it when
// Coraza v3.8.1 ran one of them. v3.9.0 runs them, but they stay refused, so that
// what a bundle may hold does not change with the version. The operators that read a file
// (@pmFromFile, @pmf, @ipMatchFromFile, @ipMatchF and @validateSchema) are not
// rejected here: newWAF gives the rules a root that holds the files of the
// bundle only, so a rule that names any other file fails NewWAF.
//
// It is a textual over-approximation, not a SecLang parser. False rejects are
// accepted: a rejected text may be harmless in Coraza, for example the ctl
// name inside the argument of an operator or a spelling that Coraza would not
// read as a ctl action. SecIgnoreRuleCompilationErrors is rejected whatever
// its argument, Off (Coraza's default) too: telling On from Off would need a
// parser of the argument (case, quotes, continuation), and a later occurrence
// of the directive replaces an earlier one. Rejecting every argument keeps the
// guard independent of how the argument is read and of the directive order.
// A directive name is matched by its start whatever its argument, so
// SecDebugLogLevel and SecUploadFileMode, which have no effect of their own, and
// SecUploadFileLimit, which only counts the files of a body, are rejected too.
// The words @inspectFile, @rbl, setenv:, ctl:requestBodyLimit, bodyCutVar, xmlErrorVar and the macro of JSON are looked
// for in the whole reduced text with the case folded, while Coraza reads operator and ctl names with their
// case, so a word that stands only in an argument or in a string such as msg is
// rejected too. A setvar is looked for in the same way, directive by directive.
//
// The text is first reduced to its logical directives (logicalDirectives).
// Between the directive text and the comparison of a ctl name Coraza removes a
// backslash only before a quote, which no ctl name has (a quoted action value is
// unquoted), so the ctl check does not remove backslashes.
func checkRules(rules string) error {
	logical, err := logicalDirectives(rules)
	if err != nil {
		return err
	}
	for _, l := range logical {
		first := l
		if i := strings.IndexFunc(l, unicode.IsSpace); i >= 0 {
			first = l[:i]
		}
		// Coraza cuts at an ASCII space only and compares strings.ToLower
		// (which maps U+0130 to "i"); the first unicode.IsSpace is never later.
		if strings.ToLower(first) == "include" {
			return errors.New("the Include directive is not allowed")
		}
		if strings.ToLower(first) == "secignorerulecompilationerrors" {
			return errors.New("the SecIgnoreRuleCompilationErrors directive is not allowed")
		}
		if name := strings.ToLower(first); strings.HasPrefix(name, "secauditlog") || strings.HasPrefix(name, "secdebuglog") || strings.HasPrefix(name, "secupload") {
			return errors.New("the SecAuditLog, SecDebugLog and SecUpload directives are not allowed")
		}
		if hasBareSetvar(l) {
			return errors.New("setvar without a value is not allowed")
		}
	}
	// Whole text, not per directive: no space, quote or line break is kept.
	text := reduced(strings.Join(logical, "\n"))
	if strings.Contains(text, "ctl:ruleengine") || strings.Contains(text, "ctl:requestbodyaccess") {
		return errors.New("ctl of ruleEngine or requestBodyAccess is not allowed")
	}
	if strings.Contains(text, "@inspectfile") || strings.Contains(text, "@rbl") ||
		strings.Contains(text, "setenv:") || strings.Contains(text, "ctl:requestbodylimit") {
		return errors.New("@inspectFile, @rbl, setenv and ctl of requestBodyLimit are not allowed")
	}
	if strings.Contains(text, bodyCutVar) {
		return errors.New("the name " + bodyCutVar + " is reserved")
	}
	if strings.Contains(text, xmlErrorVar) {
		return errors.New("the name " + xmlErrorVar + " is reserved")
	}
	if strings.Contains(text, responseVar) {
		return errors.New("the name " + responseVar + " is reserved")
	}
	if strings.Contains(text, "%{json}") || strings.Contains(text, "%{json.") {
		return errors.New("the macro %{JSON} is not allowed")
	}
	return nil
}

// reduced returns the text without white space and quotes, with the ASCII
// letters in lower case.
func reduced(text string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r), r == '\'', r == '"':
			return -1
		case 'A' <= r && r <= 'Z':
			return r + 'a' - 'A'
		}
		return r
	}, text)
}

// hasBareSetvar reports whether a logical directive has a setvar without a "=".
// Coraza ends the argument of an action at a comma outside quotes or at the end
// of the directive. The first comma of any kind is never later, so what stands
// before it is a part of the argument.
func hasBareSetvar(directive string) bool {
	for part := range strings.SplitSeq(reduced(directive), ",") {
		if i := strings.LastIndex(part, "setvar:"); i >= 0 && !strings.Contains(part[i:], "=") {
			return true
		}
	}
	return false
}

// logicalDirectives reduces the text of one rule file to the logical
// directives that Coraza v3.9.0 evaluates, with the same conditions in the same
// order as its parseString: the same line splitting and trimming (in a backtick
// block only ASCII white space is trimmed), an empty line ends a continuation, a
// line that starts with "#" is skipped (also inside a continuation or a backtick
// block, but not inside the quoted operator argument of a SecRule, where it is
// text), an indented line that continues another keeps one space before it unless
// it goes on inside a pattern, a line that ends with a backtick opens and a line
// that starts with one closes a block, and a trailing backslash joins the next
// line. Coraza evaluates a continuation that is open at the end and reads a line
// of any length; the first and a line over the Scanner limit are errors here.
// Coraza closes the continuation and the backtick state at the end of every file,
// so the guards run on one file at a time. When the version of Coraza changes,
// compare its parseString with this function: a directive that is read otherwise
// here escapes the guards.
func logicalDirectives(rules string) ([]string, error) {
	sc := bufio.NewScanner(strings.NewReader(rules))
	var logical []string
	var buf strings.Builder
	inBackticks := false
	for sc.Scan() {
		raw := sc.Text()
		line := strings.TrimSpace(raw)
		if inBackticks && !strings.HasPrefix(line, "`") {
			line = strings.Trim(raw, asciiSpace)
		}
		if line == "" {
			if !inBackticks && buf.Len() > 0 {
				logical = append(logical, strings.TrimSpace(buf.String()))
				buf.Reset()
			}
			continue
		}
		pending := buf.String()
		operator, open := openOperator(pending)
		if line[0] == '#' && (inBackticks || !open) {
			continue
		}
		if pending != "" && (raw[0] == ' ' || raw[0] == '\t') &&
			!strings.ContainsRune(" \t\n", rune(pending[len(pending)-1])) &&
			(!open || strings.EqualFold(strings.TrimPrefix(operator, "!"), "@pm")) {
			buf.WriteByte(' ')
		}
		last := len(line) - 1
		if !inBackticks && line[last] == '`' {
			inBackticks = true
		} else if inBackticks && line[0] == '`' {
			inBackticks = false
		}
		if inBackticks {
			buf.WriteString(line)
			buf.WriteByte('\n')
			continue
		}
		if line[last] == '\\' {
			buf.WriteString(line[:last])
			continue
		}
		buf.WriteString(line)
		logical = append(logical, buf.String())
		buf.Reset()
	}
	if sc.Err() != nil {
		return nil, errors.New("a line is too long")
	}
	if inBackticks || buf.Len() > 0 {
		return nil, errors.New("a continuation or a backtick block is not closed")
	}
	return logical, nil
}

// openOperator reports whether pending, a directive that goes on in the next
// line, is a SecRule whose quoted operator argument is still open, and returns
// the first word of that argument (the name of the operator). It reads the
// directive as endsInOperatorQuote and endsInOperatorPattern of Coraza do.
func openOperator(pending string) (operator string, open bool) {
	name, rest, _ := strings.Cut(strings.TrimLeft(pending, " \t"), " ")
	if !strings.EqualFold(name, "SecRule") {
		return "", false
	}
	_, rest, _ = strings.Cut(strings.TrimLeft(rest, " \t"), " ") // the variables
	rest = strings.TrimLeft(rest, " \t")
	if rest == "" || rest[0] != '"' {
		return "", false
	}
	escaped := false
	for i := 1; i < len(rest); i++ {
		switch {
		case escaped:
			escaped = false
		case rest[i] == '\\':
			escaped = true
		case rest[i] == '"':
			return "", false
		}
	}
	operator, _, _ = strings.Cut(rest[1:], " ")
	return operator, true
}

var errUnreadable = errors.New("a skipAfter or SecMarker cannot be read")

// checkMarkers is the start-up guard for skipAfter, over the rule files of load
// in their order. A skipAfter whose marker does not follow it is no error in
// Coraza, neither when the WAF is built nor in a transaction: the rest of the
// phase is skipped silently, the blocking rules of the operator and of a rule
// set with it. So every skipAfter has to name a SecMarker that comes later, in
// the same file or in a later one (never in its own directive), and what cannot
// be read with certainty is rejected. It returns the path of the file where it
// stopped.
//
// It is a textual over-approximation like checkRules, on the logical
// directives of logicalDirectives. The argument of a SecMarker is read as
// Coraza reads it (markerName) and has to be a name of nameByte. Every
// "skipafter" in a directive, in any case of the ASCII letters and wherever it
// stands (a string such as msg too), has to be followed by optional ASCII white
// space, ":", optional white space, a name or a name between single quotes,
// optional white space, and then "," or a double quote or the end of the text.
// Other spellings that Coraza may read (a name between double quotes, a name of
// other bytes) are rejected, and so is every skipAfter in SecDefaultAction,
// which Coraza merges into the rules that follow, where its position is lost.
// Coraza compares action keys after strings.ToLower, which also folds U+212A to
// "k" and U+0130 to "i": a directive where that finds more "skipafter" than the
// ASCII fold does is rejected. ASCII white space is the ASCII part of
// unicode.IsSpace, the white space that Coraza trims around an action value.
// Names are compared by their bytes, as Coraza compares them.
func checkMarkers(b *bundle) (string, error) {
	type use struct {
		name, path string
		at         int
	}
	var uses []use
	markers := make(map[string]int) // name -> position of the last SecMarker of that name
	at := 0                         // position of the directive in the order of load
	for _, p := range b.load {
		logical, err := logicalDirectives(string(b.files[p]))
		if err != nil {
			return p, err
		}
		for _, l := range logical {
			at++
			first := l
			if i := strings.IndexFunc(l, unicode.IsSpace); i >= 0 {
				first = l[:i]
			}
			directive := strings.ToLower(first) // as in checkRules: Coraza compares strings.ToLower
			if directive == "secmarker" {
				m, ok := markerName(l)
				if !ok {
					return p, errUnreadable
				}
				markers[m] = at
			}
			lower, folded := strings.ToLower(l), asciiLower(l)
			if directive == "secdefaultaction" && strings.Count(lower, "skipafter") > 0 {
				return p, errors.New("skipAfter in SecDefaultAction is not allowed")
			}
			if strings.Count(lower, "skipafter") != strings.Count(folded, "skipafter") {
				return p, errUnreadable
			}
			for off := 0; ; {
				i := strings.Index(folded[off:], "skipafter")
				if i < 0 {
					break
				}
				off += i + len("skipafter")
				m, ok := skipAfterName(l[off:])
				if !ok {
					return p, errUnreadable
				}
				uses = append(uses, use{m, p, at})
			}
		}
	}
	for _, u := range uses {
		if markers[u.name] <= u.at { // no marker: 0
			return u.path, errors.New("skipAfter names no marker after it")
		}
	}
	return "", nil
}

// asciiLower folds the ASCII capitals and keeps every other byte, so an offset
// in the result is an offset in s.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

const asciiSpace = " \t\n\v\f\r"

// markerName reads the name of the SecMarker directive l as Coraza does: the
// text after the first space (none: empty), without the white space around it,
// is the argument; one of 3 bytes or more loses one pair of double or single
// quotes around it. The name has to be of nameByte, so the escape \" that Coraza
// resolves in it is not in a name that is accepted.
func markerName(l string) (string, bool) {
	_, arg, _ := strings.Cut(l, " ")
	arg = strings.TrimSpace(arg)
	if n := len(arg); n >= 3 && (arg[0] == '"' || arg[0] == '\'') && arg[n-1] == arg[0] {
		arg = arg[1 : n-1]
	}
	return arg, isName(arg)
}

// skipAfterName reads what follows the word skipafter: ":", a name or a name
// between single quotes, and then "," or a double quote or the end. The name is
// returned as written.
func skipAfterName(rest string) (string, bool) {
	rest = strings.TrimLeft(rest, asciiSpace)
	if rest == "" || rest[0] != ':' {
		return "", false
	}
	rest = strings.TrimLeft(rest[1:], asciiSpace)
	quoted := rest != "" && rest[0] == '\''
	if quoted {
		rest = rest[1:]
	}
	n := 0
	for n < len(rest) && nameByte(rest[n]) {
		n++
	}
	name := rest[:n]
	rest = rest[n:]
	if quoted {
		if rest == "" || rest[0] != '\'' {
			return "", false
		}
		rest = rest[1:]
	}
	rest = strings.TrimLeft(rest, asciiSpace)
	if name == "" || rest != "" && rest[0] != ',' && rest[0] != '"' {
		return "", false
	}
	return name, true
}

// isName reports whether s is 1 or more bytes of nameByte.
func isName(s string) bool {
	for i := 0; i < len(s); i++ {
		if !nameByte(s[i]) {
			return false
		}
	}
	return s != ""
}
