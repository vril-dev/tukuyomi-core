// The response phases of a transaction that is made for a response (flagResponse): RESP_BEGIN, RESP_BODY and
// RESP_END, and what a bundle that only detects does with them.
package main

import (
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

func (o *owner) respBegin(f inFrame) {
	r, err := decodeRespBegin(f.payload)
	if err != nil {
		o.fail(f.msg, codeBadContent, "invalid RESP_BEGIN")
		return
	}
	o.rDecl = r.declared
	for _, h := range r.headers {
		o.tx.AddResponseHeader(h.name, h.value)
	}
	if !o.alignType(r.headers) {
		o.fail(f.msg, codeIncomplete, "response inspection incomplete")
		return
	}
	it := o.tx.ProcessResponseHeaders(int(r.status), r.proto)
	// Rule 4000013 runs first in phase 3 and makes the engine On: without it no rule of the response could
	// interrupt.
	if !ruleMatched(o.tx, responseResumeID) {
		o.fail(f.msg, codeIncomplete, "response inspection incomplete")
		return
	}
	it = o.keep(it)
	if it == nil {
		o.state = stResp
	}
	o.verdict(f.msg, 3, it)
}

// keep is what a response phase interrupted with: in a bundle that only detects it is kept in found (the first one)
// and the response goes on, so nothing of it is a block.
func (o *owner) keep(it *types.Interruption) *types.Interruption {
	if it == nil || !o.t.detect {
		return it
	}
	if o.found == nil {
		o.found = it
	}
	return nil
}

func (o *owner) respInspectable() bool {
	return o.tx.IsResponseBodyAccessible() && o.tx.IsResponseBodyProcessable()
}

func (o *owner) respBody(f inFrame) {
	n := uint64(len(f.payload))
	if n == 0 {
		o.fail(f.msg, codeBadContent, "empty RESP_BODY")
		return
	}
	if o.rRecv == 0 && !o.respInspectable() {
		o.fail(f.msg, codeRespNotInspect, "response body not inspectable")
		return
	}
	if n > o.rDecl-o.rRecv {
		o.fail(f.msg, codeRespOver, "response body longer than declared")
		return
	}
	it, w, err := o.tx.WriteResponseBody(f.payload)
	it = o.keep(it)
	switch {
	case it != nil:
		o.verdict(f.msg, 4, it)
	case err != nil:
		o.fail(f.msg, codeRespWrite, "response body write failed")
	case w != len(f.payload):
		o.fail(f.msg, codeRespShort, "response body short write")
	default:
		o.rRecv += n
	}
}

func (o *owner) respEnd(f inFrame) {
	if o.rRecv != o.rDecl {
		o.fail(f.msg, codeRespTruncated, "response body shorter than declared")
		return
	}
	if o.rDecl != 0 && !o.respInspectable() {
		o.fail(f.msg, codeRespNotInspect, "response body not inspectable")
		return
	}
	it, err := o.tx.ProcessResponseBody()
	it = o.keep(it)
	switch {
	case it != nil:
		o.verdict(f.msg, 4, it)
	case err != nil:
		o.fail(f.msg, codeRespProcess, "response body processing failed")
	case o.found != nil:
		o.foundEnd(f.msg)
	default:
		o.state = stRespDone
		o.verdict(f.msg, 4, nil)
	}
}

// foundEnd sends the Continue of phase 4 of a response in a bundle that only detects, with the interruption that
// the rules kept (encodeDetected).
func (o *owner) foundEnd(msg uint32) {
	it := o.found
	b, ok := encodeDetected(o.t.run, o.t.inc, o.id, msg, 4, it.RuleID, it.Status, it.Action, it.Data, o.detailFor(4, it.RuleID))
	if !ok {
		o.fail(msg, codeBadVerdict, "verdict fields out of range")
		return
	}
	o.state = stRespDone
	o.send(b)
}

// alignType makes a body of a type of a structured syntax readable. A type whose name ends in +json or +xml
// (application/problem+json) is not in the list of the types that Coraza reads, so the variable that holds the type is
// set to the type of the syntax, application/json or application/xml, once the headers are added. The header field
// stays as the upstream sent it, for the rules to see. The kernel lets in only the types that it knows
// (limits::response_type), and a type that is neither in the list nor of that form is left as it is. False when the
// variable cannot be set.
func (o *owner) alignType(headers []httpHeader) bool {
	var kind string
	for _, h := range headers {
		if strings.EqualFold(h.name, "content-type") {
			kind, _, _ = strings.Cut(h.value, ";")
			kind = strings.ToLower(strings.TrimSpace(kind))
		}
	}
	base := ""
	switch {
	case strings.HasSuffix(kind, "+json"):
		base = "application/json"
	case strings.HasSuffix(kind, "+xml"):
		base = "application/xml"
	}
	if base == "" || kind == "application/xhtml+xml" {
		return true
	}
	ts, ok := o.tx.(plugintypes.TransactionState)
	if !ok {
		return false
	}
	set, ok := ts.Variables().ResponseContentType().(interface{ Set(string) })
	if !ok {
		return false
	}
	set.Set(base)
	return true
}
