package main

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// Rules of the response. 9501 logs a match without stopping, 9502 stops, 9503 builds the data of its redirect from
// what it matched in the body, 9512 stops in phase 3. 9510 and 9511 would stop the request that is made for the
// response, in phases 1 and 2.
const (
	respBase = baseRules + `SecRule RESPONSE_BODY "@contains leak" "id:9501,phase:4,pass,log,severity:3"
SecRule RESPONSE_BODY "@contains stop" "id:9502,phase:4,deny,log,status:403,severity:2"
SecRule RESPONSE_BODY "@rx top-(\w+)" "id:9503,phase:4,log,capture,redirect:http://x/%{tx.1}"
SecRule RESPONSE_STATUS "@eq 502" "id:9512,phase:3,deny,log,status:403,severity:1"
`
	respRequestRules = `SecRule REQUEST_URI "@beginsWith /a" "id:9510,phase:1,deny,log,status:401"
SecRule REQUEST_METHOD "@streq GET" "id:9511,phase:2,deny,log,status:402"
`
)

var htmlType = [][2]string{{"Content-Type", "text/html"}}

// respWork plays one transaction made for a response (number tx) up to the last frame that its body needs and returns
// every frame the inspector sent for it from the first VERDICT on: the Continue of phase 1, and then what the response
// said, up to a Block, an ERROR or the VERDICT of phase 4. The TX_END is sent after it.
func respWork(t *testing.T, h *harness, tx uint64, begin tBegin, status uint16, headers [][2]string, body string) []out {
	t.Helper()
	h.inFlags(flagResponse, kindTxBegin, tx, 1, begin.payload())
	o := h.cap.next(t)
	got := []out{o}
	if o.kind != kindVerdict {
		return got
	}
	expectVerdict(t, o, tx, 1, 1, false)
	if o.ids != nil || o.sev != severityNone || o.score != scoreNone {
		t.Fatalf("the request of a response says %v %d %d", o.ids, o.sev, o.score)
	}
	h.in(kindRespBegin, tx, 2, respPayload(status, "HTTP/1.1", uint64(len(body)), headers))
	msg := uint32(3)
	for off := 0; off < len(body); off += maxBody {
		h.in(kindRespBody, tx, msg, []byte(body[off:min(off+maxBody, len(body))]))
		msg++
	}
	h.in(kindRespEnd, tx, msg, nil)
	for {
		o := h.cap.next(t)
		got = append(got, o)
		if o.kind == kindError || o.kind == kindVerdict && (o.block || o.phase == 4) {
			break
		}
	}
	h.in(kindTxEnd, tx, msg+1, []byte{endComplete})
	for {
		if o := h.cap.next(t); o.kind == kindClosed {
			return got
		}
	}
}

func last(o []out) out { return o[len(o)-1] }

// expectResponseDetected is a Continue of phase 4 that carries the rule that would have stopped the response.
func expectResponseDetected(t *testing.T, o out, tx uint64, msg uint32, rule int64, status uint16) {
	t.Helper()
	expectVerdict(t, o, tx, msg, 4, false)
	if o.flags&flagDetected == 0 || o.rule != rule || o.stat != status || o.act != "deny" || o.data != "" {
		t.Fatalf("%+v", o)
	}
}

func TestResponseDecides(t *testing.T) {
	h := productHarness(t, respBase)
	got := respWork(t, h, 1, responseBegin(), 200, htmlType, "<p>all is well</p>")
	o := last(got)
	expectVerdict(t, o, 1, 4, 4, false)
	expectDetail(t, o, nil, severityNone, scoreNone)

	// A rule that logs and one that stops: the block names the deciding rule, the list the other one, and the severity
	// is the lowest of both. The score variable of a rule set is not set here.
	o = last(respWork(t, h, 2, responseBegin(), 200, htmlType, "a leak and a stop"))
	expectVerdict(t, o, 2, 4, 4, true)
	if o.rule != 9502 || o.stat != 403 || o.act != "deny" || o.data != "" {
		t.Fatalf("%+v", o)
	}
	expectDetail(t, o, []int64{9501}, 2, scoreNone)

	// The match that does not stop is said by the Continue.
	o = last(respWork(t, h, 3, responseBegin(), 200, htmlType, "a leak"))
	expectVerdict(t, o, 3, 4, 4, false)
	expectDetail(t, o, []int64{9501}, 3, scoreNone)

	// A rule of phase 3 decides at RESP_BEGIN, and nothing more is read of the response.
	got = respWork(t, h, 4, responseBegin(), 502, htmlType, "all is well")
	if len(got) != 2 {
		t.Fatalf("%d frames", len(got))
	}
	expectVerdict(t, got[1], 4, 2, 3, true)
	if got[1].rule != 9512 {
		t.Fatalf("%+v", got[1])
	}
}

// The request that is made for a response cannot decide anything: its rules run (the first of the response rules sets
// the engine to DetectionOnly), but a block of phase 1 or 2 is neither sent nor kept, and the rules that matched
// there are not listed.
func TestResponseRequestCannotBlock(t *testing.T) {
	h := productHarness(t, respBase+respRequestRules)
	o := last(respWork(t, h, 1, responseBegin(), 200, htmlType, "all is well"))
	expectVerdict(t, o, 1, 4, 4, false)
	expectDetail(t, o, nil, severityNone, scoreNone)
	o = last(respWork(t, h, 2, responseBegin(), 200, htmlType, "a leak and a stop"))
	expectVerdict(t, o, 2, 4, 4, true)
	expectDetail(t, o, []int64{9501}, 2, scoreNone)
	// The same rules block a request of the same path and method.
	h.in(kindTxBegin, 3, 1, defaultBegin(0).payload())
	o = h.cap.next(t)
	expectVerdict(t, o, 3, 1, 1, true)
	if o.rule != 9510 {
		t.Fatalf("%+v", o)
	}
}

// A rule of the operator in phase 1 can take a rule of the response away for the path of the request, as it does for a
// request: the exclusion the documents give for a path that is to show error messages.
func TestResponseRuleRemovedForAPath(t *testing.T) {
	h := productHarness(t, respBase+`SecRule REQUEST_URI "@beginsWith /a" "id:9530,phase:1,pass,nolog,ctl:ruleRemoveById=9502"`+"\n")
	o := last(respWork(t, h, 1, responseBegin(), 200, htmlType, "a leak and a stop"))
	expectVerdict(t, o, 1, 4, 4, false)
	expectDetail(t, o, []int64{9501}, 3, scoreNone)
	other := responseBegin()
	other.uri = "/b"
	o = last(respWork(t, h, 2, other, 200, htmlType, "a leak and a stop"))
	expectVerdict(t, o, 2, 4, 4, true)
	if o.rule != 9502 {
		t.Fatalf("%+v", o)
	}
}

// In a bundle that only detects the response is not blocked: the VERDICT of phase 4 that ends it is a Continue that
// carries the first rule that would have blocked, also one of phase 3.
func TestResponseDetects(t *testing.T) {
	h := detectHarness(t, respBase+respRequestRules)
	o := last(respWork(t, h, 1, responseBegin(), 200, htmlType, "a leak and a stop"))
	expectResponseDetected(t, o, 1, 4, 9502, 403)
	expectDetail(t, o, []int64{9501}, 2, scoreNone)
	got := respWork(t, h, 2, responseBegin(), 502, htmlType, "all is well")
	o = last(got)
	if len(got) != 3 || got[1].phase != 3 || got[1].block {
		t.Fatalf("%d frames, %+v", len(got), got[1])
	}
	expectResponseDetected(t, o, 2, 4, 9512, 403)
	o = last(respWork(t, h, 3, responseBegin(), 200, htmlType, "all is well"))
	expectVerdict(t, o, 3, 4, 4, false)
	if o.flags&flagDetected != 0 {
		t.Fatalf("%+v", o)
	}
}

// No text that a rule captured from the body goes into a VERDICT: the data of a redirect that a rule builds from it is
// dropped, and an ERROR has a fixed text.
func TestResponseCarriesNoText(t *testing.T) {
	h := productHarness(t, respBase)
	o := last(respWork(t, h, 1, responseBegin(), 200, htmlType, "the top-secret"))
	expectVerdict(t, o, 1, 4, 4, true)
	if o.rule != 9503 || o.act != "redirect" || o.data != "" {
		t.Fatalf("%+v", o)
	}
	for tx, body := range []string{"the top-secret", "a leak and a stop"} {
		h := detectHarness(t, respBase)
		o := last(respWork(t, h, uint64(tx+1), responseBegin(), 200, htmlType, body))
		if o.data != "" || strings.Contains(fmt.Sprintf("%+v", o), "secret") {
			t.Fatalf("%+v", o)
		}
	}
}

// The types of the list are read whatever the rules of the operator say about them, a body of another type is not
// inspectable, and a response with no body is judged by its head.
func TestResponseTypes(t *testing.T) {
	h := productHarness(t, respBase+"SecResponseBodyMimeType text/css\nSecResponseBodyAccess Off\nSecResponseBodyLimit 100\nSecResponseBodyLimitAction ProcessPartial\n")
	n := uint64(0)
	run := func(headers [][2]string, body string) out {
		n++
		return last(respWork(t, h, n, responseBegin(), 200, headers, body))
	}
	for _, ct := range []string{
		"text/html", "text/plain", "text/xml", "application/json", "application/xml", "application/xhtml+xml",
		"text/html; charset=utf-8", "TEXT/HTML", "text/html ;charset=x",
		// The types of a structured syntax are read as the type of the syntax.
		"application/problem+json", "application/vnd.api+json; charset=utf-8", "image/SVG+XML", "application/atom+xml",
	} {
		body := strings.Repeat("x", 5000) + " a stop"
		o := run([][2]string{{"Content-Type", ct}}, body)
		expectVerdict(t, o, n, 4, 4, true)
	}
	for _, ct := range []string{"image/png", "text/css", "application/octet-stream", "text/htmlx", "application/x+jsonp"} {
		expectError(t, run([][2]string{{"Content-Type", ct}}, "a stop"), n, 3, classTxFailed, codeRespNotInspect)
	}
	expectError(t, run(nil, "a stop"), n, 3, classTxFailed, codeRespNotInspect)
	expectVerdict(t, run([][2]string{{"Content-Type", "image/png"}}, ""), n, 3, 4, false)
}

// The first bytes of a response are the whole of what is read: a body of the largest declared length is read to its
// last byte without a limit of the engine in the way, and one byte more is not declared.
func TestResponseBodyAtTheCap(t *testing.T) {
	h := productHarness(t, respBase)
	body := strings.Repeat("x", maxRespBody-6) + " a stop"[1:]
	if len(body) != maxRespBody {
		t.Fatalf("%d", len(body))
	}
	// Four fragments of 64 KiB: RESP_BODY are the messages 3 to 6, RESP_END is the 7th.
	o := last(respWork(t, h, 1, responseBegin(), 200, htmlType, body))
	expectVerdict(t, o, 1, 7, 4, true)
	if o.rule != 9502 {
		t.Fatalf("%+v", o)
	}
	clean := strings.Repeat("x", maxRespBody)
	expectVerdict(t, last(respWork(t, h, 2, responseBegin(), 200, htmlType, clean)), 2, 7, 4, false)
	h.inFlags(flagResponse, kindTxBegin, 3, 1, responseBegin().payload())
	h.cap.next(t)
	h.in(kindRespBegin, 3, 2, respPayload(200, "HTTP/1.1", maxRespBody+1, htmlType))
	expectError(t, h.cap.next(t), 3, 2, classTxFailed, codeBadContent)
}

// A response that a rule of the operator has made uninspectable is an ERROR, not a Continue: the rule that makes the
// engine DetectionOnly (4000012) or the one that makes it On again (4000013) did not run.
func TestResponseGuards(t *testing.T) {
	t.Run("removed at set-up", func(t *testing.T) {
		h := productHarness(t, respBase+"SecRuleRemoveById 4000012\n")
		h.inFlags(flagResponse, kindTxBegin, 1, 1, responseBegin().payload())
		expectError(t, h.cap.next(t), 1, 1, classTxFailed, codeIncomplete)
	})
	t.Run("removed for a request", func(t *testing.T) {
		h := productHarness(t, respBase+`SecRule REQUEST_URI "@beginsWith /a" "id:9520,phase:1,pass,nolog,ctl:ruleRemoveById=4000013"`+"\n")
		h.inFlags(flagResponse, kindTxBegin, 1, 1, responseBegin().payload())
		expectVerdict(t, h.cap.next(t), 1, 1, 1, false)
		h.in(kindRespBegin, 1, 2, respPayload(200, "HTTP/1.1", 0, htmlType))
		expectError(t, h.cap.next(t), 1, 2, classTxFailed, codeIncomplete)
	})
}

// The names that the inspector reserves are not the operator's.
func TestResponseNamesAreReserved(t *testing.T) {
	if err := checkRules(`SecAction "id:1,phase:1,pass,setvar:tx.` + responseVar + `=1"`); err == nil {
		t.Error("a rule that sets the variable of a response")
	}
	if !reservedID(responseBeginID) || !reservedID(responseResumeID) || reservedID(responseResumeID+1) {
		t.Error("the ids of the response rules")
	}
	// A rule of the operator with one of the two numbers cannot be built, and the number after them can.
	t.Setenv("TMPDIR", t.TempDir())
	for _, id := range []int{responseBeginID, responseResumeID} {
		if _, err := newWAF(ruleBundle(fmt.Sprintf("SecAction \"id:%d,phase:1,pass\"\n", id))); err == nil {
			t.Errorf("a rule of the operator with the id %d was built", id)
		}
	}
	if _, err := newWAF(ruleBundle(fmt.Sprintf("SecAction \"id:%d,phase:1,pass\"\n", responseResumeID+1))); err != nil {
		t.Errorf("the id after the reserved ones: %v", err)
	}
	got := slices.Sorted(func(yield func(int) bool) {
		for _, id := range []int{responseBeginID, responseResumeID, detectBeginID, detectEndID} {
			if !yield(id) {
				return
			}
		}
	})
	if !slices.Equal(got, []int{4000010, 4000011, 4000012, 4000013}) {
		t.Errorf("%v", got)
	}
}
