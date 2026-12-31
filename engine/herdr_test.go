package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestHerdrReceipts(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want error
	}{
		{`{"id":"cli:notification:show","result":{"reason":"shown","shown":true,"type":"notification_show"}}`, nil},
		{`{"result":{"reason":"busy","shown":false,"type":"notification_show"}}`, errHerdrBusy},
		{`{"result":{"reason":"rate_limited","shown":false,"type":"notification_show"}}`, errHerdrLimited},
		{`{"result":{"reason":"disabled","shown":false,"type":"notification_show"}}`, errHerdrDisabled},
		{`{"result":{"reason":"shown","shown":false,"type":"notification_show"}}`, errHerdrReceipt},
		{`{"result":{"reason":"shown","type":"notification_show"}}`, errHerdrReceipt},
		{`{"result":{"reason":"shown","shown":true,"type":"other"}}`, errHerdrReceipt},
		{`{"error":"private","result":{"reason":"shown","shown":true,"type":"notification_show"}}`, errHerdrReceipt},
		{"private malformed payload", errHerdrReceipt},
	} {
		if err := herdrReceipt([]byte(tc.raw)); !errors.Is(err, tc.want) {
			t.Fatalf("receipt: %v, want %v", err, tc.want)
		}
	}
}

func TestHerdrRetryAndStop(t *testing.T) {
	for _, initial := range []error{errHerdrBackground, errHerdrBusy, errHerdrLimited, errHerdrDisabled, errHerdrReceipt, nil} {
		calls := 0
		err := deliverHerdr(t.Context(), func(context.Context) error {
			calls++
			if calls == 1 {
				return initial
			}
			return nil
		}, func() bool { return true }, time.Millisecond)
		if initial == errHerdrDisabled || initial == errHerdrReceipt || initial == nil {
			if calls != 1 || err != initial {
				t.Fatalf("unexpected retry: %d %v", calls, err)
			}
		} else if calls != 2 || err != nil {
			t.Fatalf("failed recovery: %d %v", calls, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := deliverHerdr(ctx, func(context.Context) error { cancel(); return errHerdrBackground }, func() bool { return true }, time.Hour); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	calls := 0
	err := deliverHerdr(t.Context(), func(context.Context) error { calls++; return errHerdrBusy }, func() bool { return calls == 0 }, time.Millisecond)
	if calls != 1 || !errors.Is(err, errRequestClosed) {
		t.Fatal("sent after request closed")
	}
}

func TestHerdrReadOnlyWatch(t *testing.T) {
	mcpFixture(t)
	var out bytes.Buffer
	if err := runHerdr(t.Context(), nil, &out); err != nil || !strings.Contains(out.String(), "Pending: false") {
		t.Fatal(err, out.String())
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	states := []bool{false, false, true, true, false}
	err := watchHerdr(ctx, &out, func() bool {
		now := states[0]
		states = states[1:]
		if len(states) == 0 {
			cancel()
		}
		return now
	}, time.Millisecond)
	if err != nil || strings.Count(out.String(), "Shared unlock requested") != 1 || strings.Count(out.String(), "No pending request") != 2 || sessionReady() {
		t.Fatal(err, out.String())
	}
}

func TestHerdrUnavailableDoesNotCreateSession(t *testing.T) {
	mcpFixture(t)
	p := AgentPolicy{Mode: "ask", SessionMinutes: 30, PromptRoute: "herdr"}
	if err := saveAgentPolicy(p); err != nil {
		t.Fatal(err)
	}
	oldAsk, oldSend := askDesktop, sendHerdr
	t.Cleanup(func() { askDesktop, sendHerdr = oldAsk, oldSend })
	askDesktop = func(context.Context, AgentPolicy, bool) error { return errNoGUIPrompter }
	sendHerdr = func(context.Context) error { return errHerdrDisabled }
	if err := requestDesktop(p, true); !errors.Is(err, errHerdrDisabled) || sessionReady() || requestPending() {
		t.Fatalf("failed route: %v", err)
	}
}
