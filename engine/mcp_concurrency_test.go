package main

import (
	"bufio"
	"encoding/json"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

// mcpHarness runs serveMCP over pipes so tests speak the real stdio protocol.
type mcpHarness struct {
	t     *testing.T
	in    *io.PipeWriter
	feed  chan string
	lines chan string
	done  chan struct{}
}

// chunkWriter writes one byte per Write with a yield between, so two
// unsynchronized encoders would interleave their bytes.
type chunkWriter struct{ w io.Writer }

func (c chunkWriter) Write(p []byte) (int, error) {
	for i := range p {
		if _, err := c.w.Write(p[i : i+1]); err != nil {
			return i, err
		}
		time.Sleep(time.Microsecond)
	}
	return len(p), nil
}

func newMCPHarness(t *testing.T, handler func(mcpToolCall) *mcpResponse) *mcpHarness {
	t.Helper()
	old := mcpCallTool
	mcpCallTool = handler
	t.Cleanup(func() { mcpCallTool = old })
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	h := &mcpHarness{t: t, in: inW, feed: make(chan string, 256), lines: make(chan string, 256), done: make(chan struct{})}
	// Input is fed from its own goroutine so a server that stops reading
	// fails a test by timeout instead of hanging the sender.
	go func() {
		for l := range h.feed {
			if _, err := io.WriteString(inW, l+"\n"); err != nil {
				return
			}
		}
	}()
	go func() {
		serveMCP(inR, chunkWriter{outW})
		outW.Close()
		close(h.done)
	}()
	go func() {
		sc := bufio.NewScanner(outR)
		sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
		for sc.Scan() {
			h.lines <- sc.Text()
		}
		close(h.lines)
	}()
	return h
}

func (h *mcpHarness) send(s string) {
	h.t.Helper()
	h.feed <- s
}

func (h *mcpHarness) next() string {
	h.t.Helper()
	select {
	case l, ok := <-h.lines:
		if !ok {
			h.t.Fatal("output closed before expected line")
		}
		return l
	case <-time.After(3 * time.Second):
		h.t.Fatal("timed out waiting for a response line")
	}
	return ""
}

// finish closes input and returns every remaining output line.
func (h *mcpHarness) finish() []string {
	close(h.feed)
	time.Sleep(20 * time.Millisecond)
	h.in.Close()
	select {
	case <-h.done:
	case <-time.After(3 * time.Second):
		h.t.Fatal("serveMCP did not return after input closed")
	}
	var rest []string
	for l := range h.lines {
		rest = append(rest, l)
	}
	return rest
}

func okResp() *mcpResponse {
	return &mcpResponse{JSONRPC: "2.0", Result: map[string]any{"ok": true}}
}

const slowCall = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"slow","arguments":{}}}`

func TestMCPSlowCallDoesNotBlockPing(t *testing.T) {
	release := make(chan struct{})
	h := newMCPHarness(t, func(req mcpToolCall) *mcpResponse {
		<-release
		return okResp()
	})
	h.send(slowCall)
	h.send(`{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	if got := h.next(); !strings.Contains(got, `"id":2`) {
		t.Fatalf("ping should answer while the slow call waits, got %s", got)
	}
	close(release)
	if got := h.next(); !strings.Contains(got, `"id":1`) {
		t.Fatalf("slow call should answer after release, got %s", got)
	}
	h.finish()
}

func TestMCPCancelledNotificationEndsCallWithoutResponse(t *testing.T) {
	started := make(chan struct{})
	h := newMCPHarness(t, func(req mcpToolCall) *mcpResponse {
		close(started)
		<-req.context().Done()
		return okResp()
	})
	h.send(slowCall)
	<-started
	h.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1,"reason":"user"}}`)
	h.send(`{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	if got := h.next(); !strings.Contains(got, `"id":2`) {
		t.Fatalf("first line should be the ping, got %s", got)
	}
	for _, l := range h.finish() {
		if strings.Contains(l, `"id":1`) {
			t.Fatalf("cancelled call must not produce a response, got %s", l)
		}
	}
}

func TestMCPConcurrentResponsesAreWholeLines(t *testing.T) {
	const n = 20
	big := strings.Repeat("x", 300)
	h := newMCPHarness(t, func(req mcpToolCall) *mcpResponse {
		return &mcpResponse{JSONRPC: "2.0", Result: map[string]any{"pad": big}}
	})
	var wg sync.WaitGroup
	for i := 1; i <= n; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call",
				"params": map[string]any{"name": "any", "arguments": map[string]any{}}})
			h.send(string(b))
		}(i)
	}
	wg.Wait()
	seen := map[int]bool{}
	for i := 0; i < n; i++ {
		var r struct {
			ID     int            `json:"id"`
			Result map[string]any `json:"result"`
		}
		line := h.next()
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("response line is not whole JSON: %v: %q", err, line)
		}
		seen[r.ID] = true
	}
	if len(seen) != n {
		t.Fatalf("want %d distinct responses, got %d", n, len(seen))
	}
	h.finish()
}
