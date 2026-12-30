package auth

import (
	"context"
	"io"
	"sync"
	"testing"
	"time"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	exec "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

const qualificationStreamModel = "gpt-qualification-stream"
const qualificationDelta = "data: {\"type\":\"response.output_text.delta\",\"delta\":\"x\"}\n\n"

type qualificationStreamExecutor struct {
	*inFlightFailThenBlockExecutor
	mode     string
	tail     chan exec.StreamChunk
	stopped  chan struct{}
	teardown chan struct{}
}

func (e *qualificationStreamExecutor) ExecuteStream(ctx context.Context, _ *Auth, _ exec.Request, _ exec.Options) (*exec.StreamResult, error) {
	exec.MarkUpstreamAttempt(ctx)
	switch e.calls.Add(1) {
	case 1:
		return nil, inFlightRetryableStatusError{}
	case 2:
		if e.mode == "held" || e.mode == "teardown" {
			e.tail <- exec.StreamChunk{Payload: []byte(qualificationDelta)}
			go func() {
				<-ctx.Done()
				close(e.stopped)
				if e.mode == "teardown" {
					<-e.teardown
				}
				close(e.tail)
			}()
			return &exec.StreamResult{Chunks: e.tail}, nil
		}
		ch := make(chan exec.StreamChunk, 2)
		if e.mode != "bootstrap" && e.mode != "empty" {
			ch <- exec.StreamChunk{Payload: []byte(qualificationDelta)}
		}
		switch e.mode {
		case "bootstrap", "partial":
			ch <- exec.StreamChunk{Err: io.ErrUnexpectedEOF}
		case "503":
			ch <- exec.StreamChunk{Err: inFlightRetryableStatusError{}}
		}
		close(ch)
		return &exec.StreamResult{Chunks: ch}, nil
	default:
		ch := make(chan exec.StreamChunk, 1)
		ch <- exec.StreamChunk{Payload: []byte("data: {\"type\":\"response.completed\"}\n\n")}
		close(ch)
		return &exec.StreamResult{Chunks: ch}, nil
	}
}

type qualificationStream struct {
	m  *Manager
	e  *qualificationStreamExecutor
	id string
}

func (q qualificationStream) open(ctx context.Context, pin bool) (*exec.StreamResult, error) {
	opts := exec.Options{Stream: true, SourceFormat: sdktranslator.FormatOpenAIResponse}
	if pin {
		opts.Metadata = map[string]any{exec.PinnedAuthMetadataKey: q.id}
	}
	return q.m.ExecuteStream(ctx, []string{"codex"}, exec.Request{Model: qualificationStreamModel}, opts)
}

func (q qualificationStream) run(ctx context.Context) (int, error) {
	res, err := q.open(ctx, false)
	n := 0
	if res != nil {
		for chunk := range res.Chunks {
			if len(chunk.Payload) > 0 {
				n++
			}
			if chunk.Err != nil {
				err = chunk.Err
			}
		}
	}
	return n, err
}

func (q qualificationStream) state() (time.Duration, bool) {
	q.m.mu.RLock()
	defer q.m.mu.RUnlock()
	s := existingModelState(q.m.auths[q.id], qualificationStreamModel)
	if s == nil {
		return 0, false
	}
	return s.transientProbeDelay, s.hasLiveProbeOwner()
}

// Move the model's deadlines, not its owner, execution sequence or error.
func (q qualificationStream) expire() {
	q.m.mu.Lock()
	s := existingModelState(q.m.auths[q.id], qualificationStreamModel)
	if s != nil && s.NextRetryAfter.After(time.Now()) {
		past := time.Now().Add(-time.Second)
		s.NextRetryAfter = past
		s.nonQuotaCooldownUntil = past
		s.nonCapacityCooldownUntil = past
		s.nonAuthNonQuotaCooldownUntil = past
		s.nonAuthNonCapacityCooldownUntil = past
	}
	q.m.mu.Unlock()
	q.m.RefreshSchedulerEntry(q.id)
}

func newQualificationStream(t *testing.T, mode string) qualificationStream {
	t.Helper()
	m := NewManager(nil, nil, nil)
	m.SetConfig(&internalconfig.Config{SingleCodexTransientProbe: true})
	m.SetRetryConfig(3, time.Minute, 0)
	e := &qualificationStreamExecutor{inFlightFailThenBlockExecutor: newInFlightFailThenBlockExecutor("codex"), mode: mode, tail: make(chan exec.StreamChunk, 1), teardown: make(chan struct{}), stopped: make(chan struct{})}
	m.RegisterExecutor(e)
	q := qualificationStream{m, e, t.Name()}
	registerInFlightAuth(t, m, q.id, "codex", qualificationStreamModel)
	if n, err := q.run(WithRequestContinuitySession(t.Context())); n != 0 || !IsContinuityTerminatedError(err) || e.calls.Load() != 1 {
		t.Fatalf("seed: payloads=%d err=%v calls=%d", n, err, e.calls.Load())
	}
	if d, owned := q.state(); d != 10*time.Second || owned {
		t.Fatalf("seed delay=%v owned=%v", d, owned)
	}
	q.expire()
	return q
}

func (q qualificationStream) recoverFresh(t *testing.T) {
	t.Helper()
	n, err := q.run(WithRequestContinuitySession(t.Context()))
	if n != 1 || err != nil || q.e.calls.Load() != 3 {
		t.Fatalf("fresh: payloads=%d err=%v calls=%d", n, err, q.e.calls.Load())
	}
	if d, owned := q.state(); d != 0 || owned {
		t.Errorf("completed stream: delay=%v owned=%v", d, owned)
	}
}

func TestQualificationStreamConcurrentCancellation(t *testing.T) {
	q := newQualificationStream(t, "held")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	const contenders = 16
	start := make(chan struct{})
	wins := make(chan *exec.StreamResult, contenders)
	var wg sync.WaitGroup
	for i := range contenders {
		wg.Go(func() {
			<-start
			res, err := q.open(WithRequestContinuitySession(ctx), i%2 == 0)
			if err == nil && res != nil {
				wins <- res
			} else if err == nil {
				t.Error("nil stream without error")
			}
		})
	}
	close(start)
	wg.Wait()
	if ctx.Err() != nil || len(wins) != 1 || q.e.calls.Load() != 2 {
		t.Fatalf("winners=%d calls=%d ctx=%v", len(wins), q.e.calls.Load(), ctx.Err())
	}
	winner := <-wins
	if first := <-winner.Chunks; string(first.Payload) != qualificationDelta || first.Err != nil {
		t.Fatal("missing partial payload")
	}
	if d, owned := q.state(); d != 10*time.Second || !owned {
		t.Fatalf("partial: delay=%v owned=%v", d, owned)
	}
	q.m.RefreshSchedulerEntry(q.id)
	for _, pin := range []bool{false, true} {
		if _, err := q.open(WithRequestContinuitySession(ctx), pin); err == nil || q.e.calls.Load() != 2 || ctx.Err() != nil {
			t.Fatalf("owner bypass: pinned=%v calls=%d err=%v ctx=%v", pin, q.e.calls.Load(), err, ctx.Err())
		}
	}
	cancel()
	for chunk := range winner.Chunks {
		if len(chunk.Payload) > 0 {
			t.Error("unexpected post-cancel payload")
		}
	}
	select {
	case <-q.e.stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("attempt not canceled")
	}
	if d, owned := q.state(); d != 10*time.Second || owned {
		t.Errorf("cancellation: delay=%v owned=%v", d, owned)
	}
	q.recoverFresh(t)
}

func TestQualificationStreamReplay(t *testing.T) {
	for _, mode := range []string{"bootstrap", "empty", "partial", "503", "silent-eof"} {
		t.Run(mode, func(t *testing.T) {
			q := newQualificationStream(t, mode)
			ctx := WithRequestContinuitySession(t.Context())
			n, err := q.run(ctx)
			want := 1
			if mode == "bootstrap" || mode == "empty" {
				want = 0
			}
			if n != want || !IsContinuityTerminatedError(err) || q.e.calls.Load() != 2 {
				t.Errorf("probe: payloads=%d want=%d err=%v calls=%d", n, want, err, q.e.calls.Load())
			}
			d, owned := q.state()
			if owned || mode == "503" && d != 20*time.Second || mode == "silent-eof" && d == 0 {
				t.Errorf("probe delay=%v owned=%v", d, owned)
			}
			// A cooldown must not be the only thing preventing a replay.
			q.expire()
			if n, err := q.run(ctx); n != 0 || !IsContinuityTerminatedError(err) || q.e.calls.Load() != 2 {
				t.Errorf("replay: payloads=%d err=%v calls=%d", n, err, q.e.calls.Load())
			}
			q.recoverFresh(t)
		})
	}
}

func TestQualificationStreamTeardown(t *testing.T) {
	q := newQualificationStream(t, "teardown")
	defer close(q.e.teardown)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	r, err := q.open(WithRequestContinuitySession(ctx), false)
	if err != nil {
		t.Fatal(err)
	}
	if first := <-r.Chunks; string(first.Payload) != qualificationDelta {
		t.Fatal("missing delta")
	}
	cancel()
	select {
	case <-q.e.stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("executor not canceled")
	}
	// Keep the executor channel open even after the consumer sees cancellation.
	deadline := time.Now().Add(250 * time.Millisecond)
	for time.Now().Before(deadline) {
		if _, owned := q.state(); !owned {
			break
		}
		time.Sleep(time.Millisecond)
	}
	_, err = q.run(WithRequestContinuitySession(t.Context()))
	if err == nil || q.e.calls.Load() != 2 {
		t.Fatalf("fresh dispatch before executor teardown: calls=%d err=%v", q.e.calls.Load(), err)
	}
}
