package auth

import (
	"context"
	"io"
	"testing"
	"testing/synctest"
	"time"

	exec "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

type heldProbeError struct {
	*qualificationStreamExecutor
	partial bool
	failure error
}

func (e *heldProbeError) ExecuteStream(ctx context.Context, a *Auth, r exec.Request, o exec.Options) (*exec.StreamResult, error) {
	if e.calls.Load() != 1 {
		return e.qualificationStreamExecutor.ExecuteStream(ctx, a, r, o)
	}
	e.calls.Add(1)
	exec.MarkUpstreamAttempt(ctx)
	if e.partial {
		e.tail <- exec.StreamChunk{Payload: []byte(qualificationDelta)}
	}
	e.tail <- exec.StreamChunk{Err: e.failure}
	return &exec.StreamResult{Chunks: e.tail}, nil
}
func TestTransientProbeHeldError(t *testing.T) {
	for _, phase := range []string{"bootstrap", "partial"} {
		for _, failure := range []string{"unexpected-eof", "unavailable"} {
			t.Run(phase+"/"+failure, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					q := newQualificationStream(t, "held-error")
					e := &heldProbeError{q.e, phase == "partial", io.ErrUnexpectedEOF}
					if failure == "unavailable" {
						e.failure = inFlightRetryableStatusError{}
					}
					q.e.tail = make(chan exec.StreamChunk, 2)
					q.m.RegisterExecutor(e)
					result := make(chan error, 1)
					go func() { _, err := q.run(WithRequestContinuitySession(t.Context())); result <- err }()
					synctest.Wait()
					time.Sleep(2 * time.Minute)
					synctest.Wait()
					if _, err := q.run(WithRequestContinuitySession(t.Context())); err == nil || q.e.calls.Load() != 2 {
						t.Errorf("overlap during teardown: attempts=%d", q.e.calls.Load())
					}
					close(q.e.tail)
					synctest.Wait()
					if err := <-result; err == nil {
						t.Fatal("missing stream failure")
					}
					if !t.Failed() {
						q.recoverFresh(t)
					}
				})
			})
		}
	}
}
