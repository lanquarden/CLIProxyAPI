package auth

import (
	"context"
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	exec "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

// Reload the same credential without persisting runtime health.
type comparisonStore struct{ id string }

func (s comparisonStore) List(context.Context) ([]*Auth, error) {
	return []*Auth{{ID: s.id, Provider: "codex", Status: StatusActive, Metadata: map[string]any{"access_token": "synthetic", "refresh_token": "synthetic", "email": "test@example.invalid"}}}, nil
}
func (s comparisonStore) Save(context.Context, *Auth) (string, error) { return s.id, nil }
func (comparisonStore) Delete(context.Context, string) error          { return nil }

type comparisonExecutor struct {
	*inFlightFailThenBlockExecutor
	during func()
	held   chan exec.StreamChunk
}

func (e *comparisonExecutor) Execute(ctx context.Context, _ *Auth, _ exec.Request, _ exec.Options) (exec.Response, error) {
	exec.MarkUpstreamAttempt(ctx)
	switch e.calls.Add(1) {
	case 1:
		return exec.Response{}, &Error{HTTPStatus: 503, Message: "unavailable"}
	case 2:
		if e.during != nil {
			e.during()
		}
	}
	return exec.Response{Payload: []byte(`{}`)}, nil
}

const comparisonDelta = "data: {\"type\":\"response.output_text.delta\",\"delta\":\"x\"}\n\n"

func (e *comparisonExecutor) ExecuteStream(ctx context.Context, _ *Auth, _ exec.Request, _ exec.Options) (*exec.StreamResult, error) {
	exec.MarkUpstreamAttempt(ctx)
	ch := make(chan exec.StreamChunk, 1)
	switch e.calls.Add(1) {
	case 1:
		return nil, &Error{HTTPStatus: 503, Message: "unavailable"}
	case 2:
		if e.held != nil {
			ch = e.held
		}
		ch <- exec.StreamChunk{Payload: []byte(comparisonDelta)}
		if e.held != nil {
			return &exec.StreamResult{Chunks: ch}, nil
		}
	default:
		ch <- exec.StreamChunk{Payload: []byte("data: {\"type\":\"response.completed\"}\n\n")}
	}
	close(ch)
	return &exec.StreamResult{Chunks: ch}, nil
}

func TestComparison(t *testing.T) {
	for _, kind := range []string{"reload-cooling", "reload-owned", "partial-eof", "cancel-overlap"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const model = "gpt-comparison"
				id := t.Name()
				r := registry.GetGlobalRegistry()
				r.RegisterClient(id, "codex", []*registry.ModelInfo{{ID: model}})
				defer r.UnregisterClient(id)
				m := NewManager(comparisonStore{id}, nil, nil)
				cfg := &config.Config{}
				// Older configurations support only ordinary cooldown.
				field := reflect.ValueOf(cfg).Elem().FieldByName("SingleCodexTransientProbe")
				if field.IsValid() {
					field.SetBool(true)
				} else {
					t.Log("probe inapplicable; ordinary cooldown control")
				}
				m.SetConfig(cfg)
				m.SetRetryConfig(0, 0, 0)
				e := &comparisonExecutor{inFlightFailThenBlockExecutor: newInFlightFailThenBlockExecutor("codex")}
				m.RegisterExecutor(e)
				load := func() {
					if err := m.Load(t.Context()); err != nil {
						t.Fatal(err)
					}
				}
				load()
				providers := []string{"codex"}
				req := exec.Request{Model: model}
				fresh := func() context.Context { return WithRequestContinuitySession(t.Context()) }
				run := func() error { _, err := m.Execute(fresh(), providers, req, exec.Options{}); return err }
				open := func(ctx context.Context) (*exec.StreamResult, error) {
					return m.ExecuteStream(ctx, providers, req, exec.Options{Stream: true, SourceFormat: translator.FormatOpenAIResponse})
				}
				drain := func(ctx context.Context) error {
					res, err := open(ctx)
					if res != nil {
						for c := range res.Chunks {
							if c.Err != nil {
								err = c.Err
							}
						}
					}
					return err
				}
				stream := kind == "partial-eof" || kind == "cancel-overlap"
				seed := run
				if stream {
					seed = func() error { return drain(fresh()) }
				}
				if err := seed(); err == nil || e.calls.Load() != 1 {
					t.Fatalf("seed calls=%d err=%v", e.calls.Load(), err)
				}
				delay := func() time.Duration {
					a, ok := m.GetByID(id)
					if !ok || a.ModelStates[model] == nil {
						t.Fatal("missing failure state")
					}
					return time.Until(a.ModelStates[model].NextRetryAfter)
				}
				d := delay()
				t.Logf("seed cooldown=%v", d)
				if d <= 0 || field.IsValid() && d != 10*time.Second {
					t.Fatal("unexpected cooldown")
				}
				check := func(want int32, err error) {
					t.Helper()
					t.Logf("dispatches=%d blocked=%t", e.calls.Load(), err != nil)
					if e.calls.Load() != want || err == nil {
						t.Errorf("expected rejection at %d dispatches", want)
					}
				}
				if kind == "reload-cooling" {
					if err := run(); err == nil || e.calls.Load() != 1 {
						t.Fatal("not cooling before reload")
					}
					load()
					check(1, run())
					return
				}
				// Advance the virtual clock without changing manager state.
				time.Sleep(d + time.Millisecond)
				if !stream {
					e.during = func() {
						if field.IsValid() {
							check(2, run())
						}
						load()
						check(2, run())
					}
					if err := run(); err != nil || e.calls.Load() < 2 {
						t.Fatalf("recovery: %v", err)
					}
					return
				}
				ctx, cancel := context.WithCancel(fresh())
				defer cancel()
				if kind == "cancel-overlap" {
					e.held = make(chan exec.StreamChunk, 1)
					defer close(e.held)
				}
				res, err := open(ctx)
				if err != nil || e.calls.Load() != 2 {
					t.Fatalf("stream: %v", err)
				}
				if c := <-res.Chunks; string(c.Payload) != comparisonDelta || c.Err != nil {
					t.Fatal("missing delta")
				}
				if e.held != nil {
					if field.IsValid() {
						check(2, drain(fresh()))
					}
					cancel()
					synctest.Wait()
					check(2, drain(fresh()))
					return
				}
				for c := range res.Chunks {
					if c.Err != nil {
						err = c.Err
					}
				}
				t.Logf("partial terminated=%t", IsContinuityTerminatedError(err))
				if !IsContinuityTerminatedError(err) {
					t.Error("missing continuity termination")
				}
				time.Sleep(time.Minute * 2)
				replay := drain(ctx)
				check(2, replay)
				if !IsContinuityTerminatedError(replay) {
					t.Error("same-session replay not terminated")
				}
			})
		})
	}
}
