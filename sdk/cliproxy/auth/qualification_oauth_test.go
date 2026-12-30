package auth

import (
	"context"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	exec "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

// List models an external credential snapshot, independent of runtime health.
type qualificationOAuthStore struct{ record *Auth }

func (s *qualificationOAuthStore) List(context.Context) ([]*Auth, error) {
	return []*Auth{s.record.Clone()}, nil
}
func (s *qualificationOAuthStore) Save(_ context.Context, a *Auth) (string, error) {
	s.record = &Auth{ID: a.ID, Provider: a.Provider, Status: StatusActive, Metadata: a.Clone().Metadata, Disabled: a.Disabled}
	a.CommitCodexRefresh()
	return a.ID, nil
}
func (*qualificationOAuthStore) Delete(context.Context, string) error { return nil }

type qualificationOAuthExecutor struct {
	*inFlightFailThenBlockExecutor
	prepare             func(*Auth) (*Auth, error)
	during              func()
	prepares, refreshes int
	dispatched          []*Auth
	status              int
}

func (e *qualificationOAuthExecutor) ShouldPrepareRequestAuth(*Auth) bool { return true }
func (e *qualificationOAuthExecutor) PrepareRequestAuth(_ context.Context, a *Auth) (*Auth, error) {
	e.prepares++
	if f := e.prepare; f != nil {
		e.prepare = nil
		return f(a)
	}
	return nil, nil
}
func (e *qualificationOAuthExecutor) Refresh(_ context.Context, a *Auth) (*Auth, error) {
	e.refreshes++
	a.Metadata["access_token"] = "synthetic-refresh"
	return a, nil
}
func (e *qualificationOAuthExecutor) Execute(ctx context.Context, a *Auth, _ exec.Request, _ exec.Options) (exec.Response, error) {
	e.dispatched = append(e.dispatched, a.Clone())
	exec.MarkUpstreamAttempt(ctx)
	if f := e.during; f != nil {
		e.during = nil
		f()
	}
	if e.status != 0 {
		return exec.Response{}, &Error{HTTPStatus: e.status, Message: "synthetic"}
	}
	return exec.Response{Payload: []byte(`{}`)}, nil
}

func TestQualificationOAuthProbe(t *testing.T) {
	for _, kind := range []string{"quota-during-preparation", "reload-cooling", "reload-owned", "stable", "prepare-error", "prepare-rotation", "replace", "disable", "reload-same", "reload-replaced", "refresh-in-flight", "unauthorized"} {
		t.Run(kind, func(t *testing.T) {
			ctx := t.Context()
			id := t.Name()
			const model = "gpt-qualification-oauth"
			store := &qualificationOAuthStore{&Auth{ID: id, Provider: "codex", Status: StatusActive, Metadata: map[string]any{"access_token": "synthetic-original", "refresh_token": "synthetic-seed", "email": "probe@example.invalid"}}}
			m := NewManager(store, nil, nil)
			m.SetConfig(&config.Config{SingleCodexTransientProbe: true})
			m.SetRetryConfig(3, time.Minute, 0)
			e := &qualificationOAuthExecutor{inFlightFailThenBlockExecutor: newInFlightFailThenBlockExecutor("codex"), status: 503}
			m.RegisterExecutor(e)
			publishProbeModel(t, store.record, model)
			load := func() {
				if err := m.Load(ctx); err != nil {
					t.Fatal(err)
				}
			}
			load()
			current := func() *Auth {
				a, ok := m.GetByID(id)
				if !ok || a.AuthKind() != AuthKindOAuth {
					t.Fatal("missing OAuth registration")
				}
				return a
			}
			run := func() error {
				_, err := m.Execute(WithRequestContinuitySession(ctx), []string{"codex"}, exec.Request{Model: model}, exec.Options{})
				return err
			}
			check := func(index int, want *Auth) {
				t.Helper()
				if len(e.dispatched) != index+1 {
					t.Fatalf("dispatches=%d want %d", len(e.dispatched), index+1)
				}
				a := e.dispatched[index]
				if a.ID != id || a.RegistrationEpoch != want.RegistrationEpoch || a.CredentialVersion != want.CredentialVersion || a.Metadata["access_token"] != want.Metadata["access_token"] {
					t.Fatal("wrong incarnation dispatched")
				}
			}
			original := current()
			if run() == nil {
				t.Fatal("initial 503 succeeded")
			}
			check(0, original)
			if s := existingModelState(current(), model); s == nil || s.transientProbeDelay != 10*time.Second || !s.NextRetryAfter.After(time.Now()) {
				t.Fatal("503 did not arm probe")
			}
			if run() == nil || len(e.dispatched) != 1 {
				t.Fatal("early replay")
			}
			if kind == "reload-cooling" {
				load()
				if current().RegistrationEpoch == original.RegistrationEpoch || current().CredentialVersion != original.CredentialVersion {
					t.Fatal("expected new registration of unchanged credential")
				}
				if err := run(); err == nil || len(e.dispatched) != 1 {
					t.Fatalf("same credential reload bypassed cooldown: dispatches=%d err=%v", len(e.dispatched), err)
				}
				return
			}
			// Advance only the cooldown deadlines; retain the manager's actual failure state.
			expire := func() {
				m.mu.Lock()
				a := m.auths[id]
				s := existingModelState(a, model)
				past := time.Now().Add(-time.Second)
				s.NextRetryAfter = past
				s.nonQuotaCooldownUntil = past
				s.nonCapacityCooldownUntil = past
				s.nonAuthNonQuotaCooldownUntil = past
				s.nonAuthNonCapacityCooldownUntil = past
				updateAggregatedAvailability(a, time.Now())
				m.mu.Unlock()
				m.RefreshSchedulerEntry(id)
			}
			expire()
			e.status = 0
			before := e.prepares
			update := func(a *Auth) {
				if _, err := m.Update(ctx, a); err != nil {
					t.Fatal(err)
				}
			}
			e.prepare = func(a *Auth) (*Auth, error) {
				if !existingModelState(current(), model).hasLiveProbeOwner() {
					t.Fatal("preparation without pending reservation")
				}
				switch kind {
				case "prepare-error":
					return nil, &Error{HTTPStatus: 503, Message: "synthetic preparation failure"}
				case "quota-during-preparation":
					m.mu.Lock()
					existingModelState(m.auths[id], model).Quota = QuotaState{Exceeded: true}
					m.mu.Unlock()
				case "prepare-rotation":
					a.Metadata["access_token"] = "synthetic-new"
					return a, nil
				case "replace":
					b := current()
					b.Metadata["access_token"] = "synthetic-new"
					update(b)
				case "disable":
					b := current()
					b.Disabled = true
					b.Status = StatusDisabled
					update(b)
				case "reload-same", "reload-replaced":
					if kind == "reload-replaced" {
						store.record.Metadata["access_token"] = "synthetic-new"
					}
					load()
					if current().RegistrationEpoch == original.RegistrationEpoch {
						t.Fatal("Load did not replace registration")
					}
				case "reload-owned":
					e.during = func() {
						load()
						if err := run(); err == nil || len(e.dispatched) != 2 {
							t.Fatalf("same credential reload admitted overlapping request: dispatches=%d err=%v", len(e.dispatched), err)
						}
					}
				case "refresh-in-flight":
					e.during = func() {
						if _, err := m.ForceRefreshAuth(ctx, id); err != nil {
							t.Fatal(err)
						}
					}
				case "unauthorized":
					e.status = 401
				}
				return nil, nil
			}
			probeCtx := WithRequestContinuitySession(ctx)
			attempt := func() error {
				_, err := m.Execute(probeCtx, []string{"codex"}, exec.Request{Model: model}, exec.Options{})
				return err
			}
			err := attempt()
			if e.prepares != before+1 {
				t.Fatalf("probe preparations=%d err=%v", e.prepares-before, err)
			}
			live := current()
			if existingModelState(live, model).hasLiveProbeOwner() {
				t.Fatal("probe owner leaked")
			}
			switch kind {
			case "stable", "reload-owned", "refresh-in-flight", "unauthorized":
				check(1, original)
				if kind == "unauthorized" {
					if err == nil {
						t.Fatal("401 accepted")
					}
					e.status = 0
					if attempt() == nil || len(e.dispatched) != 2 {
						t.Fatal("401 replayed in same continuity session")
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if kind == "refresh-in-flight" {
					if e.refreshes != 1 || live.CredentialVersion == original.CredentialVersion || live.Metadata["access_token"] != "synthetic-refresh" {
						t.Fatal("refresh not published")
					}
					if state := existingModelState(live, model); state == nil || state.transientProbeDelay != 10*time.Second {
						t.Error("stale success cleared pending probe")
					}
				}
			default:
				if err == nil || len(e.dispatched) != 1 {
					t.Fatalf("unsafe admission: err=%v total dispatches=%d", err, len(e.dispatched))
				}
				switch kind {
				case "quota-during-preparation":
					return
				case "prepare-error":
					// A pre-dispatch 503 must enforce the full ordinary cooldown.
					state := existingModelState(live, model)
					if state == nil || state.transientProbeDelay != 0 || time.Until(state.NextRetryAfter) < 59*time.Second {
						t.Fatal("preparation failure shortened ordinary cooldown")
					}
					if run() == nil || len(e.dispatched) != 1 {
						t.Fatal("replayed during preparation cooldown")
					}
					expire()
				case "disable":
					if !live.Disabled || run() == nil || len(e.dispatched) != 1 {
						t.Fatal("disabled credential usable")
					}
					live.Disabled = false
					live.Status = StatusActive
					update(live)
				case "replace", "prepare-rotation", "reload-replaced":
					if live.CredentialVersion == original.CredentialVersion || live.Metadata["access_token"] != "synthetic-new" {
						t.Fatal("rotation not published")
					}
				}
			}
			live = current()
			n := len(e.dispatched)
			if err := run(); err != nil {
				t.Fatalf("fresh request failed to recover: %v", err)
			}
			check(n, live)
			if state := existingModelState(current(), model); state != nil && (state.transientProbeDelay != 0 || state.hasLiveProbeOwner() || state.Unavailable) {
				t.Fatal("successful recovery left probe pending")
			}
		})
	}
}
