package auth

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	exec "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

type tenantQualificationExecutor struct {
	schedulerTestExecutor
	calls       []string
	duringProbe func()
}

func (e *tenantQualificationExecutor) Execute(ctx context.Context, a *Auth, _ exec.Request, _ exec.Options) (exec.Response, error) {
	exec.MarkUpstreamAttempt(ctx)
	e.calls = append(e.calls, a.ID)
	if f := e.duringProbe; f != nil {
		e.duringProbe = nil
		f()
	}
	return exec.Response{Payload: []byte(`{"status":"ok"}`)}, nil
}

func TestQualificationTenantPlugin(t *testing.T) {
	const model = "gpt-qualification-tenant"
	for _, mode := range []string{"direct", "quota", "never"} {
		t.Run(mode, func(t *testing.T) {
			affinity := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{Fallback: &FillFirstSelector{}, TTL: time.Hour, RebindOn: mode})
			t.Cleanup(affinity.Stop)
			m := NewManager(nil, affinity, nil)
			m.SetConfig(&internalconfig.Config{SingleCodexTransientProbe: true, TransientErrorCooldownSeconds: 120})
			m.SetRetryConfig(0, 0, 0)
			e := &tenantQualificationExecutor{schedulerTestExecutor: schedulerTestExecutor{provider: "codex"}}
			m.RegisterExecutor(e)
			a, b := t.Name()+"-a", t.Name()+"-b"
			for id, kind := range map[string]string{a: AuthKindOAuth, b: AuthKindAPIKey} {
				auth := &Auth{ID: id, Provider: "codex", Status: StatusActive, Attributes: map[string]string{AttributeAuthKind: kind}}
				if id == a {
					auth.Attributes["priority"] = "100"
				}
				if _, err := m.Register(t.Context(), auth); err != nil {
					t.Fatal(err)
				}
				publishProbeModel(t, auth, model)
			}
			// A handled pick exercises direct plugin routing; a decline reaches the host affinity selector.
			plugin := &fakePluginScheduler{acrossPriorities: true, pick: func(_ context.Context, r pluginapi.SchedulerPickRequest) (pluginapi.SchedulerPickResponse, bool, error) {
				if mode == "direct" && len(r.Candidates) == 1 {
					return pluginapi.SchedulerPickResponse{Handled: true, AuthID: r.Candidates[0].ID}, true, nil
				}
				return pluginapi.SchedulerPickResponse{}, false, nil
			}}
			m.SetPluginScheduler(plugin)
			opts := func(caller string) exec.Options {
				return exec.Options{Headers: http.Header{"X-Session-Id": {"shared-session"}}, Metadata: map[string]any{exec.CallerScopeMetadataKey: caller}}
			}
			run := func(ctx context.Context, o exec.Options, visible, dispatch string) error {
				t.Helper()
				before, picks := len(e.calls), len(plugin.requests)
				_, err := m.Execute(ctx, []string{"codex"}, exec.Request{Model: model, Payload: []byte(`{"input":"synthetic"}`)}, o)
				var ids []string
				for _, r := range plugin.requests[picks:] {
					for _, c := range r.Candidates {
						ids = append(ids, c.ID)
						if c.Status != string(StatusActive) {
							t.Errorf("plugin status %q for %s", c.Status, c.ID)
						}
					}
				}
				want := func(id string) []string {
					if id == "" {
						return nil
					}
					return []string{id}
				}
				if !slices.Equal(ids, want(visible)) || !slices.Equal(e.calls[before:], want(dispatch)) || (err == nil) != (dispatch != "") {
					t.Errorf("plugin=%v dispatch=%v err=%v; want plugin=%q dispatch=%q", ids, e.calls[before:], err, visible, dispatch)
				}
				return err
			}
			ctx := t.Context()
			narrow := withCredentialPolicy(ctx, CredentialPolicyCodexAlphaSearchV1)
			if mode != "direct" {
				run(narrow, opts("one"), a, a)
				if id, ok := affinity.peekRequestBinding([]string{"codex"}, model, opts("one")); !ok || id != a {
					t.Fatalf("initial binding=%q, want %q", id, a)
				}
			}
			// Due for a singleton probe, still inside the longer ordinary cooldown.
			m.mu.Lock()
			first := m.auths[a]
			first.Status = StatusError
			state := ensureModelState(first, model)
			state.Status = StatusError
			state.LastError = &Error{HTTPStatus: 502}
			state.UpdatedAt = time.Now().Add(-20 * time.Second)
			state.NextRetryAfter = state.UpdatedAt.Add(transientProbeInitialDelay)
			state.transientProbeDelay = transientProbeInitialDelay
			m.mu.Unlock()
			denied := opts("denied")
			denied.Metadata[exec.PinnedAuthMetadataKey] = b
			run(narrow, denied, "", "")
			run(withRequiredAuthKind(ctx, AuthKindAPIKey), opts("key-only"), b, b)
			run(ctx, opts("two"), b, b)
			if mode != "direct" {
				// Neither mode may fail over outside the caller's authorized pool.
				blocked := opts("one")
				blocked.Metadata[exec.PinnedAuthMetadataKey] = b
				run(narrow, blocked, "", "")
				if mode == "quota" {
					// Transient failures require one-request failover without rebinding.
					run(ctx, opts("one"), b, b)
				} else {
					err := run(ctx, opts("one"), b, "")
					var ae *Error
					if !errors.As(err, &ae) || ae.Code != "session_auth_retry" || ae.HTTPStatus != 503 {
						t.Errorf("bound transient failure=%v, want 503 session_auth_retry", err)
					}
				}
				for caller, want := range map[string]string{"one": a, "two": b} {
					if id, ok := affinity.peekRequestBinding([]string{"codex"}, model, opts(caller)); !ok || id != want {
						t.Errorf("%s binding=%q, want %q", caller, id, want)
					}
				}
				return
			}
			// Re-enter synchronously while the first executor holds the reservation.
			e.duringProbe = func() {
				run(narrow, opts("overlap"), "", "")
				run(ctx, opts("broad"), b, b)
			}
			before, picks := len(e.calls), len(plugin.requests)
			_, err := m.Execute(narrow, []string{"codex"}, exec.Request{Model: model, Payload: []byte(`{"input":"synthetic"}`)}, opts("one"))
			if err != nil || !slices.Equal(e.calls[before:], []string{a, b}) || len(plugin.requests) != picks+2 {
				t.Fatalf("overlapping dispatch=%v picks=%d err=%v", e.calls[before:], len(plugin.requests)-picks, err)
			}
			if c := plugin.requests[picks].Candidates; len(c) != 1 || c[0].ID != a || c[0].Status != string(StatusActive) {
				t.Error("singleton probe not presented as the sole active candidate")
			}
		})
	}
}
