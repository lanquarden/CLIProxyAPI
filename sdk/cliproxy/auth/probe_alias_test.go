package auth

import (
	"bytes"
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	exec "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

type probeAliasScheduler func(pluginapi.SchedulerPickRequest) string

func (pick probeAliasScheduler) PickAuth(_ context.Context, req pluginapi.SchedulerPickRequest) (pluginapi.SchedulerPickResponse, bool, error) {
	return pluginapi.SchedulerPickResponse{Handled: true, AuthID: pick(req)}, true, nil
}

func TestTransientProbeAliasIsolation(t *testing.T) {
	const source, first, second = "probe-source", "probe-first", "probe-second"
	oauth, key := t.Name()+"-oauth", t.Name()+"-key"
	m := NewManager(nil, nil, nil)
	m.SetConfig(&config.Config{SingleCodexTransientProbe: true, TransientErrorCooldownSeconds: 120})
	m.SetRetryConfig(0, 0, 0)
	m.SetOAuthModelAlias(map[string][]config.OAuthModelAlias{
		"codex": {
			{Name: source, Alias: first, Fork: true},
			{Name: source, Alias: second, Fork: true},
		},
	})
	reg := registry.GetGlobalRegistry()
	for id, kind := range map[string]string{oauth: AuthKindOAuth, key: AuthKindAPIKey} {
		a := &Auth{ID: id, Provider: "codex", Status: StatusActive, Attributes: map[string]string{AttributeAuthKind: kind}}
		if _, err := m.Register(t.Context(), a); err != nil {
			t.Fatal(err)
		}
		reg.RegisterClient(id, "codex", []*registry.ModelInfo{{ID: source}, {ID: first}, {ID: second}})
		t.Cleanup(func() { reg.UnregisterClient(id) })
	}
	var attempts, peers atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	execute := func(ctx context.Context, a *Auth, r exec.Request, o exec.Options) (exec.Response, error) {
		exec.MarkUpstreamAttempt(ctx)
		if a.ID == key {
			peers.Add(1)
			if o.Metadata[exec.CallerScopeMetadataKey] != "broad" {
				t.Error("restricted caller reached API key")
			}
		} else {
			if a.ID != oauth || r.Model != source {
				t.Errorf("dispatch = %s/%s", a.ID, r.Model)
			}
			switch attempts.Add(1) {
			case 1:
				return exec.Response{}, &Error{HTTPStatus: 502, Message: "bad gateway"}
			case 2:
				close(entered)
				<-release
			}
		}
		return exec.Response{Payload: []byte(`{"ok":true}`)}, nil
	}
	m.RegisterExecutor(&customStreamMockExecutor{
		identifier:              "codex",
		mockCustomErrorExecutor: mockCustomErrorExecutor{executeFn: execute},
	})

	ctx := t.Context()
	narrow := withCredentialPolicy(ctx, CredentialPolicyCodexAlphaSearchV1)
	run := func(c context.Context, caller, model, pin string) error {
		meta := map[string]any{exec.CallerScopeMetadataKey: caller}
		if pin != "" {
			meta[exec.PinnedAuthMetadataKey] = pin
		}
		_, err := m.Execute(c, []string{"codex"}, exec.Request{Model: model}, exec.Options{Metadata: meta})
		return err
	}
	if err := run(narrow, "one", first, ""); err == nil || attempts.Load() != 1 {
		t.Fatalf("initial failure: %v", err)
	}
	m.mu.Lock()
	state := existingModelState(m.auths[oauth], source)
	if state == nil || state.transientProbeDelay != transientProbeInitialDelay {
		m.mu.Unlock()
		t.Fatal("alias failure did not arm source probe")
	}
	past := time.Now().Add(-time.Second)
	state.NextRetryAfter = past
	state.nonQuotaCooldownUntil = past
	state.nonCapacityCooldownUntil = past
	state.nonAuthNonQuotaCooldownUntil = past
	state.nonAuthNonCapacityCooldownUntil = past
	m.mu.Unlock()

	// Ask for the excluded credential. Only the eligible candidate can win fallback.
	var picks atomic.Int32
	m.SetPluginScheduler(probeAliasScheduler(func(r pluginapi.SchedulerPickRequest) string {
		if len(r.Candidates) != 1 || r.Candidates[0].Status != string(StatusActive) {
			t.Errorf("expected one active candidate for %s", r.Model)
			return ""
		}
		if picks.Add(1) == 1 {
			if r.Candidates[0].ID != oauth {
				t.Error("plugin saw forbidden key")
			}
			return key
		}
		if r.Candidates[0].ID != key {
			t.Error("plugin saw reserved credential")
		}
		return oauth
	}))
	done := make(chan error, 1)
	go func() { done <- run(narrow, "one", second, "") }()
	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("alias probe did not dispatch: %v", err)
	}
	snapshot, _ := m.GetByID(oauth)
	held := existingModelState(snapshot, source)
	if !held.hasLiveProbeOwner() {
		t.Error("missing source reservation")
	} else {
		before, err := json.Marshal(held)
		held.clearTransientProbe()
		after, errAfter := json.Marshal(held)
		if err != nil || errAfter != nil || !bytes.Equal(before, after) {
			t.Errorf("runtime reservation changed serialized state: %v, %v", err, errAfter)
		}
	}
	var wg sync.WaitGroup
	for _, route := range []string{first, second, source} {
		wg.Go(func() {
			if run(narrow, "two", route, "") == nil {
				t.Errorf("overlapping restricted %s succeeded", route)
			}
		})
		wg.Go(func() {
			if run(ctx, "pinned", route, oauth) == nil {
				t.Errorf("overlapping pinned %s succeeded", route)
			}
		})
		wg.Go(func() {
			if err := run(ctx, "broad", route, ""); err != nil {
				t.Errorf("broad %s: %v", route, err)
			}
		})
	}
	wg.Wait()
	unblock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if attempts.Load() != 2 || peers.Load() != 3 || picks.Load() != 4 {
		t.Fatalf("oauth=%d key=%d picks=%d, want 2/3/4", attempts.Load(), peers.Load(), picks.Load())
	}
	recovered, _ := m.GetByID(oauth)
	if s := existingModelState(recovered, source); s != nil && (s.transientProbeDelay != 0 || s.transientProbeOwner != nil) {
		t.Error("alias success retained source probe")
	}
}
