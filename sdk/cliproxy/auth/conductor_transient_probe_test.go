package auth

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"syscall"
	"testing"
	"time"

	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func TestSingleCodexTransientProbeAdmissionAndBackoff(t *testing.T) {
	m := NewManager(nil, nil, nil)
	m.SetConfig(&internalconfig.Config{SingleCodexTransientProbe: true})
	credential := &Auth{ID: "codex", Provider: "codex", Status: StatusActive}
	m.auths[credential.ID] = credential
	publishProbeModel(t, credential, "gpt-6.2")
	const model = "gpt-6.2"
	newRequest := func() (context.Context, *inFlightScope) {
		scope := m.beginInFlight("")
		t.Cleanup(scope.end)
		return contextWithInFlightScope(context.Background(), scope), scope
	}
	initial, _ := newRequest()
	staleSeq := m.NextExecutionSeq()
	report := func(ctx context.Context, status int, retryAfter *time.Duration) {
		result := Result{AuthID: credential.ID, Provider: "codex", Model: model, ExecutionSeq: m.NextExecutionSeq(), Success: status == http.StatusOK, RetryAfter: retryAfter}
		if !result.Success {
			result.Error = &Error{HTTPStatus: status, Message: http.StatusText(status)}
		}
		markProbeDispatch(ctx)
		m.MarkResult(ctx, result)
	}
	if err := m.claimTransientProbe(initial, credential, model, cliproxyexecutor.Options{}); err != nil {
		t.Fatal(err)
	}
	report(initial, http.StatusBadGateway, nil)
	state := existingModelState(credential, model)
	if state.transientProbeDelay != 10*time.Second {
		t.Fatalf("initial delay = %v", state.transientProbeDelay)
	}
	checkInitialBlocked, _ := newRequest()
	if err := m.claimTransientProbe(checkInitialBlocked, credential, model, cliproxyexecutor.Options{}); err == nil {
		t.Fatal("admitted a probe before the deadline")
	}

	expire := func() {
		state.NextRetryAfter = time.Now().Add(-time.Second)
		state.nonQuotaCooldownUntil = state.NextRetryAfter
		state.nonCapacityCooldownUntil = state.NextRetryAfter
		state.nonAuthNonQuotaCooldownUntil = state.NextRetryAfter
		state.nonAuthNonCapacityCooldownUntil = state.NextRetryAfter
	}
	expire()
	m.MarkResult(initial, Result{AuthID: credential.ID, Provider: "codex", Model: model, ExecutionSeq: staleSeq, Success: true})
	if state.transientProbeDelay != 10*time.Second {
		t.Fatal("success from before the cooldown cleared the pending probe")
	}

	request := pluginapi.SchedulerPickRequest{
		Providers:  []string{"codex"},
		Candidates: schedulerAuthCandidates([]*Auth{credential}),
	}
	m.presentTransientProbeCandidate(t.Context(), &request, []*Auth{credential}, model, cliproxyexecutor.Options{})
	if got := request.Candidates[0].Status; got != string(StatusActive) {
		t.Fatalf("plugin candidate status = %q", got)
	}
	admitted := make(chan context.Context, 16)
	var group sync.WaitGroup
	for i := range 16 {
		ctx, _ := newRequest()
		opts := cliproxyexecutor.Options{}
		if i%2 == 0 {
			opts.Metadata = map[string]any{cliproxyexecutor.PinnedAuthMetadataKey: credential.ID}
		}
		group.Go(func() {
			if err := m.claimTransientProbe(ctx, credential, model, opts); err == nil {
				admitted <- ctx
			}
		})
	}
	group.Wait()
	if len(admitted) != 1 {
		t.Fatalf("admitted %d probes, want 1", len(admitted))
	}
	winner := <-admitted
	report(winner, http.StatusServiceUnavailable, nil)
	if state.transientProbeDelay != 20*time.Second {
		t.Fatalf("second delay = %v", state.transientProbeDelay)
	}
	if err := m.claimTransientProbe(winner, credential, model, cliproxyexecutor.Options{}); err == nil {
		t.Fatal("retry admitted before the new backoff elapsed")
	}
	expire()
	if err := m.claimTransientProbe(winner, credential, model, cliproxyexecutor.Options{}); err == nil {
		t.Fatal("same request reclaimed a later probe")
	}
	for _, transportErr := range []error{io.EOF, syscall.ECONNRESET} {
		winner, _ = newRequest()
		if err := m.claimTransientProbe(winner, credential, model, cliproxyexecutor.Options{}); err != nil {
			t.Fatal(err)
		}
		m.MarkResult(winner, Result{
			AuthID: credential.ID, Provider: "codex", Model: model,
			ExecutionSeq: m.NextExecutionSeq(), Error: resultErrorFromError(transportErr),
		})
		if state.transientProbeDelay != 20*time.Second || state.transientProbeOwner != nil {
			t.Fatalf("transport failure %v changed the delay or retained ownership", transportErr)
		}
		if err := m.claimTransientProbe(winner, credential, model, cliproxyexecutor.Options{}); err == nil {
			t.Fatalf("replayed after %v", transportErr)
		}
	}
	inFlightScopeFromContext(winner).end()
	expire()
	cancelled, cancelledScope := newRequest()
	if err := m.claimTransientProbe(cancelled, credential, model, cliproxyexecutor.Options{}); err != nil {
		t.Fatal(err)
	}
	cancelledScope.end()
	replacement, _ := newRequest()
	if err := m.claimTransientProbe(replacement, credential, model, cliproxyexecutor.Options{}); err != nil {
		t.Fatalf("a finished request held the probe slot: %v", err)
	}
	report(replacement, http.StatusOK, nil)
	if state.transientProbeDelay != 0 || state.transientProbeOwner != nil {
		t.Fatal("successful probe did not clear the backoff")
	}
}

func TestSingleCodexTransientProbeKeepsProtectedErrors(t *testing.T) {
	for _, test := range []struct {
		name       string
		status     int
		retryAfter *time.Duration
		second     bool
	}{
		{name: "unauthorized", status: http.StatusUnauthorized},
		{name: "forbidden", status: http.StatusForbidden},
		{name: "quota", status: http.StatusTooManyRequests},
		{name: "retry-after", status: http.StatusServiceUnavailable, retryAfter: new(2 * time.Minute)},
		{name: "multiple credentials", status: http.StatusBadGateway, second: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			m := NewManager(nil, nil, nil)
			m.SetConfig(&internalconfig.Config{SingleCodexTransientProbe: true})
			credential := &Auth{ID: "codex", Provider: "codex", Status: StatusActive}
			m.auths[credential.ID] = credential
			publishProbeModel(t, credential, "gpt-6.2")
			if test.second {
				m.auths["other"] = &Auth{ID: "other", Provider: "codex", Status: StatusActive}
			}
			scope := m.beginInFlight("")
			defer scope.end()
			ctx := contextWithInFlightScope(context.Background(), scope)
			if err := m.claimTransientProbe(ctx, credential, "gpt-6.2", cliproxyexecutor.Options{}); err != nil {
				t.Fatal(err)
			}
			markProbeDispatch(ctx)
			m.MarkResult(ctx, Result{
				AuthID: credential.ID, Provider: "codex", Model: "gpt-6.2", ExecutionSeq: m.NextExecutionSeq(),
				Error: &Error{HTTPStatus: test.status, Message: http.StatusText(test.status)}, RetryAfter: test.retryAfter,
			})
			state := existingModelState(credential, "gpt-6.2")
			if state != nil && state.transientProbeDelay != 0 {
				t.Fatal("unexpected transient probe")
			}
			if test.retryAfter != nil && (state == nil || time.Until(state.NextRetryAfter) < *test.retryAfter-time.Second) {
				t.Fatal("reported Retry-After was shortened")
			}
		})
	}
}

func TestSingleCodexTransientProbeThroughPlugin(t *testing.T) {
	m := NewManager(nil, nil, nil)
	m.SetConfig(&internalconfig.Config{SingleCodexTransientProbe: true})
	m.SetRetryConfig(0, 0, 0)
	executor := &probeCountExecutor{inFlightFailThenBlockExecutor: newInFlightFailThenBlockExecutor("codex")}
	m.RegisterExecutor(executor)
	const authID = "single-probe-plugin-test"
	const model = "gpt-6.2"
	registerInFlightAuth(t, m, authID, "codex", model)
	registerInFlightAuth(t, m, t.Name()+"-other-model", "codex", "different-model")
	registerInFlightAuth(t, m, t.Name()+"-other-provider", "gemini", model)
	m.SetPluginScheduler(&fakePluginScheduler{
		pick: func(_ context.Context, req pluginapi.SchedulerPickRequest) (pluginapi.SchedulerPickResponse, bool, error) {
			if len(req.Candidates) == 1 && req.Candidates[0].Status == string(StatusActive) {
				return pluginapi.SchedulerPickResponse{Handled: true, AuthID: authID}, true, nil
			}
			return pluginapi.SchedulerPickResponse{Handled: true, Reject: true}, true, nil
		},
	})
	executor.releaseOnce.Do(func() { close(executor.release) })

	request := cliproxyexecutor.Request{Model: model, Payload: []byte(`{"input":"hi"}`)}
	run := func() error {
		_, err := m.Execute(context.Background(), []string{"codex"}, request, cliproxyexecutor.Options{})
		return err
	}
	if err := run(); err == nil {
		t.Fatal("expected the first call to fail upstream")
	}
	if err := run(); err == nil || executor.calls.Load() != 1 {
		t.Fatalf("admitted upstream call before probe deadline, calls = %d, err = %v", executor.calls.Load(), err)
	}
	m.mu.Lock()
	auth := m.auths[authID]
	state := existingModelState(auth, model)
	if state == nil || state.transientProbeDelay != transientProbeInitialDelay {
		m.mu.Unlock()
		t.Fatal("upstream failure did not arm a probe")
	}
	past := time.Now().Add(-time.Second)
	state.NextRetryAfter = past
	state.nonQuotaCooldownUntil = past
	state.nonCapacityCooldownUntil = past
	state.nonAuthNonQuotaCooldownUntil = past
	state.nonAuthNonCapacityCooldownUntil = past
	m.mu.Unlock()

	if _, err := m.ExecuteCount(context.Background(), []string{"codex"}, request, cliproxyexecutor.Options{}); err != nil {
		t.Fatalf("count after the cooldown did not reach the executor: %v", err)
	}
	if state.transientProbeDelay != transientProbeInitialDelay || state.transientProbeOwner != nil {
		t.Fatal("count modified the pending probe")
	}
	executor.countErr = errors.New("tokenizer failed")
	if _, err := m.ExecuteCount(context.Background(), []string{"codex"}, request, cliproxyexecutor.Options{}); !errors.Is(err, executor.countErr) {
		t.Fatalf("count returned %v, want the local tokenizer error", err)
	}
	if state.transientProbeDelay != transientProbeInitialDelay || state.transientProbeOwner != nil {
		t.Fatal("failed local count modified the pending probe")
	}

	if err := run(); err != nil || executor.calls.Load() != 2 {
		t.Fatalf("probe did not pass the plugin, calls = %d, err = %v", executor.calls.Load(), err)
	}
	if err := run(); err != nil || executor.calls.Load() != 3 {
		t.Fatalf("normal execution did not resume, calls = %d, err = %v", executor.calls.Load(), err)
	}
}

type probeCountExecutor struct {
	*inFlightFailThenBlockExecutor
	countErr error
}

func (e *probeCountExecutor) CountTokens(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, e.countErr
}

func TestSingleCodexTransientProbeHonorsCoolingReload(t *testing.T) {
	m := NewManager(nil, nil, nil)
	m.SetConfig(&internalconfig.Config{SingleCodexTransientProbe: true})
	const model = "gpt-6.2"
	owner := m.beginInFlight("")
	defer owner.end()
	credential := &Auth{ID: "codex", Provider: "codex", Status: StatusActive}
	state := ensureModelState(credential, model)
	state.LastError = &Error{HTTPStatus: 502}
	state.transientProbeDelay = transientProbeInitialDelay
	state.transientProbeOwner = owner
	state.NextRetryAfter = time.Now().Add(time.Second)
	state.Unavailable = true
	m.auths[credential.ID] = credential
	publishProbeModel(t, credential, "gpt-6.2")

	m.SetConfig(&internalconfig.Config{SingleCodexTransientProbe: true, DisableCooling: true})
	for range 2 {
		scope := m.beginInFlight("")
		defer scope.end()
		ctx := contextWithInFlightScope(context.Background(), scope)
		if err := m.claimTransientProbe(ctx, credential, model, cliproxyexecutor.Options{}); err != nil {
			t.Fatalf("probe gate still enabled after disabling cooling: %v", err)
		}
	}
}

func TestSingleCodexTransientProbeUsesRequestedModelFailure(t *testing.T) {
	m := NewManager(nil, nil, nil)
	m.SetConfig(&internalconfig.Config{SingleCodexTransientProbe: true})
	credential := &Auth{ID: "codex", Provider: "codex", Status: StatusActive}
	m.auths[credential.ID] = credential
	publishProbeModel(t, credential, "gpt-6.2")
	scope := m.beginInFlight("")
	defer scope.end()
	ctx := contextWithInFlightScope(context.Background(), scope)
	const model = "gpt-6.2"
	if err := m.claimTransientProbe(ctx, credential, model, cliproxyexecutor.Options{}); err != nil {
		t.Fatal(err)
	}
	markProbeDispatch(ctx)
	m.MarkResult(ctx, Result{
		AuthID: credential.ID, Provider: "codex", Model: model, ExecutionSeq: m.NextExecutionSeq(),
		Error: &Error{HTTPStatus: http.StatusBadGateway, Message: "Bad Gateway"},
	})
	m.MarkResult(ctx, Result{
		AuthID: credential.ID, Provider: "codex", Model: "other", ExecutionSeq: m.NextExecutionSeq(),
		Error: &Error{HTTPStatus: http.StatusNotFound, Message: "model not found"},
	})
	state := existingModelState(credential, model)
	if state.transientProbeDelay != transientProbeInitialDelay || statusCodeFromResult(credential.LastError) != http.StatusNotFound {
		t.Fatal("test setup did not leave the armed probe with an unrelated credential summary")
	}
	state.NextRetryAfter = time.Now().Add(-time.Second)
	candidates := []*Auth{credential}
	request := pluginapi.SchedulerPickRequest{Candidates: schedulerAuthCandidates(candidates)}
	m.presentTransientProbeCandidate(ctx, &request, candidates, model, cliproxyexecutor.Options{})
	if got := request.Candidates[0].Status; got != string(StatusActive) {
		t.Fatalf("armed candidate sent to plugin as %q", got)
	}
	request = pluginapi.SchedulerPickRequest{Candidates: schedulerAuthCandidates(candidates)}
	m.presentTransientProbeCandidate(ctx, &request, candidates, "other", cliproxyexecutor.Options{})
	if got := request.Candidates[0].Status; got != string(StatusError) {
		t.Fatalf("unrelated failed model sent to plugin as %q", got)
	}
}

func TestSingleCodexTransientProbeSurvivesCooldownRestore(t *testing.T) {
	m := NewManager(nil, nil, nil)
	m.SetConfig(&internalconfig.Config{SingleCodexTransientProbe: true, SaveCooldownStatus: true, AuthDir: t.TempDir()})
	const model = "gpt-6.2"
	credential := &Auth{ID: "codex", Provider: "codex", Status: StatusActive}
	m.auths[credential.ID] = credential
	publishProbeModel(t, credential, "gpt-6.2")
	scope := m.beginInFlight("")
	defer scope.end()
	ctx := contextWithInFlightScope(context.Background(), scope)
	if err := m.claimTransientProbe(ctx, credential, model, cliproxyexecutor.Options{}); err != nil {
		t.Fatal(err)
	}
	markProbeDispatch(ctx)
	m.MarkResult(ctx, Result{
		AuthID: credential.ID, Provider: "codex", Model: model, ExecutionSeq: m.NextExecutionSeq(),
		Error: &Error{HTTPStatus: http.StatusBadGateway, Message: "Bad Gateway"},
	})
	state := existingModelState(credential, model)
	// Model an already reserved probe while an unexpired store observation
	// is being reapplied to the same live model state.
	state.transientProbeOwner = scope
	records := m.cooldownStateRecordsForAuthLocked(credential, time.Now())
	if len(records) == 0 {
		t.Fatal("expected a stored cooldown observation")
	}
	m.cooldownStore = &mockCooldownStateStore{records: records}
	if err := m.RestoreCooldownStates(ctx); err != nil {
		t.Fatal(err)
	}
	state = existingModelState(m.auths[credential.ID], model)
	if state.transientProbeDelay != transientProbeInitialDelay || state.transientProbeOwner != scope {
		t.Fatal("restoring cooldowns discarded the live recovery probe")
	}
}

func TestTransientProbeCompactionKeepsParentAdmissionUntilAttemptEnds(t *testing.T) {
	m := NewManager(nil, nil, nil)
	m.SetConfig(&internalconfig.Config{SingleCodexTransientProbe: true})
	const model = "gpt-6.2"
	state := &ModelState{LastError: &Error{HTTPStatus: 502}, transientProbeDelay: transientProbeInitialDelay}
	credential := &Auth{ID: "codex", Provider: "codex", Status: StatusActive, ModelStates: map[string]*ModelState{model: state}}
	m.auths[credential.ID] = credential
	publishProbeModel(t, credential, "gpt-6.2")

	newRequest := func(parent context.Context) context.Context {
		scope := m.beginInFlight("")
		t.Cleanup(scope.end)
		return contextWithInFlightScope(parent, scope)
	}
	parent := newRequest(context.Background())
	child := newRequest(parent)
	contender := newRequest(context.Background())
	claim := func(ctx context.Context) error {
		return m.claimTransientProbe(ctx, credential, model, cliproxyexecutor.Options{})
	}
	if err := claim(parent); err != nil {
		t.Fatalf("parent could not claim probe: %v", err)
	}
	if err := claim(child); err == nil {
		t.Fatal("reused a spent admission")
	}
	result := Result{AuthID: credential.ID, Provider: "codex", Model: model, RouteModel: model, ExecutionSeq: m.NextExecutionSeq(), Error: &Error{HTTPStatus: http.StatusBadGateway}}
	m.recordAvailabilityNeutralResult(child, result)
	if state.transientProbeOwner != inFlightScopeFromContext(parent) {
		t.Fatal("nested attempt released the parent admission")
	}
	if err := claim(contender); err == nil {
		t.Fatal("unrelated request reused the parent's admission")
	}
	m.recordAvailabilityNeutralResult(parent, result)
	if state.transientProbeOwner != nil || state.transientProbeDelay != transientProbeInitialDelay {
		t.Fatal("availability-neutral failure retained ownership or changed the probe delay")
	}
	if err := claim(parent); err == nil {
		t.Fatal("reused a spent admission")
	}
}

func TestTransientProbeReleasesAttemptAfterCredentialRefresh(t *testing.T) {
	m := NewManager(nil, nil, nil)
	m.SetConfig(&internalconfig.Config{SingleCodexTransientProbe: true})
	const model = "gpt-6.2"
	deadline := time.Now().Add(-time.Second)
	previous := &Error{HTTPStatus: http.StatusServiceUnavailable}
	state := &ModelState{NextRetryAfter: deadline, LastError: previous, transientProbeDelay: transientProbeInitialDelay}
	credential := &Auth{ID: "codex", Provider: "codex", Status: StatusActive, CredentialVersion: 1, ModelStates: map[string]*ModelState{model: state}}
	m.auths[credential.ID] = credential
	publishProbeModel(t, credential, "gpt-6.2")

	scope := m.beginInFlight("")
	t.Cleanup(scope.end)
	ctx := contextWithInFlightScope(context.Background(), scope)
	if err := m.claimTransientProbe(ctx, credential, model, cliproxyexecutor.Options{}); err != nil {
		t.Fatalf("claim probe: %v", err)
	}

	result := Result{
		AuthID: credential.ID, Provider: "codex", Model: model, RouteModel: model,
		CredentialVersion: credential.CredentialVersion, ExecutionSeq: m.NextExecutionSeq(),
		Error: &Error{HTTPStatus: http.StatusBadGateway},
	}
	credential.CredentialVersion++
	m.MarkResult(ctx, result)

	if state.transientProbeOwner != nil {
		t.Fatal("stale result retained probe ownership")
	}
	if state.transientProbeDelay != transientProbeInitialDelay || !state.NextRetryAfter.Equal(deadline) || state.LastError != previous {
		t.Fatal("stale result changed availability state")
	}
	if err := m.claimTransientProbe(ctx, credential, model, cliproxyexecutor.Options{}); err == nil {
		t.Fatal("reused a spent admission")
	}
}

func TestTransientProbeSurvivesRegistryReconciliation(t *testing.T) {
	m := NewManager(nil, nil, nil)
	m.SetConfig(&internalconfig.Config{SingleCodexTransientProbe: true})
	credential := &Auth{ID: t.Name(), Provider: "codex", Status: StatusError}
	const model = "gpt-6.2"
	state := ensureModelState(credential, model)
	state.Status = StatusError
	state.Unavailable = true
	state.NextRetryAfter = time.Now().Add(-time.Second)
	state.LastError = &Error{HTTPStatus: 502}
	state.transientProbeDelay = transientProbeInitialDelay
	m.auths[credential.ID] = credential

	reg := registry.GetGlobalRegistry()
	reg.RegisterClient(credential.ID, credential.Provider, []*registry.ModelInfo{{ID: model}})
	t.Cleanup(func() { reg.UnregisterClient(credential.ID) })
	owner := m.beginInFlight("")
	defer owner.end()
	if err := m.claimTransientProbe(contextWithInFlightScope(t.Context(), owner), credential, model, cliproxyexecutor.Options{}); err != nil {
		t.Fatalf("claim expired probe: %v", err)
	}

	m.ReconcileRegistryModelStates(t.Context(), credential.ID)
	state = existingModelState(credential, model)
	if state == nil || state.transientProbeDelay != transientProbeInitialDelay || state.transientProbeOwner != owner {
		t.Fatal("registry reconciliation lost pending probe ownership or backoff")
	}
	competing := m.beginInFlight("")
	defer competing.end()
	if err := m.claimTransientProbe(contextWithInFlightScope(t.Context(), competing), credential, model, cliproxyexecutor.Options{}); err == nil {
		t.Fatal("registry reconciliation admitted a second probe")
	}
}

func TestTransientProbeReleasedWhenResultPolicyDropsFeedback(t *testing.T) {
	m := NewManager(nil, nil, nil)
	m.SetConfig(&internalconfig.Config{SingleCodexTransientProbe: true})
	credential := &Auth{ID: t.Name(), Provider: "codex", Status: StatusError}
	const model = "gpt-6.2"
	state := ensureModelState(credential, model)
	deadline := time.Now().Add(-time.Second)
	state.NextRetryAfter = deadline
	state.LastError = &Error{HTTPStatus: 502}
	state.transientProbeDelay = transientProbeInitialDelay
	m.auths[credential.ID] = credential
	publishProbeModel(t, credential, "gpt-6.2")

	scope := m.beginInFlight("")
	defer scope.end()
	ctx := contextWithInFlightScope(t.Context(), scope)
	if err := m.claimTransientProbe(ctx, credential, model, cliproxyexecutor.Options{}); err != nil {
		t.Fatal(err)
	}
	m.SetResultPolicy(ResultPolicyFunc(func(_ context.Context, result Result) Result {
		result.AuthID = ""
		return result
	}))
	markProbeDispatch(ctx)
	m.MarkResult(ctx, Result{
		AuthID: credential.ID, Provider: credential.Provider, RouteModel: model, Model: model,
		ExecutionSeq: m.NextExecutionSeq(), Error: &Error{HTTPStatus: http.StatusBadGateway},
	})

	if state.transientProbeOwner != nil || state.transientProbeDelay != transientProbeInitialDelay ||
		!state.NextRetryAfter.Equal(deadline) || credential.Failed != 0 {
		t.Fatal("dropped result retained probe ownership or changed cooldown and counters")
	}
	if err := m.claimTransientProbe(ctx, credential, model, cliproxyexecutor.Options{}); err == nil {
		t.Fatal("reused a spent admission")
	}
}

func publishProbeModel(t *testing.T, auth *Auth, model string) {
	reg := registry.GetGlobalRegistry()
	reg.RegisterClient(auth.ID, auth.Provider, []*registry.ModelInfo{{ID: model}})
	t.Cleanup(func() { reg.UnregisterClient(auth.ID) })
}

func TestTransientProbeScopeAndHealthyAlternative(t *testing.T) {
	m := NewManager(nil, nil, nil)
	m.SetConfig(&internalconfig.Config{SingleCodexTransientProbe: true})
	const model = "gpt-probe-scope"
	a, b := t.Name()+"-a", t.Name()+"-b"
	for _, provider := range []string{"codex", "gemini"} {
		m.RegisterExecutor(newInFlightFailThenBlockExecutor(provider))
	}
	registerInFlightAuth(t, m, a, "codex", model)
	registerInFlightAuth(t, m, b, "codex", model)
	registerInFlightAuth(t, m, t.Name()+"-c", "gemini", model)
	first, peer := m.auths[a], m.auths[b]
	first.Attributes = map[string]string{AttributeAuthKind: AuthKindOAuth, "priority": "100"}
	peer.Attributes = map[string]string{AttributeAuthKind: AuthKindAPIKey}
	pending := ensureModelState(first, model)
	pending.transientProbeDelay = transientProbeInitialDelay
	pending.LastError = &Error{HTTPStatus: 502}
	pending.NextRetryAfter = time.Now().Add(-time.Second)
	opts := cliproxyexecutor.Options{}
	ctx := t.Context()
	for _, providers := range [][]string{{"codex"}, {"codex", "gemini"}} {
		selected, _, _, err := m.pickNextMixedWithLazyDiscovery(ctx, providers, model, opts, nil)
		if err != nil || selected == nil || selected.ID == a {
			t.Fatalf("healthy alternative not selected for %v: %v", providers, err)
		}
	}
	peerState := ensureModelState(peer, model)
	peerState.Unavailable = true
	peerState.LastError = &Error{HTTPStatus: 503}
	peerState.NextRetryAfter = time.Now().Add(time.Hour)
	if m.singleCodexForRouteLocked(ctx, first, model, opts) {
		t.Fatal("cooling peer treated as disabled")
	}
	restricted := withCredentialPolicy(ctx, CredentialPolicyCodexAlphaSearchV1)
	if !m.singleCodexForRouteLocked(restricted, first, model, opts) || m.singleCodexForRouteLocked(restricted, peer, model, opts) {
		t.Fatal("credential policy not respected")
	}
	peerState.Status = StatusDisabled
	if !m.singleCodexForRouteLocked(ctx, first, model, opts) {
		t.Fatal("disabled model counted")
	}
	peer.Disabled = true
	peerState.Status = StatusActive
	if !m.singleCodexForRouteLocked(ctx, first, model, opts) {
		t.Fatal("disabled credential counted")
	}
	for _, bad := range []context.Context{withRouteProviders(ctx, []string{"gemini", "codex"}), withRequiredAuthKind(ctx, AuthKindAPIKey)} {
		scope := m.beginInFlight("")
		defer scope.end()
		if m.claimTransientProbe(contextWithInFlightScope(bad, scope), first, model, opts) == nil {
			t.Fatal("admitted mixed or unauthorized probe")
		}
	}
	pinned := cliproxyexecutor.Options{Metadata: map[string]any{cliproxyexecutor.PinnedAuthMetadataKey: b}}
	if _, _, _, err := m.pickNextMixedWithLazyDiscovery(ctx, []string{"codex"}, model, pinned, nil); err == nil {
		t.Fatal("bypassed disabled pin")
	}
}

type probeFailureExecutor struct {
	*inFlightFailThenBlockExecutor
	partial bool
}

func (e *probeFailureExecutor) ExecuteStream(ctx context.Context, _ *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
	e.calls.Add(1)
	cliproxyexecutor.MarkUpstreamAttempt(ctx)
	chunks := make(chan cliproxyexecutor.StreamChunk, 2)
	if e.partial {
		chunks <- cliproxyexecutor.StreamChunk{Payload: []byte("data: partial\n\n")}
	}
	chunks <- cliproxyexecutor.StreamChunk{Err: io.ErrUnexpectedEOF}
	close(chunks)
	return &cliproxyexecutor.StreamResult{Chunks: chunks}, nil
}
func TestTransientProbeNoReplay(t *testing.T) {
	for _, kind := range []string{"dispatched", "bootstrap", "partial", "canceled"} {
		t.Run(kind, func(t *testing.T) {
			m := NewManager(nil, nil, nil)
			m.SetConfig(&internalconfig.Config{SingleCodexTransientProbe: true})
			m.SetRetryConfig(3, time.Minute, 0)
			e := &probeFailureExecutor{newInFlightFailThenBlockExecutor("codex"), kind == "partial"}
			close(e.release)
			m.RegisterExecutor(e)
			req := cliproxyexecutor.Request{Model: "gpt-probe-replay"}
			registerInFlightAuth(t, m, t.Name(), "codex", req.Model)
			ctx, cancel := context.WithCancel(WithRequestContinuitySession(t.Context()))
			defer cancel()
			providers := []string{"codex"}
			opts := cliproxyexecutor.Options{}
			if kind == "canceled" {
				cancel()
				if _, err := m.Execute(ctx, providers, req, opts); err == nil || e.calls.Load() != 0 {
					t.Fatal("dispatched canceled work")
				}
				return
			}
			for range 2 {
				var err error
				if kind == "dispatched" {
					_, err = m.Execute(ctx, providers, req, opts)
				} else {
					var res *cliproxyexecutor.StreamResult
					res, err = m.ExecuteStream(ctx, providers, req, opts)
					if res != nil {
						for chunk := range res.Chunks {
							if chunk.Err != nil {
								err = chunk.Err
							}
						}
					}
				}
				if !IsContinuityTerminatedError(err) || e.calls.Load() != 1 {
					t.Fatalf("calls=%d, error=%v", e.calls.Load(), err)
				}
			}
		})
	}
}

func TestTransientProbeRevalidationAndDeadlines(t *testing.T) {
	m := NewManager(nil, nil, nil)
	m.SetConfig(&internalconfig.Config{SingleCodexTransientProbe: true})
	const model = "gpt-probe-fences"
	auth := &Auth{ID: t.Name(), Provider: "codex", Status: StatusActive, RegistrationEpoch: 2, CredentialVersion: 3}
	m.auths[auth.ID] = auth
	publishProbeModel(t, auth, model)
	state := ensureModelState(auth, model)
	state.UpdatedAt = time.Now().Add(-20 * time.Second)
	state.NextRetryAfter = time.Now().Add(-10 * time.Second)
	state.LastError = &Error{HTTPStatus: 503}
	state.transientProbeDelay = 10 * time.Second
	newCtx := func() context.Context {
		scope := m.beginInFlight("")
		t.Cleanup(scope.end)
		return contextWithInFlightScope(t.Context(), scope)
	}
	claim := func(ctx context.Context, a *Auth) error {
		return m.claimTransientProbe(ctx, a, model, cliproxyexecutor.Options{})
	}
	state.Quota.Exceeded = true
	if claim(newCtx(), auth) == nil {
		t.Fatal("indefinite quota bypassed")
	}
	state.Quota.NextRecoverAt = time.Now().Add(time.Hour)
	if claim(newCtx(), auth) == nil {
		t.Fatal("active quota bypassed")
	}
	state.Quota.NextRecoverAt = time.Now().Add(-time.Hour)
	owner := newCtx()
	if err := claim(owner, auth); err != nil {
		t.Fatalf("expired quota: %v", err)
	}
	peer := &Auth{ID: t.Name() + "-peer", Provider: "codex", Status: StatusActive}
	m.auths[peer.ID] = peer
	publishProbeModel(t, peer, model)
	state.UpdatedAt = time.Now().Add(-time.Minute - time.Second)
	if claim(newCtx(), auth) == nil {
		t.Fatal("bypassed active owner after ordinary cooldown")
	}
	inFlightScopeFromContext(owner).end()
	state.UpdatedAt = time.Now().Add(-20 * time.Second)
	if claim(newCtx(), auth) == nil {
		t.Fatal("shortened broad cooldown")
	}
	state.UpdatedAt = time.Now().Add(-time.Minute - time.Second)
	if err := claim(newCtx(), auth); err != nil || state.transientProbeDelay != 0 {
		t.Fatalf("ordinary eligibility did not resume: %v", err)
	}
	stale := auth.Clone()
	stale.RegistrationEpoch--
	if claim(newCtx(), stale) == nil {
		t.Fatal("accepted old registration")
	}
	stale = auth.Clone()
	stale.CredentialVersion--
	if claim(newCtx(), stale) == nil {
		t.Fatal("accepted stale version")
	}
	if claim(withRequiredAuthKind(newCtx(), AuthKindOAuth), auth) == nil {
		t.Fatal("accepted ineligible non-singleton")
	}
}

func TestTransientProbeNoDispatchNoShortening(t *testing.T) {
	m := NewManager(nil, nil, nil)
	m.SetConfig(&internalconfig.Config{SingleCodexTransientProbe: true})
	const model = "gpt-probe-prepare"
	auth := &Auth{ID: t.Name(), Provider: "codex", Status: StatusActive}
	m.auths[auth.ID] = auth
	publishProbeModel(t, auth, model)
	scope := m.beginInFlight("")
	defer scope.end()
	ctx := contextWithInFlightScope(t.Context(), scope)
	if err := m.claimTransientProbe(ctx, auth, model, cliproxyexecutor.Options{}); err != nil {
		t.Fatal(err)
	}
	m.MarkResult(ctx, Result{AuthID: auth.ID, Provider: "codex", Model: model, ExecutionSeq: m.NextExecutionSeq(), Error: &Error{HTTPStatus: 503}})
	if state := existingModelState(auth, model); state == nil || state.transientProbeDelay != 0 || time.Until(state.NextRetryAfter) < 59*time.Second {
		t.Fatal("pre-dispatch result shortened cooldown")
	}
}

func TestTransientProbeAffinity(t *testing.T) {
	for _, mode := range []string{SessionAffinityRebindOnQuota, SessionAffinityRebindOnNever} {
		t.Run(mode, func(t *testing.T) {
			m := NewManager(nil, nil, nil)
			m.SetConfig(&internalconfig.Config{SingleCodexTransientProbe: true})
			sel := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{Fallback: &RoundRobinSelector{}, TTL: time.Hour, RebindOn: mode})
			defer sel.Stop()
			m.SetSelector(sel)
			m.RegisterExecutor(schedulerTestExecutor{provider: "codex"})
			const model = "gpt-probe-affinity"
			a, b := t.Name()+"-a", t.Name()+"-b"
			registerInFlightAuth(t, m, a, "codex", model)
			opts := cliproxyexecutor.Options{Metadata: map[string]any{cliproxyexecutor.DerivedSessionIDMetadataKey: "stable-probe"}}
			pick := func() (*Auth, error) {
				auth, _, _, err := m.pickNextMixed(t.Context(), []string{"codex"}, model, opts, nil)
				return auth, err
			}
			if got, err := pick(); err != nil || got.ID != a {
				t.Fatal("initial binding failed")
			}
			registerInFlightAuth(t, m, b, "codex", model)
			state := ensureModelState(m.auths[a], model)
			state.transientProbeDelay = 10 * time.Second
			state.LastError = &Error{HTTPStatus: 502}
			state.UpdatedAt = time.Now().Add(-20 * time.Second)
			state.NextRetryAfter = time.Now().Add(-10 * time.Second)
			got, err := pick()
			if mode == SessionAffinityRebindOnNever {
				if err == nil {
					t.Fatal("strict affinity bypassed")
				}
			} else if err != nil || got.ID != b {
				t.Fatal("transient failover failed")
			}
			state.UpdatedAt = time.Now().Add(-2 * time.Minute)
			if got, err = pick(); err != nil || got.ID != a {
				t.Fatalf("lost original binding: %v", err)
			}
		})
	}
}

type probeQuotaExecutor struct{ *inFlightFailThenBlockExecutor }

func (e *probeQuotaExecutor) Execute(ctx context.Context, _ *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	e.calls.Add(1)
	cliproxyexecutor.MarkUpstreamAttempt(ctx)
	return cliproxyexecutor.Response{}, &retryAfterStatusError{status: 429, message: "quota", retryAfter: 2 * time.Minute}
}
func TestTransientProbeTerminalHint(t *testing.T) {
	m := NewManager(nil, nil, nil)
	m.SetConfig(&internalconfig.Config{SingleCodexTransientProbe: true})
	m.SetRetryConfig(3, time.Minute, 0)
	e := &probeQuotaExecutor{newInFlightFailThenBlockExecutor("codex")}
	m.RegisterExecutor(e)
	req := cliproxyexecutor.Request{Model: "gpt-probe-quota"}
	registerInFlightAuth(t, m, t.Name(), "codex", req.Model)
	_, err := m.Execute(t.Context(), []string{"codex"}, req, cliproxyexecutor.Options{})
	var hint *poolCooldownTerminalError
	if !errors.As(err, &hint) || time.Until(hint.deadline) < 119*time.Second || e.calls.Load() != 1 {
		t.Fatalf("terminal hint missing or shortened: %v", err)
	}
}

func TestTransientProbeRestoredQuotaSupersedesCooldown(t *testing.T) {
	m := NewManager(nil, nil, nil)
	m.SetConfig(&internalconfig.Config{SingleCodexTransientProbe: true})
	const model = "gpt-probe-restore"
	auth := &Auth{ID: t.Name(), Provider: "codex", Status: StatusActive}
	m.auths[auth.ID] = auth
	publishProbeModel(t, auth, model)
	state := ensureModelState(auth, model)
	owner := m.beginInFlight("")
	defer owner.end()
	now := time.Now()
	state.UpdatedAt = now.Add(-time.Hour)
	state.LastError = &Error{HTTPStatus: 503}
	state.transientProbeDelay = 10 * time.Second
	state.transientProbeOwner = owner
	deadline := now.Add(time.Hour)
	mergeModelState(state, &ModelState{UpdatedAt: now, LastError: &Error{HTTPStatus: 429}, Unavailable: true, NextRetryAfter: deadline, Quota: QuotaState{Exceeded: true, NextRecoverAt: deadline}})
	claim := func() error {
		scope := m.beginInFlight("")
		defer scope.end()
		return m.claimTransientProbe(contextWithInFlightScope(t.Context(), scope), auth, model, cliproxyexecutor.Options{})
	}
	if claim() == nil {
		t.Fatal("ignored restored quota")
	}
	state.NextRetryAfter = now.Add(-time.Second)
	state.Quota.NextRecoverAt = state.NextRetryAfter
	if claim() == nil {
		t.Fatal("ignored outstanding owner")
	}
	owner.end()
	if err := claim(); err != nil || state.transientProbeDelay != 0 {
		t.Fatalf("expired restored quota stranded singleton: %v", err)
	}
}

func TestTransientProbePreparedIncarnation(t *testing.T) {
	m := NewManager(nil, nil, nil)
	m.SetConfig(&internalconfig.Config{SingleCodexTransientProbe: true})
	const model = "gpt-probe-incarnation"
	auth := &Auth{ID: t.Name(), Provider: "codex", Status: StatusActive, RegistrationEpoch: 7, CredentialVersion: 2}
	m.auths[auth.ID] = auth
	publishProbeModel(t, auth, model)
	scope := m.beginInFlight("")
	defer scope.end()
	ctx := contextWithInFlightScope(t.Context(), scope)
	opts := cliproxyexecutor.Options{}
	if err := m.claimTransientProbe(ctx, auth, model, opts); err != nil {
		t.Fatal(err)
	}
	prepared := auth.Clone()
	if err := m.validateProbeDispatch(ctx, prepared, model, opts); err != nil {
		t.Fatal(err)
	}
	prepared.CredentialVersion++
	if m.validateProbeDispatch(ctx, prepared, model, opts) == nil {
		t.Fatal("accepted replacement from preparer")
	}
	prepared = auth.Clone()
	auth.RegistrationEpoch++
	if m.validateProbeDispatch(ctx, prepared, model, opts) == nil {
		t.Fatal("accepted re-registration during preparation")
	}
}
