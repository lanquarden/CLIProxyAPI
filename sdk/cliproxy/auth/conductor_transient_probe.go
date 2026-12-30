package auth

import (
	"context"
	"net/http"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

const (
	transientProbeInitialDelay = 10 * time.Second
	transientProbeMaxDelay     = 60 * time.Second
)

func (m *Manager) singleCodexTransientProbeEnabled() bool {
	cfg := m.runtimeConfigSnapshot()
	return cfg != nil && cfg.SingleCodexTransientProbe && !cfg.Home.Enabled && cfg.TransientErrorCooldownSeconds >= 0
}

// Count the authorized route pool before availability, priority or attempted-ID
// filtering. A cooling peer is still a peer. Missing catalogs are not evidence
// that an otherwise authorized credential cannot serve the model.
func (m *Manager) singleCodexForRouteLocked(ctx context.Context, selected *Auth, model string, opts cliproxyexecutor.Options) bool {
	if isAuthDisabled(selected) || selected.Provider != "codex" || canonicalModelKey(model) == "" {
		return false
	}
	reg := registry.GetGlobalRegistry()
	eligibility := authSelectionEligibilityForRequest(ctx, opts)
	pin := pinnedAuthIDFromMetadata(opts.Metadata)
	found := false
	for _, candidate := range m.auths {
		if isAuthDisabled(candidate) || canonicalSchedulingProvider(executorKeyFromAuth(candidate)) != "codex" || (pin != "" && pin != candidate.ID) || !eligibility.allows(candidate, model) {
			continue
		}
		epoch := reg.ClientRegistrationEpoch(candidate.ID)
		if !m.authSupportsRouteModel(reg, candidate, model) {
			if len(reg.GetModelsForClient(candidate.ID)) == 0 || epoch != reg.ClientRegistrationEpoch(candidate.ID) {
				return false
			}
			continue
		}
		key := m.selectionModelForAuth(candidate, model)
		if key == "" || epoch != reg.ClientRegistrationEpoch(candidate.ID) {
			return false
		}
		if state := existingModelState(candidate, key); state != nil && state.Status == StatusDisabled {
			continue
		}
		if candidate.ID != selected.ID || found {
			return false
		}
		found = true
	}
	return found
}

// A preparation or interception error also has an execution sequence, but
// only an actual executor invocation is evidence about upstream health.
func markProbeDispatch(ctx context.Context) {
	if scope := inFlightScopeFromContext(ctx); scope != nil && scope.singleAttempt.Load() {
		scope.dispatched.Store(true)
	}
}

func (state *ModelState) hasLiveProbeOwner() bool {
	return state != nil && state.transientProbeOwner != nil && !state.transientProbeOwner.ended.Load()
}

// Preparation may return a replacement credential. A reservation belongs to
// the incarnation selected, never to its replacement under the same ID.
func (m *Manager) validateProbeDispatch(ctx context.Context, auth *Auth, route string, opts cliproxyexecutor.Options) error {
	scope := inFlightScopeFromContext(ctx)
	if scope == nil || !scope.singleAttempt.Load() {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	live := m.auths[scope.probeID]
	unavailable := &Error{Code: "auth_unavailable", Message: "Codex admission changed during preparation", HTTPStatus: http.StatusServiceUnavailable}
	if isAuthDisabled(auth) || isAuthDisabled(live) || auth.ID != scope.probeID ||
		auth.RegistrationEpoch != scope.probeEpoch || auth.CredentialVersion != scope.probeVersion ||
		live.RegistrationEpoch != scope.probeEpoch || live.CredentialVersion != scope.probeVersion ||
		!m.singleCodexForRouteLocked(ctx, live, route, opts) {
		return unavailable
	}
	key := m.selectionModelForAuth(live, route)
	state := existingModelState(live, key)
	if blocked, _, _ := isAuthBlockedForModelForRequest(ctx, live, key, time.Now(), opts.Headers); blocked {
		return unavailable
	}
	if scope.probeReserved {
		if state == nil || state.transientProbeDelay == 0 || state.transientProbeOwner != scope || !state.probeDue(time.Now()) {
			return unavailable
		}
	} else if state != nil && (state.transientProbeDelay > 0 || state.hasLiveProbeOwner()) {
		return unavailable
	}
	return nil
}

// Outside the singleton route, observe the original transient cooldown. Never
// retire an owned probe just because this longer deadline has elapsed.
func (m *Manager) broadProbeBlocked(state *ModelState, now time.Time) bool {
	if state.hasLiveProbeOwner() {
		return true
	}
	cfg := m.runtimeConfigSnapshot()
	return cfg == nil || state.UpdatedAt.IsZero() || transientRetryDeadline(state.UpdatedAt, nil, false, cfg.TransientErrorCooldownSeconds).After(now)
}

func (m *Manager) excludeBroadProbeLocked(ctx context.Context, providers []string, auth *Auth, model string, opts cliproxyexecutor.Options, now time.Time) bool {
	if auth.Provider != "codex" || !m.singleCodexTransientProbeEnabled() || m.cooldownDisabledForAuth(auth) || isCountTokensOperationMetadata(opts.Metadata) {
		return false
	}
	state := existingModelState(auth, m.selectionModelForAuth(auth, model))
	return state.hasLiveProbeOwner() || state != nil && state.transientProbeDelay > 0 && m.broadProbeBlocked(state, now) && (len(providers) != 1 || !m.singleCodexForRouteLocked(ctx, auth, model, opts))
}

func probeSingleAttempt(ctx context.Context) bool {
	scope := inFlightScopeFromContext(ctx)
	return scope != nil && scope.singleAttempt.Load()
}

func (p CredentialResultPolicy) qualifiesForTransientProbe(result Result) bool {
	return p.TransientProbe.InferenceAttempt && !result.Success &&
		!result.CredentialScope && !result.OperatorVerify && !isCountTokensResult(result) &&
		result.RetryAfter == nil && !p.TransientProbe.HasRetryAfterHeader &&
		isTransientCooldownStatus(statusCodeFromResult(result.Error)) &&
		!isForceCooldownError(result.Error) && !isQuotaCooldownResultError(result.Error) &&
		!isModelSupportResultError(result.Error) && !isCloudflareChallengeResultError(result.Error)
}

// A stream can report its final error before its executor stops. Result
// bookkeeping may reset availability, but only teardown ends a stream lease.
func (s *ModelState) releaseProbeOwner() {
	if owner := s.transientProbeOwner; owner != nil && owner.streamExecution && !owner.ended.Load() {
		return
	}
	s.transientProbeOwner = nil
}

func (s *ModelState) scheduleTransientProbe(now time.Time) time.Time {
	s.transientProbeDelay = min(transientProbeMaxDelay, max(transientProbeInitialDelay, 2*s.transientProbeDelay))
	s.releaseProbeOwner()
	return now.Add(s.transientProbeDelay)
}

func (s *ModelState) clearTransientProbe() {
	s.transientProbeDelay = 0
	s.releaseProbeOwner()
}

// presentTransientProbeCandidate changes only the status reported to the plugin.
// These candidates already passed the normal host eligibility and availability checks.
func (m *Manager) presentTransientProbeCandidate(ctx context.Context, req *pluginapi.SchedulerPickRequest, candidates []*Auth, model string, opts cliproxyexecutor.Options) {
	if !m.singleCodexTransientProbeEnabled() || len(candidates) != 1 || len(req.Candidates) != 1 {
		return
	}
	auth := candidates[0]
	if auth == nil || auth.Provider != "codex" || auth.Status != StatusError {
		return
	}
	state := existingModelState(auth, m.selectionModelForAuth(auth, model))
	if state == nil || state.transientProbeDelay == 0 || state.NextRetryAfter.After(time.Now()) ||
		!isTransientCooldownStatus(statusCodeFromResult(state.LastError)) {
		return
	}
	m.mu.RLock()
	single := m.singleCodexForRouteLocked(ctx, m.auths[auth.ID], model, opts)
	m.mu.RUnlock()
	if single {
		req.Candidates[0].Status = string(StatusActive)
	}
}

// Recheck at dispatch: credential preparation may race with quota feedback.
func (s *ModelState) probeDue(now time.Time) bool {
	return !s.NextRetryAfter.After(now) && isTransientCooldownStatus(statusCodeFromResult(s.LastError)) &&
		(!s.Quota.Exceeded || (!s.Quota.NextRecoverAt.IsZero() && !s.Quota.NextRecoverAt.After(now)))
}

// claimTransientProbe serializes recovery admissions after normal selection,
// including races where several requests were selected from the same snapshot.
func (m *Manager) claimTransientProbe(ctx context.Context, selected *Auth, model string, opts cliproxyexecutor.Options) error {
	if selected == nil || isCountTokensOperationMetadata(opts.Metadata) || !m.singleCodexTransientProbeEnabled() {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	auth := m.auths[selected.ID]
	unavailable := &Error{Code: "auth_unavailable", Message: "Codex recovery probe unavailable", HTTPStatus: http.StatusServiceUnavailable}
	if isAuthDisabled(auth) || ctx == nil || ctx.Err() != nil {
		return unavailable
	}
	pin := pinnedAuthIDFromMetadata(opts.Metadata)
	if selected.RegistrationEpoch != auth.RegistrationEpoch || selected.CredentialVersion != auth.CredentialVersion ||
		auth.Provider != "codex" || canonicalSchedulingProvider(executorKeyFromAuth(auth)) != "codex" || (pin != "" && auth.ID != pin) ||
		!authSelectionEligibilityForRequest(ctx, opts).allows(auth, model) || !m.authSupportsRouteModel(registry.GetGlobalRegistry(), auth, model) {
		return unavailable
	}
	if m.cooldownDisabledForAuth(auth) {
		return nil
	}
	key := m.selectionModelForAuth(auth, model)
	state := existingModelState(auth, key)
	if state.hasLiveProbeOwner() {
		return unavailable
	}
	pending := state != nil && state.transientProbeDelay > 0
	now := time.Now()
	if blocked, _, _ := isAuthBlockedForModelForRequest(ctx, auth, key, now, opts.Headers); blocked {
		return unavailable
	}
	if pending && !state.probeDue(now) {
		return unavailable
	}
	scope := inFlightScopeFromContext(ctx)
	if len(routeProvidersFromContext(ctx)) > 1 || !m.singleCodexForRouteLocked(ctx, auth, model, opts) {
		if pending {
			if m.broadProbeBlocked(state, now) {
				return unavailable
			}
			state.clearTransientProbe()
		}
		return nil
	}
	if session := continuitySessionFromContext(ctx); session != nil && (session.priorAttemptSeen || session.codexAttemptsUsed != 0 || session.terminated) {
		return unavailable
	}
	if scope == nil || scope.ended.Load() || scope.parent != nil || scope.priorPick.Load() || !scope.singleAttempt.CompareAndSwap(false, true) {
		return unavailable
	}
	scope.probeID, scope.probeEpoch, scope.probeVersion = auth.ID, auth.RegistrationEpoch, auth.CredentialVersion
	if pending {
		scope.probeReserved = true
		state.transientProbeOwner = scope
	}
	return nil
}

// releaseTransientProbeForResultLocked releases a completed attempt without
// changing availability state when its result cannot update the credential.
func (m *Manager) releaseTransientProbeForResultLocked(ctx context.Context, auth *Auth, result Result) {
	scope := inFlightScopeFromContext(ctx)
	if scope == nil || result.stateOnly || auth.Provider != "codex" {
		return
	}
	if result.RouteModel != "" {
		model := m.selectionModelForAuth(auth, result.RouteModel)
		if state := existingModelState(auth, model); state != nil && state.transientProbeOwner == scope {
			state.releaseProbeOwner()
			return
		}
	}
	if state := existingModelState(auth, result.Model); state != nil && state.transientProbeOwner == scope {
		state.releaseProbeOwner()
	}
}
