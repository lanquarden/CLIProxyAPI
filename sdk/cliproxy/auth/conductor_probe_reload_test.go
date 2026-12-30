package auth

import (
	"testing"
	"time"
)

func TestCodexProbeReload(t *testing.T) {
	const model = "model-a"
	for _, tc := range []struct {
		name       string
		edit       func(*Auth)
		equivalent bool
	}{
		{"same", func(a *Auth) { a.Label = "renamed" }, true},
		{"quota", func(a *Auth) {
			a.ModelStates = map[string]*ModelState{model: {Quota: QuotaState{Exceeded: true}, Unavailable: true, LastError: &Error{HTTPStatus: 429}}}
		}, true},
		{"credential-retry", func(a *Auth) { a.Unavailable = true; a.NextRetryAfter = time.Now().Add(time.Hour) }, true},
		{"disabled-model", func(a *Auth) { a.ModelStates = map[string]*ModelState{model: {Status: StatusDisabled}} }, true},
		{"account", func(a *Auth) { a.Metadata["account_id"] = "other" }, false},
		{"identity-removed", func(a *Auth) { delete(a.Metadata, "account_id") }, false},
		{"provider", func(a *Auth) { a.Provider = "other" }, false},
		{"grant", func(a *Auth) { a.Metadata["refresh_token"] = "new" }, false},
		{"endpoint", func(a *Auth) { a.Attributes = map[string]string{"base_url": "https://other.invalid"} }, false},
		{"version", func(a *Auth) { a.CredentialVersion++ }, false},
		{"disabled", func(a *Auth) { a.Disabled = true }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			store := newMemoryAuthTestStore()
			m := NewManager(store, nil, nil)
			a := &Auth{ID: t.Name(), Provider: "codex", Status: StatusActive,
				Metadata: map[string]any{"account_id": "first", "access_token": "access", "refresh_token": "refresh"},
			}
			load := func() {
				t.Helper()
				if _, err := store.Save(ctx, a); err != nil {
					t.Fatal(err)
				}
				if err := m.Load(ctx); err != nil {
					t.Fatal(err)
				}
			}
			load()
			a, _ = m.GetByID(a.ID)
			epoch := a.RegistrationEpoch
			owner := m.beginInFlight("codex")
			defer owner.end()
			deadline := time.Now().Add(time.Minute)
			m.mu.Lock()
			m.auths[a.ID].ModelStates = map[string]*ModelState{model: {
				Status: StatusError, Unavailable: true, NextRetryAfter: deadline,
				LastError: &Error{HTTPStatus: 503}, UpdatedAt: time.Now(),
				transientProbeDelay: time.Minute, transientProbeOwner: owner,
			}}
			m.mu.Unlock()
			tc.edit(a)
			load()
			live, _ := m.GetByID(a.ID)
			if live.RegistrationEpoch <= epoch {
				t.Fatal("stale registration epoch")
			}
			s := live.ModelStates[model]
			if !tc.equivalent {
				if s != nil {
					t.Fatal("replacement inherited recovery state")
				}
				return
			}
			if s == nil || s.transientProbeOwner != owner {
				t.Fatal("lost live owner")
			}
			switch tc.name {
			case "same":
				if got, ok := TransientProbeDeadline(live, model); !ok || !got.Equal(deadline) || s.transientProbeDelay != time.Minute {
					t.Fatal("lost probe backoff")
				}
			case "credential-retry":
				if blocked, _, next := isAuthBlockedForModel(live, "other", deadline.Add(time.Minute)); !blocked || !next.Equal(a.NextRetryAfter) {
					t.Fatal("lost credential deadline")
				}
			case "quota", "disabled-model":
				if blocked, _, next := isAuthBlockedForModel(live, model, deadline.Add(time.Minute)); !blocked || !next.IsZero() {
					t.Fatal("shortened hard block")
				}
			}
		})
	}
}
