package auth

import (
	"bytes"
	"context"
	"io"
	"testing"
	"testing/synctest"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	exec "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

func TestTransientProbeStreamTerminal(t *testing.T) {
	for _, tc := range []struct {
		name              string
		format, response  translator.Format
		payload           string
		success, verified bool
	}{
		{"translated-claude", translator.FormatOpenAI, translator.FormatClaude, `{"type":"message_stop"}`, true, true},
		{"translated-wrong", translator.FormatOpenAI, translator.FormatClaude, `{"choices":[{"finish_reason":"stop"}]}`, false, false},
		{"explicit-only", "", translator.FormatClaude, `{"type":"message_stop"}`, true, true},
		{"explicit-only-wrong", "", translator.FormatClaude, `{"type":"response.completed"}`, false, false},
		{"partial", translator.FormatOpenAIResponse, "", `{"type":"response.output_text.delta","delta":"response.completed"}`, false, false},
		{"done-only", translator.FormatOpenAIResponse, "", `[DONE]`, false, false},
		{"responses-claude", translator.FormatOpenAIResponse, "", `{"type":"response.output_text.delta","delta":"x"}` + "\n\ndata: " + `{"type":"message_stop"}`, false, false},
		{"chat-responses", translator.FormatOpenAI, "", `{"type":"response.completed"}`, false, false},
		{"gemini-chat", translator.FormatGemini, "", `{"choices":[{"finish_reason":"stop"}]}`, false, false},
		{"claude-interactions", translator.FormatClaude, "", `{"event_type":"interaction.completed"}`, false, false},
		{"interactions-gemini", translator.FormatInteractions, "", `{"candidates":[{"finishReason":"STOP"}]}`, false, false},
		{"codex-chat", translator.FormatCodex, "", `{"choices":[{"finish_reason":"length"}]}`, false, false},
		{"chat-image", translator.FormatOpenAI, "", `{"type":"image_generation.completed"}`, false, false},
		{"chat-length", translator.FormatOpenAI, "", `{"choices":[{"finish_reason":"length"}]}`, true, false},
		{"antigravity", translator.FormatAntigravity, "", `{"response":{"candidates":[{"finishReason":"STOP"}]}}`, true, true},
		{"responses", translator.FormatOpenAIResponse, "", `{"type":"response.done"}`, true, true},
		{"failed", translator.FormatCodex, "", `{"type":"response.failed"}`, false, false},
		{"error", translator.FormatClaude, "", `{"type":"error","error":{"type":"api_error"}}`, false, false},
		{"complete", translator.FormatCodex, "", `{"type":"response.completed"}`, true, true},
		{"incomplete", translator.FormatOpenAIResponse, "", `{"type":"response.incomplete"}`, true, false},
		{"chat", translator.FormatOpenAI, "", `{"choices":[{"finish_reason":"tool_calls"}]}`, true, true},
		{"chat-sentinel", translator.FormatOpenAI, "", `[DONE]`, false, false},
		{"claude", translator.FormatClaude, "", `{"type":"message_stop"}`, true, true},
		{"gemini", translator.FormatGemini, "", `{"candidates":[{"finishReason":"STOP"}]}`, true, true},
		{"interactions", translator.FormatInteractions, "", `{"event_type":"interaction.completed"}`, true, true},
		{"image", "openai-image", "", `{"type":"image_generation.completed"}`, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hook := &deliveryReconcileResultHook{results: make(chan Result, 2)}
			m := NewManager(nil, nil, hook)
			m.SetConfig(&config.Config{SingleCodexTransientProbe: true})
			ch := make(chan exec.StreamChunk, 2)
			split := len(tc.payload) / 2
			ch <- exec.StreamChunk{Payload: []byte("data: " + tc.payload[:split])}
			ch <- exec.StreamChunk{Payload: []byte(tc.payload[split:] + "\n\n")}
			close(ch)
			m.RegisterExecutor(&inFlightStreamExecutor{id: "codex", chunks: ch})
			const model = "stream-model"
			registerInFlightAuth(t, m, t.Name(), "codex", model)
			res, err := m.ExecuteStream(WithRequestContinuitySession(t.Context()), []string{"codex"}, exec.Request{Model: model}, exec.Options{Stream: true, SourceFormat: tc.format, ResponseFormat: tc.response})
			if err != nil {
				t.Fatal(err)
			}
			for chunk := range res.Chunks {
				if chunk.Err != nil {
					if err != nil {
						t.Fatal("duplicate error")
					}
					err = chunk.Err
				}
			}
			if (err == nil) != tc.success || err != nil && !IsContinuityTerminatedError(err) {
				t.Fatalf("unexpected terminal error: %v", err)
			}
			if tc.name == "partial" && !IsStreamTruncatedError(err) {
				t.Fatalf("not truncated: %v", err)
			}
			if len(hook.results) != 1 {
				t.Fatalf("results: %d", len(hook.results))
			}
			if got := <-hook.results; got.Success != tc.success || got.CompletedResponse != tc.verified {
				t.Fatalf("success=%t verified=%t", got.Success, got.CompletedResponse)
			}
		})
	}
}

func TestTransientProbeStreamCanceledDrain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := NewManager(nil, nil, nil)
		scope := m.beginInFlight("codex")
		scope.singleAttempt.Store(true)
		scope.probeReserved = true
		ctx, cancel := context.WithCancel(contextWithInFlightScope(t.Context(), scope))
		defer cancel()
		ch := make(chan exec.StreamChunk)
		a := &Auth{ID: t.Name(), Provider: "codex"}
		inner := m.wrapStreamResult(ctx, a, "codex", "model", "alias", nil, nil, ch, OAuthModelAliasResult{ForceMapping: true, OriginalAlias: "alias"}, false, exec.Options{Stream: true}, 1)
		stream := wrapInFlightStreamResult(inner, scope, ctx)
		cancel()
		select {
		case _, ok := <-stream.Chunks:
			if ok {
				t.Fatal("unexpected output")
			}
		case <-time.After(time.Second):
			t.Fatal("consumer blocked on executor teardown")
		}
		ch <- exec.StreamChunk{Err: io.ErrUnexpectedEOF}
		synctest.Wait()
		if scope.ended.Load() {
			t.Fatal("reservation released during teardown")
		}
		close(ch)
		synctest.Wait()
		if !scope.ended.Load() {
			t.Fatal("reservation leaked after teardown")
		}
	})
}

func TestTransientProbeStreamAliasTruncation(t *testing.T) {
	hook := &deliveryReconcileResultHook{results: make(chan Result, 2)}
	m := NewManager(nil, nil, hook)
	scope := m.beginInFlight("codex")
	scope.singleAttempt.Store(true)
	ctx := contextWithInFlightScope(t.Context(), scope)
	ch := make(chan exec.StreamChunk, 1)
	ch <- exec.StreamChunk{Payload: []byte(`data: {"type":"response.output_text.delta","model":"source","delta":"response.completed"}`)}
	close(ch)
	a := &Auth{ID: t.Name(), Provider: "codex"}
	registerInFlightAuth(t, m, a.ID, a.Provider, "source")
	inner := m.wrapStreamResult(ctx, a, "codex", "source", "alias", nil, nil, ch, OAuthModelAliasResult{ForceMapping: true, OriginalAlias: "alias"}, false, exec.Options{Stream: true, SourceFormat: translator.FormatOpenAIResponse}, 1)
	stream := wrapInFlightStreamResult(inner, scope, ctx)
	if first := <-stream.Chunks; first.Err != nil || !bytes.Contains(first.Payload, []byte(`"model":"alias"`)) {
		t.Fatalf("unexpected alias payload: %s (%v)", first.Payload, first.Err)
	}
	if last := <-stream.Chunks; !IsStreamTruncatedError(last.Err) || !IsContinuityTerminatedError(last.Err) {
		t.Fatalf("unexpected stream error: %v", last.Err)
	}
	if _, ok := <-stream.Chunks; ok || len(hook.results) != 1 || (<-hook.results).Success {
		t.Fatal("expected exactly one failure")
	}
}
