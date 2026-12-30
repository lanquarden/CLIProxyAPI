package executor

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	auth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	exec "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

// Exercise manager selection through the real request compressor and HTTP client.
func TestCodexSingleSendManager(t *testing.T) {
	for _, stream := range []bool{false, true} {
		name := "execute"
		if stream {
			name = "stream"
		}
		t.Run(name, func(t *testing.T) {
			var sends atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if _, err := io.Copy(io.Discard, r.Body); err != nil {
					t.Error(err)
				}
				if sends.Add(1) == 1 && r.Header.Get("Content-Encoding") != "zstd" {
					t.Error("first request was not compressed")
				}
				w.WriteHeader(http.StatusUnsupportedMediaType)
			}))
			defer server.Close()
			local, err := url.Parse(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			client := &http.Transport{}
			defer client.CloseIdleConnections()
			rt := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
				mapped := r.Clone(r.Context())
				mapped.URL.Scheme, mapped.URL.Host = local.Scheme, local.Host
				mapped.Host = local.Host
				return client.RoundTrip(mapped)
			})
			ctx := context.WithValue(t.Context(), "cliproxy.roundtripper", rt)
			cfg := codexCompressionConfig()
			cfg.SingleCodexTransientProbe = true
			m := auth.NewManager(nil, nil, nil)
			m.SetConfig(cfg)
			m.RegisterExecutor(NewCodexExecutor(cfg))
			a := codexCompressionAuth()
			a.Provider = "codex"
			a.ID = t.Name()
			a.Status = auth.StatusActive
			a.Metadata["expired"] = time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
			if _, err := m.Register(ctx, a); err != nil {
				t.Fatal(err)
			}
			const model = "gpt-5.4"
			reg := registry.GetGlobalRegistry()
			reg.RegisterClient(a.ID, a.Provider, []*registry.ModelInfo{{ID: model}})
			defer reg.UnregisterClient(a.ID)
			req := exec.Request{Model: model, Payload: codexCompressionPayload()}
			opts := exec.Options{SourceFormat: sdktranslator.FormatOpenAIResponse, Stream: stream}
			if stream {
				var result *exec.StreamResult
				result, err = m.ExecuteStream(ctx, []string{"codex"}, req, opts)
				if result != nil {
					for chunk := range result.Chunks {
						if chunk.Err != nil {
							err = chunk.Err
						}
					}
				}
			} else {
				_, err = m.Execute(ctx, []string{"codex"}, req, opts)
			}
			if err == nil || sends.Load() != 1 {
				t.Fatalf("rejected request: wire sends=%d error=%v", sends.Load(), err)
			}
		})
	}
}
