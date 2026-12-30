package executor

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/gorilla/websocket"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

func TestCodexSingleSendHTTP(t *testing.T) {
	for _, status := range []int{400, 415, 302, 307} {
		for _, single := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d/single=%t", status, single), func(t *testing.T) {
				var calls atomic.Int32
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					body, err := io.ReadAll(r.Body)
					if err != nil {
						t.Error(err)
					}
					if calls.Add(1) == 1 {
						if r.Header.Get("Content-Encoding") != "zstd" || len(body) == 0 {
							t.Error("missing compressed upload")
						}
						w.Header().Set("Location", "/next")
						w.WriteHeader(status)
					}
				}))
				defer server.Close()
				ctx := t.Context()
				wantCalls, wantStatus := int32(2), 200
				if single {
					ctx = cliproxyexecutor.WithSingleSend(ctx)
					wantCalls, wantStatus = 1, status
				}
				body := []byte(`{"input":"hello"}`)
				req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL, bytes.NewReader(codexCompressedResponse(t, "zstd", body)))
				if err != nil {
					t.Fatal(err)
				}
				resp, err := doCodexRequest(server.Client(), req, body, nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				if errClose := resp.Body.Close(); errClose != nil {
					t.Fatal(errClose)
				}
				t.Logf("requests=%d status=%d", calls.Load(), resp.StatusCode)
				if calls.Load() != wantCalls || resp.StatusCode != wantStatus {
					t.Fatalf("want requests=%d status=%d", wantCalls, wantStatus)
				}
			})
		}
	}
}

func TestCodexSingleSendWebsocket(t *testing.T) {
	for _, stream := range []bool{false, true} {
		for _, single := range []bool{false, true} {
			t.Run(fmt.Sprintf("stream=%t/single=%t", stream, single), func(t *testing.T) {
				ctx := t.Context()
				if single {
					ctx = cliproxyexecutor.WithSingleSend(ctx)
				}
				execute := func(ctx context.Context, url string) error {
					e := NewCodexWebsocketsExecutor(&config.Config{})
					defer e.CloseExecutionSession(t.Name())
					auth := codexTestAuth(url)
					auth.ID = t.Name()
					req, opts := codexTestRequest()
					opts.Stream = stream
					opts.Metadata = map[string]any{cliproxyexecutor.ExecutionSessionMetadataKey: t.Name()}
					if !stream {
						_, err := e.Execute(ctx, auth, req, opts)
						return err
					}
					result, err := e.ExecuteStream(ctx, auth, req, opts)
					if err != nil {
						return err
					}
					for chunk := range result.Chunks {
						if chunk.Err != nil {
							return chunk.Err
						}
					}
					return nil
				}
				t.Run("upgrade", func(t *testing.T) {
					var upgrades, posts atomic.Int32
					server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if websocket.IsWebSocketUpgrade(r) {
							upgrades.Add(1)
							w.WriteHeader(http.StatusUpgradeRequired)
							return
						}
						if r.Method != http.MethodPost {
							t.Errorf("unexpected method %s", r.Method)
						}
						posts.Add(1)
						w.Header().Set("Content-Type", "text/event-stream")
						fmt.Fprintf(w, "data: %s\n\n", codexCompletedEventBody)
					}))
					defer server.Close()
					err := execute(ctx, server.URL)
					want := int32(1)
					if single {
						want = 0
					}
					t.Logf("upgrades=%d posts=%d err=%v", upgrades.Load(), posts.Load(), err)
					if upgrades.Load() != 1 || posts.Load() != want || (err != nil) != single {
						t.Fatalf("want one upgrade, %d posts, error=%t", want, single)
					}
				})
				t.Run("disconnect", func(t *testing.T) {
					var dials, frames atomic.Int32
					server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						dials.Add(1)
						var upgrader websocket.Upgrader
						conn, err := upgrader.Upgrade(w, r, nil)
						if err != nil {
							t.Error(err)
							return
						}
						defer func() {
							if errClose := conn.Close(); errClose != nil {
								t.Error(errClose)
							}
						}()
						_, msg, errRead := conn.ReadMessage()
						if errRead != nil {
							t.Error(errRead)
							return
						}
						if ojson.GetBytes(msg, "type").String() != "response.create" {
							t.Error("missing response.create")
						}
						frames.Add(1)
					}))
					defer server.Close()
					err := execute(ctx, server.URL)
					if dials.Load() != 1 || frames.Load() != 1 || err == nil {
						t.Fatalf("dials=%d frames=%d err=%v; want one create then error", dials.Load(), frames.Load(), err)
					}
				})
				t.Run("write", func(t *testing.T) {
					var writes, frames atomic.Int32
					server, dials := newCodexWSMockServer(t, func([]byte) { frames.Add(1) })
					defer server.Close()
					testWebsocketWritePayloadHook = func(conn *websocket.Conn) {
						if writes.Add(1) == 1 {
							if err := conn.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
								t.Error(err)
							}
						}
					}
					defer func() { testWebsocketWritePayloadHook = nil }()
					err := execute(ctx, server.URL)
					want := int32(2)
					if single {
						want = 1
					}
					t.Logf("dials=%d writes=%d received=%d err=%v", dials.Load(), writes.Load(), frames.Load(), err)
					if dials.Load() != want || writes.Load() != want || frames.Load() != want-1 || (err != nil) != single {
						t.Fatalf("want %d attempts, %d received, error=%t", want, want-1, single)
					}
				})
			})
		}
	}
}

// A reused connection that closes after reading the POST triggers a transparent
// retry in net/http when the body is rewindable and an idempotency key is set.
func TestCodexSingleSendReusedConnection(t *testing.T) {
	for _, single := range []bool{false, true} {
		t.Run(fmt.Sprintf("single=%t", single), func(t *testing.T) {
			var posts atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					return
				}
				if _, err := io.Copy(io.Discard, r.Body); err != nil {
					t.Error(err)
				}
				if posts.Add(1) == 1 {
					panic(http.ErrAbortHandler)
				}
			}))
			defer server.Close()
			client := server.Client()
			warm, err := client.Get(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			if errClose := warm.Body.Close(); errClose != nil {
				t.Fatal(errClose)
			}
			ctx := t.Context()
			want := int32(2)
			if single {
				ctx = cliproxyexecutor.WithSingleSend(ctx)
				want = 1
			}
			body := []byte(`{"input":"hello"}`)
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL, bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Idempotency-Key", "example")
			resp, err := doCodexRequest(client, req, body, nil, nil)
			if resp != nil {
				if errClose := resp.Body.Close(); errClose != nil {
					t.Fatal(errClose)
				}
			}
			if posts.Load() != want || (err != nil) != single {
				t.Fatalf("posts=%d err=%v, want %d posts and error=%t", posts.Load(), err, want, single)
			}
		})
	}
}
