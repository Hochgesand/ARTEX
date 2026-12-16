package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

type chatGPTTokenStub struct{}

func (chatGPTTokenStub) BearerToken(context.Context) (string, error) { return "oauth-token", nil }

type chatGPTRoundTripFunc func(*http.Request) (*http.Response, error)

func (f chatGPTRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestChatGPTPlanTransportUsesOAuthAndRequiredRequestOptions(t *testing.T) {
	transport := chatGPTPlanTransport{
		tokens: chatGPTTokenStub{},
		base: chatGPTRoundTripFunc(func(req *http.Request) (*http.Response, error) {
			if got := req.Header.Get("Authorization"); got != "Bearer oauth-token" {
				t.Errorf("authorization = %q", got)
			}
			var body map[string]any
			if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			if body["store"] != false || body["stream"] != true {
				t.Errorf("request options = %#v", body)
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok")), Header: make(http.Header)}, nil
		}),
	}
	req, err := http.NewRequest(http.MethodPost, "https://api.openai.com/v1/responses", strings.NewReader(`{"model":"gpt-6.2-sol","store":true,"stream":false}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer placeholder")
	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
}

func TestChatGPTPlanTransportRejectsOtherDestinations(t *testing.T) {
	transport := chatGPTPlanTransport{base: chatGPTRoundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("request reached network")
		return nil, nil
	}), tokens: chatGPTTokenStub{}}
	req, err := http.NewRequest(http.MethodPost, "https://example.com/v1/responses", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := transport.RoundTrip(req); err == nil {
		t.Fatal("unexpected destination accepted")
	}
}

func TestChatGPTPlanProviderCombinesOAuthWithExtraBody(t *testing.T) {
	cfg := ConfigFrom("openai-responses", "gpt-6.2-sol", "https://api.openai.com/v1", "placeholder", "")
	cfg.ChatGPTToken = chatGPTTokenStub{}
	cfg.ExtraBody = `{"access_programs":{"cyber":"daybreak_blue"}}`
	called := false
	cfg.HTTPTransport = chatGPTRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		called = true
		if got := req.Header.Get("Authorization"); got != "Bearer oauth-token" {
			t.Errorf("authorization = %q", got)
		}
		var body struct {
			Store          *bool             `json:"store"`
			Stream         *bool             `json:"stream"`
			AccessPrograms map[string]string `json:"access_programs"`
		}
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if body.Store == nil || *body.Store || body.Stream == nil || !*body.Stream || body.AccessPrograms["cyber"] != "daybreak_blue" {
			t.Errorf("request options = %#v", body)
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/event-stream"}}, Body: io.NopCloser(strings.NewReader("event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"ok\"}\n\nevent: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n\n"))}, nil
	})
	provider, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	for _, err := range provider.Stream(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("ping")}}) {
		if err != nil {
			t.Fatal(err)
		}
	}
	if !called {
		t.Fatal("Responses request was not sent")
	}
}
