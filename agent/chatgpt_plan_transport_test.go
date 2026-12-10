package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

type chatGPTTokenStub struct{}

func (chatGPTTokenStub) BearerToken(context.Context) (string, error) { return "oauth-token", nil }

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestChatGPTPlanTransportUsesOAuthAndRequiredRequestOptions(t *testing.T) {
	transport := chatGPTPlanTransport{
		tokens: chatGPTTokenStub{},
		base: roundTripFunc(func(req *http.Request) (*http.Response, error) {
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
	transport := chatGPTPlanTransport{base: roundTripFunc(func(*http.Request) (*http.Response, error) {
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
