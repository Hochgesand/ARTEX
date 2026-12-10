package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// chatGPTPlanTransport applies the request contract for ChatGPT plan usage.
// The provider's placeholder credential is replaced immediately before sending.
type chatGPTPlanTransport struct {
	base   http.RoundTripper
	tokens interface {
		BearerToken(context.Context) (string, error)
	}
}

func (t chatGPTPlanTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" || req.URL.Host != "api.openai.com" {
		return nil, errors.New("ChatGPT plan request has an unexpected destination")
	}
	token, err := t.tokens.BearerToken(req.Context())
	if err != nil {
		return nil, err
	}
	copy := req.Clone(req.Context())
	copy.Header.Set("Authorization", "Bearer "+token)
	if strings.HasSuffix(copy.URL.Path, "/responses") && copy.Method == http.MethodPost {
		body, err := io.ReadAll(io.LimitReader(copy.Body, (16<<20)+1))
		copy.Body.Close()
		if err != nil {
			return nil, err
		}
		if len(body) > 16<<20 {
			return nil, errors.New("ChatGPT plan request exceeds the supported size")
		}
		var payload map[string]any
		if err := json.Unmarshal(body, &payload); err != nil {
			return nil, err
		}
		payload["store"] = false
		payload["stream"] = true
		body, err = json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		copy.Body = io.NopCloser(bytes.NewReader(body))
		copy.ContentLength = int64(len(body))
		copy.Header.Set("Content-Length", strconv.Itoa(len(body)))
	}
	return t.base.RoundTrip(copy)
}
