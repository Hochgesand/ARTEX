package server

import (
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestChatGPTPlanProfileKeepsTokenProviderAndTimeout(t *testing.T) {
	s := &Server{}
	p := &db.LLMProfile{
		Format: "openai-responses", Model: "gpt-6.2-sol", BaseURL: chatGPTResource,
		APIKey: chatGPTPlanProfileKey, RequestTimeoutSeconds: 90,
	}
	cfg, ok := s.configFromProfile(p)
	if !ok || cfg.ChatGPTToken != s {
		t.Fatalf("plan profile lost its token provider: ok=%v token=%v", ok, cfg.ChatGPTToken)
	}
	if cfg.RequestTimeout != 90*time.Second {
		t.Fatalf("request timeout = %v, want 90s", cfg.RequestTimeout)
	}
	p.APIKey = "ordinary-key"
	cfg, ok = s.configFromProfile(p)
	if !ok || cfg.ChatGPTToken != nil {
		t.Fatalf("ordinary profile gained a plan token provider: ok=%v token=%v", ok, cfg.ChatGPTToken)
	}
}
