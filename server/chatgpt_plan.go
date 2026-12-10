package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

const (
	chatGPTPlanProfileKey = "ARTEX_CHATGPT_PLAN_OAUTH"
	chatGPTCredentialsKey = "chatgpt_plan_credentials"
	chatGPTHostKey        = "chatgpt_plan_host_id"
	chatGPTCallback       = "http://127.0.0.1:8787/api/auth/chatgpt/callback"
	chatGPTResource       = "https://api.openai.com/v1"
)

type chatGPTAuthorization struct {
	created          time.Time
	state            string
	nonce            string
	verifier         string
	previousClientID string
	previousSubject  string
}

type chatGPTCredentials struct {
	ClientID     string    `json:"client_id"`
	Subject      string    `json:"subject"`
	Email        string    `json:"email"`
	IDToken      string    `json:"id_token"`
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	Scope        string    `json:"scope"`
	ExpiresAt    time.Time `json:"expires_at"`
}

func randomOAuthValue() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func (s *Server) chatGPTCredentials() (chatGPTCredentials, error) {
	raw, ok, err := s.m.pg.GetSetting(chatGPTCredentialsKey)
	if err != nil || !ok {
		return chatGPTCredentials{}, err
	}
	var credentials chatGPTCredentials
	err = json.Unmarshal([]byte(raw), &credentials)
	return credentials, err
}

func (s *Server) saveChatGPTCredentials(credentials chatGPTCredentials) error {
	raw, err := json.Marshal(credentials)
	if err != nil {
		return err
	}
	return s.m.pg.SetSetting(chatGPTCredentialsKey, string(raw))
}

func (s *Server) startChatGPTAuthorization(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	hostID, ok, err := s.m.pg.GetSetting(chatGPTHostKey)
	if err != nil {
		writeErr(w, 500, "load ChatGPT host ID failed")
		return
	}
	if !ok {
		created := "urn:uuid:" + uuid.NewString()
		if _, err = s.m.pg.InsertSettingIfAbsent(chatGPTHostKey, created); err != nil {
			writeErr(w, 500, "save ChatGPT host ID failed")
			return
		}
		hostID, _, err = s.m.pg.GetSetting(chatGPTHostKey)
		if err != nil {
			writeErr(w, 500, "load ChatGPT host ID failed")
			return
		}
	}
	state, err := randomOAuthValue()
	if err != nil {
		writeErr(w, 500, "generate OAuth state failed")
		return
	}
	nonce, err := randomOAuthValue()
	if err != nil {
		writeErr(w, 500, "generate OAuth nonce failed")
		return
	}
	verifier, err := randomOAuthValue()
	if err != nil {
		writeErr(w, 500, "generate PKCE verifier failed")
		return
	}
	s.chatGPTMu.Lock()
	previous, err := s.chatGPTCredentials()
	if err != nil {
		s.chatGPTMu.Unlock()
		writeErr(w, 500, "load ChatGPT connection failed")
		return
	}
	s.chatGPTPending = &chatGPTAuthorization{created: time.Now(), state: state, nonce: nonce, verifier: verifier, previousClientID: previous.ClientID, previousSubject: previous.Subject}
	s.chatGPTMu.Unlock()
	clientID := previous.ClientID
	if clientID == "" {
		clientID = "dynamic_agent_client"
	}
	challenge := sha256.Sum256([]byte(verifier))
	params := url.Values{
		"client_id": {clientID}, "response_type": {"code"}, "redirect_uri": {chatGPTCallback},
		"scope":    {"openid profile email offline_access resource.invoke chatgpt.tokens.use.direct"},
		"resource": {chatGPTResource}, "state": {state}, "nonce": {nonce},
		"code_challenge_method": {"S256"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"ext_agent_host_id": {hostID},
	}
	if previous.ClientID == "" {
		params.Set("agent_name_hint", "ARTEX")
	} else if previous.IDToken != "" {
		params.Set("id_token_hint", previous.IDToken)
	}
	writeJSON(w, 200, map[string]string{"url": "https://auth.openai.com/api/accounts/authorize?" + params.Encode()})
}

func (s *Server) finishChatGPTAuthorization(w http.ResponseWriter, r *http.Request) {
	s.chatGPTMu.Lock()
	locked := true
	defer func() {
		if locked {
			s.chatGPTMu.Unlock()
		}
	}()
	pending := s.chatGPTPending
	if pending == nil || time.Since(pending.created) > 10*time.Minute || r.URL.Query().Get("state") != pending.state {
		writeErr(w, 400, "ChatGPT sign-in state expired or does not match")
		return
	}
	s.chatGPTPending = nil
	if r.URL.Query().Get("error") != "" {
		writeErr(w, 400, "ChatGPT sign-in was declined")
		return
	}
	clientID := r.URL.Query().Get("client_id")
	if pending.previousClientID != "" {
		if clientID != "" && clientID != pending.previousClientID {
			writeErr(w, 400, "ChatGPT client ID changed")
			return
		}
		clientID = pending.previousClientID
	}
	if clientID == "" || r.URL.Query().Get("code") == "" {
		writeErr(w, 400, "ChatGPT sign-in response is incomplete")
		return
	}
	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {clientID}, "code": {r.URL.Query().Get("code")}, "code_verifier": {pending.verifier}, "redirect_uri": {chatGPTCallback}, "resource": {chatGPTResource}}
	credentials, err := exchangeChatGPTToken(r.Context(), form)
	if err != nil {
		writeErr(w, 502, "ChatGPT token exchange failed")
		return
	}
	if !strings.Contains(" "+credentials.Scope+" ", " chatgpt.tokens.use.direct ") {
		writeErr(w, 403, "ChatGPT plan usage was not granted")
		return
	}
	subject, email, err := verifyChatGPTIdentity(r.Context(), credentials.IDToken, clientID, pending.nonce)
	if err != nil {
		writeErr(w, 403, "ChatGPT identity validation failed")
		return
	}
	if pending.previousSubject != "" && subject != pending.previousSubject {
		writeErr(w, 403, "ChatGPT account changed; disconnect the existing account first")
		return
	}
	credentials.ClientID, credentials.Subject, credentials.Email = clientID, subject, email
	if err := s.saveChatGPTCredentials(credentials); err != nil {
		writeErr(w, 500, "save ChatGPT connection failed")
		return
	}
	s.chatGPTMu.Unlock()
	locked = false
	if err := s.saveChatGPTProfile(); err != nil {
		writeErr(w, 500, "save ChatGPT profile failed")
		return
	}
	s.invalidateProfileAgents()
	s.reapplyActiveProfile()
	http.Redirect(w, r, "/system/llm?chatgpt=connected", http.StatusSeeOther)
}

func exchangeChatGPTToken(ctx context.Context, form url.Values) (chatGPTCredentials, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://auth.openai.com/api/accounts/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		return chatGPTCredentials{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return chatGPTCredentials{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return chatGPTCredentials{}, fmt.Errorf("token endpoint returned %d", resp.StatusCode)
	}
	var response struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		IDToken      string `json:"id_token"`
		Scope        string `json:"scope"`
		ExpiresIn    int    `json:"expires_in"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&response); err != nil {
		return chatGPTCredentials{}, err
	}
	if response.AccessToken == "" || response.RefreshToken == "" {
		return chatGPTCredentials{}, errors.New("token response is incomplete")
	}
	return chatGPTCredentials{AccessToken: response.AccessToken, RefreshToken: response.RefreshToken, IDToken: response.IDToken, Scope: response.Scope, ExpiresAt: time.Now().Add(time.Duration(response.ExpiresIn) * time.Second)}, nil
}

func verifyChatGPTIdentity(ctx context.Context, raw, clientID, nonce string) (string, string, error) {
	client := &http.Client{Timeout: 15 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://auth.openai.com/.well-known/jwks.json", nil)
	if err != nil {
		return "", "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", "", errors.New("JWKS fetch failed")
	}
	var jwks struct {
		Keys []struct {
			KID string `json:"kid"`
			KTY string `json:"kty"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&jwks); err != nil {
		return "", "", err
	}
	claims := jwt.MapClaims{}
	parser := jwt.NewParser(jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer("https://auth.openai.com"), jwt.WithAudience(clientID), jwt.WithExpirationRequired())
	_, err = parser.ParseWithClaims(raw, claims, func(token *jwt.Token) (any, error) {
		kid, _ := token.Header["kid"].(string)
		for _, key := range jwks.Keys {
			if key.KID != kid || key.KTY != "RSA" {
				continue
			}
			n, nerr := base64.RawURLEncoding.DecodeString(key.N)
			e, eerr := base64.RawURLEncoding.DecodeString(key.E)
			if nerr != nil || eerr != nil {
				return nil, errors.New("invalid JWKS key")
			}
			return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}, nil
		}
		return nil, errors.New("signing key not found")
	})
	if err != nil {
		return "", "", err
	}
	if claims["nonce"] != nonce {
		return "", "", errors.New("nonce mismatch")
	}
	subject, _ := claims["sub"].(string)
	email, _ := claims["email"].(string)
	if subject == "" {
		return "", "", errors.New("missing account subject")
	}
	return subject, email, nil
}

func (s *Server) saveChatGPTProfile() error {
	profiles, err := s.m.pg.ListProfiles()
	if err != nil {
		return err
	}
	for _, profile := range profiles {
		stored, err := s.m.pg.ProfileByID(profile.ID)
		if err != nil {
			return err
		}
		if stored != nil && stored.APIKey == chatGPTPlanProfileKey {
			return s.m.pg.SetActiveProfile(profile.ID)
		}
	}
	id, err := s.m.pg.SaveProfile(&db.LLMProfile{Name: "ChatGPT plan", Format: "openai-responses", BaseURL: chatGPTResource, Model: "gpt-6.2-sol", APIKey: chatGPTPlanProfileKey, Streaming: true})
	if err != nil {
		return err
	}
	return s.m.pg.SetActiveProfile(id)
}

// BearerToken is called for every ChatGPT plan request so token rotation is safe.
func (s *Server) BearerToken(ctx context.Context) (string, error) {
	s.chatGPTMu.Lock()
	defer s.chatGPTMu.Unlock()
	credentials, err := s.chatGPTCredentials()
	if err != nil || credentials.AccessToken == "" {
		return "", errors.New("ChatGPT plan is not connected")
	}
	if time.Until(credentials.ExpiresAt) > 2*time.Minute {
		return credentials.AccessToken, nil
	}
	form := url.Values{"grant_type": {"refresh_token"}, "client_id": {credentials.ClientID}, "refresh_token": {credentials.RefreshToken}, "resource": {chatGPTResource}}
	refreshed, err := exchangeChatGPTToken(ctx, form)
	if err != nil {
		return "", fmt.Errorf("refresh ChatGPT access: %w", err)
	}
	credentials.AccessToken, credentials.RefreshToken, credentials.ExpiresAt = refreshed.AccessToken, refreshed.RefreshToken, refreshed.ExpiresAt
	if refreshed.Scope != "" {
		credentials.Scope = refreshed.Scope
	}
	if err := s.saveChatGPTCredentials(credentials); err != nil {
		return "", err
	}
	return credentials.AccessToken, nil
}
