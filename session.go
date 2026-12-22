package multifactor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// SessionCookie is Parallax's key cookie: `__Host-`, so Secure, Path=/, and
// no Domain; HttpOnly; SameSite=Lax.
const SessionCookie = "__Host-plx-session-sync-key"

// SessionHeader is the header a tool that keeps no cookies sends.
const SessionHeader = "x-multifactor-session-key"

// StartedSession is a started session: the session as the API
// answered it, and its key, which is not in its JSON, so a log of the
// session holds no key. Each way in needs the key: the address alone opens
// nothing.
type StartedSession struct {
	Session
	key      string
	sessions *SessionsResource
}

// Key is the session's key, 64 hex: the cookie's value, the header's, and
// what a tool types on the session's key page. Our API never saw it.
func (s *StartedSession) Key() string { return s.key }

// Host is the session's own host, from the address our API answered: never
// a fixed domain, since each stage has its own.
func (s *StartedSession) Host() string {
	address, err := url.Parse(s.Address)
	if err != nil {
		return ""
	}
	return address.Host
}

// Cookie is the cookie a browser tool sets before it opens the address. Its
// Domain is empty, as `__Host-` needs: set it by the session's address.
func (s *StartedSession) Cookie() *http.Cookie {
	return &http.Cookie{
		Name:     SessionCookie,
		Value:    s.key,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
}

// Header is the one header a tool that keeps no cookies sends with every
// request. It opens only a session started with mode "header".
func (s *StartedSession) Header() (name, value string) { return SessionHeader, s.key }

// End ends the session now (ended_by_app).
func (s *StartedSession) End(ctx context.Context) (*Session, error) {
	return s.sessions.End(ctx, s.ID)
}

// Refresh reads the session as the API has it now.
func (s *StartedSession) Refresh(ctx context.Context) (*Session, error) {
	return s.sessions.Get(ctx, s.ID)
}

// SessionClaimedError means someone else opened the session first.
// EndIfClaimed has ended it; IP and Browser are whoever claimed it,
// as the API reports them.
type SessionClaimedError struct {
	SessionID string
	IP        string
	Browser   string
}

func (e *SessionClaimedError) Error() string {
	return "session " + e.SessionID + " was already claimed by " + e.Browser + " at " + e.IP + ", so the SDK ended it; start a new session"
}

// EndIfClaimed ends the session and returns a *SessionClaimedError when the
// API says someone claimed it. A browser tool calls it when the session's
// address refuses its key: Go has no official Playwright, so there is no
// attach here, and any tool uses Cookie, Header, or Key.
func (s *StartedSession) EndIfClaimed(ctx context.Context) error {
	now, err := s.Refresh(ctx)
	if err != nil {
		return err
	}
	if now.ClaimedBy == nil {
		return nil
	}
	if now.Status != SessionStatusEnded {
		if _, err := s.End(ctx); err != nil {
			return err
		}
	}
	return &SessionClaimedError{SessionID: s.ID, IP: now.ClaimedBy.IP, Browser: now.ClaimedBy.Browser}
}

// MarshalJSON gives the session as the API answered it, without its key.
func (s StartedSession) MarshalJSON() ([]byte, error) { return json.Marshal(s.Session) }

// WebhookError is a delivery that is not ours, or not now: Code is too_old
// (more than five minutes away), mismatch (no signature matched), or
// malformed (a header is missing, or the secret is not a whsec_).
type WebhookError struct {
	Code    string
	Message string
}

func (e *WebhookError) Error() string { return e.Message }

// VerifyWebhook checks a delivery in one call, Standard
// Webhooks 1.0.0: the headers webhook-id, webhook-timestamp and
// webhook-signature, and the endpoint's whsec_ secret (or both secrets while
// a roll's old one still signs). It refuses one more than five minutes old,
// and gives its event.
func VerifyWebhook(body []byte, headers http.Header, secrets ...string) (*WebhookEvent, error) {
	return verifyWebhookAt(body, headers, time.Now().Unix(), secrets...)
}

// VerifyWebhookRequest reads a request's body and checks it. The body can be
// read again afterwards.
func VerifyWebhookRequest(request *http.Request, secrets ...string) (*WebhookEvent, error) {
	body, err := io.ReadAll(request.Body)
	if err != nil {
		return nil, err
	}
	request.Body = io.NopCloser(bytes.NewReader(body))
	return VerifyWebhook(body, request.Header, secrets...)
}

func verifyWebhookAt(body []byte, headers http.Header, now int64, secrets ...string) (*WebhookEvent, error) {
	id, timestamp, signature := headers.Get("webhook-id"), headers.Get("webhook-timestamp"), headers.Get("webhook-signature")
	for name, value := range map[string]string{"webhook-id": id, "webhook-timestamp": timestamp, "webhook-signature": signature} {
		if value == "" {
			return nil, &WebhookError{Code: "malformed", Message: "the delivery has no " + name + " header"}
		}
	}
	if len(secrets) == 0 {
		return nil, &WebhookError{Code: "malformed", Message: "no webhook secret given"}
	}
	if err := verifyWebhookParts(secrets, id, timestamp, signature, string(body), now); err != nil {
		var refused *CryptoError
		if errors.As(err, &refused) {
			return nil, &WebhookError{Code: refused.Code, Message: refused.Message}
		}
		return nil, err
	}
	var event WebhookEvent
	if err := json.Unmarshal(body, &event); err != nil {
		return nil, &WebhookError{Code: "malformed", Message: "the delivery's body is not an event: " + strconv.Quote(err.Error())}
	}
	return &event, nil
}
