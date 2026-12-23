// Package multifactor is Multifactor's SDK for Go:
//
//	go get github.com/multifactor/multifactor-go
//
// Every call of the API, by resource (generated from the API's document into
// the generated_*.go files), and what the SDK does by itself with the API
// key's kept half: a portal's two halves, and starting a session.
package multifactor

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	mathrand "math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// DefaultAPIURL is the API's address. Each call's path carries its version.
const DefaultAPIURL = "https://api.multifactor.com/v1"

const errorsPage = "https://multifactor.com/docs/api/errors"

var (
	wholeKey = regexp.MustCompile(`^mf_([a-z2-7]{12})\.([A-Za-z0-9_-]{43})\.([A-Za-z0-9_-]{43})$`)
	sentPart = regexp.MustCompile(`^mf_([a-z2-7]{12})\.([A-Za-z0-9_-]{43})$`)
)

// ErrInvalidAPIKey means what was given is not a Multifactor API key.
var ErrInvalidAPIKey = errors.New("that is not a Multifactor API key: a key starts with mf_; copy it again from the console's API keys page")

// ErrNoAPIKey means no key was given and MULTIFACTOR_API_KEY is not set.
var ErrNoAPIKey = errors.New("no API key: pass WithAPIKey, or set MULTIFACTOR_API_KEY")

// APIKey is an API key as the SDK holds it. Every call sends
// Sent, `mf_<id>.<sent half>`, and nothing more: the kept half never leaves
// the developer's server, and a whole key is never sent.
type APIKey struct {
	// ID is the key's short id, safe to show.
	ID string
	// Sent is what every call sends.
	Sent string
	kept string
}

// HasKeptHalf says whether the SDK was given the whole key, which opens the
// app's secret, and not only its sent part.
func (k APIKey) HasKeptHalf() bool { return k.kept != "" }

// String never shows the key's halves.
func (k APIKey) String() string { return "mf_" + k.ID + ".…" }

// ParseAPIKey reads a key as given.
func ParseAPIKey(value string) (APIKey, error) {
	key := strings.TrimSpace(value)
	if m := wholeKey.FindStringSubmatch(key); m != nil {
		return APIKey{ID: m[1], Sent: "mf_" + m[1] + "." + m[2], kept: m[3]}, nil
	}
	if m := sentPart.FindStringSubmatch(key); m != nil {
		return APIKey{ID: m[1], Sent: "mf_" + m[1] + "." + m[2]}, nil
	}
	return APIKey{}, ErrInvalidAPIKey
}

// Error is an answer from the API that is not a success: the API's code, its
// sentence, and the code's entry on the errors page. 402 and 429
// add which limit, the count now, what is allowed, and when it starts again;
// 429 also gives Retry-After.
type Error struct {
	Status     int
	Code       string
	Message    string
	DocsURL    string
	Limit      string
	Used       *int
	Allowed    *int
	ResetsAt   string
	RetryAfter *time.Duration
	// Body is the whole `error` object the API answered.
	Body map[string]any
}

func (e *Error) Error() string {
	return fmt.Sprintf("%s (%s: %s)", e.Message, e.Code, e.DocsURL)
}

// ConnectionError means the API could not be reached, or did not answer in time.
type ConnectionError struct {
	BaseURL string
	Err     error
}

func (e *ConnectionError) Error() string {
	return "could not reach the Multifactor API at " + e.BaseURL + ": " + e.Err.Error()
}

func (e *ConnectionError) Unwrap() error { return e.Err }

func errorFromResponse(status int, body []byte, retryAfter string) *Error {
	wait := parseRetryAfter(retryAfter)
	var parsed struct {
		Error map[string]any `json:"error"`
	}
	if json.Unmarshal(body, &parsed) == nil && parsed.Error != nil {
		code, okCode := parsed.Error["code"].(string)
		message, okMessage := parsed.Error["message"].(string)
		if okCode && okMessage {
			docs, ok := parsed.Error["docs_url"].(string)
			if !ok {
				docs = errorsPage + "#" + code
			}
			out := &Error{Status: status, Code: code, Message: message, DocsURL: docs, RetryAfter: wait, Body: parsed.Error}
			out.Limit, _ = parsed.Error["limit"].(string)
			out.ResetsAt, _ = parsed.Error["resets_at"].(string)
			out.Used = intOf(parsed.Error["used"])
			out.Allowed = intOf(parsed.Error["allowed"])
			return out
		}
	}
	code, docs := "http_"+strconv.Itoa(status), errorsPage
	if status == http.StatusTooManyRequests {
		// One IP address that calls too often is refused before the API, which
		// can then add no code.
		code, docs = "rate_limited", errorsPage+"#rate_limited"
	}
	return &Error{
		Status:     status,
		Code:       code,
		Message:    fmt.Sprintf("The API answered %d without an error of its own.", status),
		DocsURL:    docs,
		RetryAfter: wait,
	}
}

func intOf(value any) *int {
	if number, ok := value.(float64); ok {
		n := int(number)
		return &n
	}
	return nil
}

func parseRetryAfter(value string) *time.Duration {
	if value == "" {
		return nil
	}
	if seconds, err := strconv.ParseFloat(value, 64); err == nil && seconds >= 0 {
		wait := time.Duration(seconds * float64(time.Second))
		return &wait
	}
	if at, err := http.ParseTime(value); err == nil {
		wait := max(time.Until(at), 0)
		return &wait
	}
	return nil
}

// Option sets up a Client.
type Option func(*settings)

type settings struct {
	apiKey     string
	baseURL    string
	httpClient *http.Client
	maxRetries int
	timeout    time.Duration
}

// WithAPIKey gives the app's API key. Without it, MULTIFACTOR_API_KEY.
func WithAPIKey(key string) Option { return func(s *settings) { s.apiKey = key } }

// WithBaseURL gives the API's address, with or without its `/v1`. Without it,
// MULTIFACTOR_API_URL, else https://api.multifactor.com/v1.
func WithBaseURL(address string) Option { return func(s *settings) { s.baseURL = address } }

// WithHTTPClient gives the http.Client the calls go through.
func WithHTTPClient(client *http.Client) Option {
	return func(s *settings) { s.httpClient = client }
}

// WithMaxRetries sets how often a call that failed on the way, or was asked
// to wait, is sent again: 2 by default.
func WithMaxRetries(n int) Option { return func(s *settings) { s.maxRetries = n } }

// WithTimeout sets how long one try may take: 60 seconds by default.
func WithTimeout(d time.Duration) Option { return func(s *settings) { s.timeout = d } }

// RequestOption sets up one call.
type RequestOption func(*requestSettings)

type requestSettings struct{ idempotencyKey string }

// WithIdempotencyKey gives the retry key of a call that makes something. One
// is made when it is left out.
func WithIdempotencyKey(key string) RequestOption {
	return func(s *requestSettings) { s.idempotencyKey = key }
}

// Ptr gives a pointer to a value: for the optional fields and parameters.
func Ptr[T any](value T) *T { return &value }

type apiClient struct {
	key        APIKey
	baseURL    string
	http       *http.Client
	maxRetries int
}

type requestSpec struct {
	method     string
	path       string
	query      url.Values
	body       any
	idempotent bool
}

// APIOrigin is the address calls are made under: the given one without a
// trailing `/` or `/v1`, since each call's path starts with its version.
func APIOrigin(address string) string {
	return strings.TrimSuffix(strings.TrimRight(address, "/"), "/v1")
}

func newAPIClient(options []Option) (*apiClient, error) {
	s := settings{maxRetries: 2, timeout: 60 * time.Second}
	for _, option := range options {
		option(&s)
	}
	if s.apiKey == "" {
		s.apiKey = os.Getenv("MULTIFACTOR_API_KEY")
	}
	if s.apiKey == "" {
		return nil, ErrNoAPIKey
	}
	key, err := ParseAPIKey(s.apiKey)
	if err != nil {
		return nil, err
	}
	if s.baseURL == "" {
		s.baseURL = os.Getenv("MULTIFACTOR_API_URL")
	}
	if s.baseURL == "" {
		s.baseURL = DefaultAPIURL
	}
	if s.httpClient == nil {
		s.httpClient = &http.Client{Timeout: s.timeout}
	}
	return &apiClient{key: key, baseURL: APIOrigin(s.baseURL), http: s.httpClient, maxRetries: s.maxRetries}, nil
}

func newRetryKey() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func addQuery[T any](query url.Values, name string, value *T) {
	if value != nil {
		query.Set(name, fmt.Sprint(*value))
	}
}

// do sends one call and reads its answer into out (when out is not nil).
func (c *apiClient) do(ctx context.Context, spec requestSpec, out any, opts []RequestOption) error {
	var rs requestSettings
	for _, opt := range opts {
		opt(&rs)
	}
	retryKey := ""
	if spec.idempotent {
		retryKey = rs.idempotencyKey
		if retryKey == "" {
			retryKey = newRetryKey()
		}
	}
	var payload []byte
	if spec.body != nil {
		var err error
		if payload, err = json.Marshal(spec.body); err != nil {
			return err
		}
	}
	address := c.baseURL + spec.path
	if encoded := spec.query.Encode(); encoded != "" {
		address += "?" + encoded
	}
	// Safe to send again: a read, a removal, or a call with a retry key.
	safe := spec.method == http.MethodGet || spec.method == http.MethodDelete || retryKey != ""
	for attempt := 0; ; attempt++ {
		var body io.Reader
		if payload != nil {
			body = bytes.NewReader(payload)
		}
		request, err := http.NewRequestWithContext(ctx, spec.method, address, body)
		if err != nil {
			return err
		}
		request.Header.Set("Accept", "application/json")
		request.Header.Set("Authorization", "Bearer "+c.key.Sent)
		request.Header.Set("User-Agent", "multifactor-go/"+Version)
		if payload != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		if retryKey != "" {
			request.Header.Set("Idempotency-Key", retryKey)
		}
		response, err := c.http.Do(request)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if safe && attempt < c.maxRetries {
				sleep(ctx, backoff(attempt))
				continue
			}
			return &ConnectionError{BaseURL: c.baseURL, Err: err}
		}
		data, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil {
			return &ConnectionError{BaseURL: c.baseURL, Err: err}
		}
		if response.StatusCode >= 200 && response.StatusCode < 300 {
			if out == nil || len(data) == 0 {
				return nil
			}
			return json.Unmarshal(data, out)
		}
		apiError := errorFromResponse(response.StatusCode, data, response.Header.Get("Retry-After"))
		wait, again := c.retryWait(apiError, safe, attempt)
		if !again {
			return apiError
		}
		sleep(ctx, wait)
	}
}

func (c *apiClient) retryWait(err *Error, safe bool, attempt int) (time.Duration, bool) {
	if attempt >= c.maxRetries {
		return 0, false
	}
	if err.Status == http.StatusTooManyRequests {
		// A refused call changed nothing, so it is always safe to send again,
		// when the wait is short enough to be worth it.
		wait := backoff(attempt)
		if err.RetryAfter != nil {
			wait = *err.RetryAfter
		}
		return wait, wait <= time.Minute
	}
	if safe && (err.Status == 502 || err.Status == 503 || err.Status == 504) {
		return backoff(attempt), true
	}
	return 0, false
}

func backoff(attempt int) time.Duration {
	base := min(8*time.Second, 500*time.Millisecond<<attempt)
	return base/2 + time.Duration(mathrand.Int64N(int64(base/2)+1))
}

func sleep(ctx context.Context, d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

// Page is one page of a list call.
type Page[T any] struct {
	Data       []T     `json:"data"`
	NextCursor *string `json:"next_cursor"`
	fetch      func(ctx context.Context, cursor string) (*Page[T], error)
}

// HasNextPage says whether another page follows this one.
func (p *Page[T]) HasNextPage() bool { return p.NextCursor != nil && *p.NextCursor != "" }

// ErrLastPage means NextPage was asked of the last page.
var ErrLastPage = errors.New("this is the last page")

// NextPage reads the page after this one.
func (p *Page[T]) NextPage(ctx context.Context) (*Page[T], error) {
	if !p.HasNextPage() {
		return nil, ErrLastPage
	}
	return p.fetch(ctx, *p.NextCursor)
}

// All gives every item of the list, this page and every one after it.
func (p *Page[T]) All(ctx context.Context) iter.Seq2[T, error] {
	return func(yield func(T, error) bool) {
		page := p
		for {
			for _, item := range page.Data {
				if !yield(item, nil) {
					return
				}
			}
			if !page.HasNextPage() {
				return
			}
			next, err := page.NextPage(ctx)
			if err != nil {
				var zero T
				yield(zero, err)
				return
			}
			page = next
		}
	}
}

func listPage[T any](ctx context.Context, c *apiClient, spec requestSpec, opts []RequestOption) (*Page[T], error) {
	var fetch func(ctx context.Context, cursor string) (*Page[T], error)
	fetch = func(ctx context.Context, cursor string) (*Page[T], error) {
		asked := spec
		asked.query = url.Values{}
		for name, values := range spec.query {
			asked.query[name] = values
		}
		if cursor != "" {
			asked.query.Set("cursor", cursor)
		}
		page := &Page[T]{}
		if err := c.do(ctx, asked, page, opts); err != nil {
			return nil, err
		}
		page.fetch = fetch
		return page, nil
	}
	return fetch(ctx, "")
}
