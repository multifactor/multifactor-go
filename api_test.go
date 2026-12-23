package multifactor

// The SDK against the real API, on the stack that
// sdks/test-stack.mjs boots: MULTIFACTOR_TEST_API_URL and
// MULTIFACTOR_TEST_API_KEY. No mocks: every request reaches the real API
// Worker and a real Postgres. A RoundTripper wrapped around the real one
// records what each request carried, so the test can say no call ever sent
// the key's kept half.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

type recorder struct {
	mu       sync.Mutex
	requests []*http.Request
	bodies   [][]byte
}

func (r *recorder) RoundTrip(request *http.Request) (*http.Response, error) {
	var body []byte
	if request.Body != nil {
		body, _ = io.ReadAll(request.Body)
		request.Body = io.NopCloser(bytes.NewReader(body))
	}
	r.mu.Lock()
	r.requests = append(r.requests, request)
	r.bodies = append(r.bodies, body)
	r.mu.Unlock()
	return http.DefaultTransport.RoundTrip(request)
}

// skip skips a test, unless MULTIFACTOR_TEST_NO_SKIPS is set: then every
// test must run.
func skip(t *testing.T, message string) {
	t.Helper()
	if os.Getenv("MULTIFACTOR_TEST_NO_SKIPS") != "" {
		t.Fatal(message + ": MULTIFACTOR_TEST_NO_SKIPS is set, so every test runs")
	}
	t.Skip(message)
}

// need gives the test stack's values (npm run sdks:test-stack). Its address
// and key must be there in CI, where the job starts the stack. A value it
// gives only once another part has landed (a connected account, the webhook
// inbox) skips the test.
func need(t *testing.T, names ...string) []string {
	t.Helper()
	values := make([]string, len(names))
	var missing []string
	always := false
	for i, name := range names {
		values[i] = os.Getenv(name)
		if values[i] == "" {
			missing = append(missing, name)
			always = always || name == "MULTIFACTOR_TEST_API_URL" || name == "MULTIFACTOR_TEST_API_KEY"
		}
	}
	if len(missing) > 0 {
		message := "needs " + strings.Join(missing, ", ") + " from the test stack (npm run sdks:test-stack)"
		if always && os.Getenv("CI") != "" {
			t.Fatal(message + ": the job starts the stack")
		}
		skip(t, message)
	}
	return values
}

// built is a call to a route this branch may not serve yet: `not_implemented` skips.
func built(t *testing.T, route string, err error) {
	t.Helper()
	var refusal *Error
	if errors.As(err, &refusal) && refusal.Code == "not_implemented" {
		skip(t, route+" answers not_implemented on this branch")
	}
}

func stack(t *testing.T) (string, string) {
	t.Helper()
	values := need(t, "MULTIFACTOR_TEST_API_URL", "MULTIFACTOR_TEST_API_KEY")
	return values[0], values[1]
}

func recordedClient(t *testing.T, key string, more ...Option) (*Client, *recorder) {
	address, _ := stack(t)
	r := &recorder{}
	options := append([]Option{WithAPIKey(key), WithBaseURL(address), WithMaxRetries(0), WithHTTPClient(&http.Client{Transport: r, Timeout: time.Minute})}, more...)
	client, err := New(options...)
	if err != nil {
		t.Fatal(err)
	}
	return client, r
}

// onlyTheSentPart: no request carried the key's kept half; each sent
// `mf_<id>.<sent half>`.
func onlyTheSentPart(t *testing.T, r *recorder, key string) {
	t.Helper()
	parsed, _ := ParseAPIKey(key)
	if len(r.requests) == 0 {
		t.Fatal("no request was made")
	}
	for i, request := range r.requests {
		if got := request.Header.Get("Authorization"); got != "Bearer "+parsed.Sent {
			t.Errorf("a request sent %q as its key", strings.SplitN(got, ".", 2)[0])
		}
		if strings.Contains(request.URL.String(), parsed.kept) || bytes.Contains(r.bodies[i], []byte(parsed.kept)) {
			t.Error("a request carried the key's kept half")
		}
		for _, values := range request.Header {
			for _, value := range values {
				if strings.Contains(value, parsed.kept) {
					t.Error("a request's header carried the key's kept half")
				}
			}
		}
	}
}

func TestEveryCallReachesItsRouteWithTheOneErrorShape(t *testing.T) {
	_, key := stack(t)
	client, r := recordedClient(t, key)
	ctx := context.Background()
	for _, call := range generatedCalls {
		err := call.invoke(ctx, client)
		var refusal *Error
		if errors.As(err, &refusal) {
			if refusal.Message == "There is no such call." {
				t.Errorf("%s: no route", call.operationID)
			}
			if refusal.DocsURL != errorsPage+"#"+refusal.Code {
				t.Errorf("%s: docs link %q", call.operationID, refusal.DocsURL)
			}
		} else if err != nil {
			t.Errorf("%s: %v", call.operationID, err)
		}
	}
	reached := map[string]bool{}
	for _, request := range r.requests {
		reached[request.Method+" "+request.URL.Path] = true
	}
	for _, call := range generatedCalls {
		path := call.route
		for name, id := range exampleIDs {
			path = strings.ReplaceAll(path, "{"+name+"}", id)
		}
		if !reached[call.httpMethod+" "+path] {
			t.Errorf("%s never reached %s %s", call.operationID, call.httpMethod, path)
		}
	}
	onlyTheSentPart(t, r, key)
}

func TestAListComesAPageAtATime(t *testing.T) {
	_, key := stack(t)
	client, r := recordedClient(t, key)
	ctx := context.Background()
	// The stack's own catalog of services, which every page of one list reads.
	whole, err := client.Services.List(ctx, &ServicesListParams{Limit: Ptr(100)})
	if err != nil {
		t.Fatal(err)
	}
	if len(whole.Data) < 2 {
		t.Fatalf("the stack lists %d services; two pages of one need two", len(whole.Data))
	}
	first, err := client.Services.List(ctx, &ServicesListParams{Limit: Ptr(1)})
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Data) != 1 || !first.HasNextPage() {
		t.Fatalf("the first page has %d items, a next page: %v", len(first.Data), first.HasNextPage())
	}
	var ids []string
	seen := map[string]bool{}
	for service, err := range first.All(ctx) {
		if err != nil {
			t.Fatal(err)
		}
		if seen[service.ID] {
			t.Errorf("%s came twice", service.ID)
		}
		seen[service.ID] = true
		ids = append(ids, service.ID)
	}
	for i, service := range whole.Data {
		if i >= len(ids) || ids[i] != service.ID {
			t.Fatalf("page by page %v, in one page %d services", ids, len(whole.Data))
		}
	}
	onlyTheSentPart(t, r, key)
}

func TestTheSameRetryKeyGivesTheSameAnswer(t *testing.T) {
	_, key := stack(t)
	client, r := recordedClient(t, key)
	ctx := context.Background()
	retryKey := newRetryKey()
	body := &CreateWebhookEndpoint{URL: "https://retry-" + retryKey[:8] + ".example.com/hooks"}
	first, err := client.WebhookEndpoints.Create(ctx, body, WithIdempotencyKey(retryKey))
	built(t, "POST /v1/webhook_endpoints", err)
	if err != nil {
		t.Fatal(err)
	}
	again, err := client.WebhookEndpoints.Create(ctx, body, WithIdempotencyKey(retryKey))
	if err != nil {
		t.Fatal(err)
	}
	other, err := client.WebhookEndpoints.Create(ctx, body)
	if err != nil {
		t.Fatal(err)
	}
	defer client.WebhookEndpoints.Delete(ctx, first.ID)
	defer client.WebhookEndpoints.Delete(ctx, other.ID)
	if again.ID != first.ID || other.ID == first.ID {
		t.Errorf("first %s, again %s, other %s", first.ID, again.ID, other.ID)
	}
	var keys []string
	for _, request := range r.requests {
		if request.Method == http.MethodPost {
			keys = append(keys, request.Header.Get("Idempotency-Key"))
		}
	}
	if len(keys) != 3 || keys[0] != retryKey || keys[1] != retryKey || keys[2] == "" || keys[2] == retryKey {
		t.Errorf("retry keys sent: %v", keys)
	}
}

func TestAnUnknownIDIsAnErrorWithTheAPIsCodeSentenceAndDocsLink(t *testing.T) {
	_, key := stack(t)
	client, _ := recordedClient(t, key)
	_, err := client.Services.Get(context.Background(), exampleIDs["service_id"])
	var refusal *Error
	if !errors.As(err, &refusal) || refusal.Status != 404 || refusal.Code != "not_found" || refusal.DocsURL != errorsPage+"#not_found" {
		t.Fatalf("got %v", err)
	}
	if !strings.Contains(refusal.Error(), "(not_found: "+errorsPage+"#not_found)") {
		t.Errorf("message %q", refusal.Error())
	}
}

func TestAKeyOurAPINeverMadeIsUnauthorized(t *testing.T) {
	stack(t)
	half := func() string {
		b := make([]byte, 32)
		_, _ = rand.Read(b)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	client, _ := recordedClient(t, "mf_"+randomBase32(12)+"."+half()+"."+half())
	_, err := client.Services.List(context.Background(), nil)
	var refusal *Error
	if !errors.As(err, &refusal) || refusal.Status != 401 || refusal.Code != "unauthorized" {
		t.Fatalf("got %v", err)
	}
}

func TestACallThatCloudflareRefusesForItsIPAddressIsRateLimitedToo(t *testing.T) {
	_, key := stack(t)
	address := need(t, "MULTIFACTOR_TEST_LIMITED_URL")[0]
	client, _ := recordedClient(t, key, WithBaseURL(address))
	_, err := client.Services.List(context.Background(), nil)
	var refusal *Error
	if !errors.As(err, &refusal) || refusal.Status != 429 || refusal.Code != "rate_limited" || refusal.DocsURL != errorsPage+"#rate_limited" {
		t.Fatalf("got %v", err)
	}
	if refusal.RetryAfter == nil || *refusal.RetryAfter != time.Minute {
		t.Errorf("retry after %v", refusal.RetryAfter)
	}
}

func TestAPortalIsMadeWithItsHalvesByTheSDKAlone(t *testing.T) {
	_, key := stack(t)
	client, r := recordedClient(t, key)
	ctx := context.Background()
	portal, err := client.Portals.Create(ctx, &CreatePortal{Purpose: Ptr(CreatePortalPurposeConnect), Access: Ptr(AccessReadOnly)})
	built(t, "POST /v1/portals", err)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Portals.Cancel(ctx, portal.ID)
	if !strings.HasPrefix(portal.ID, "prt_") || portal.PageHalf == nil || len(*portal.PageHalf) != 43 {
		t.Fatalf("portal %+v", portal)
	}
	for i, request := range r.requests {
		if request.URL.Path == "/v1/portals" {
			var sent map[string]any
			_ = json.Unmarshal(r.bodies[i], &sent)
			if sent["n"] == nil || sent["api_half"] == nil || sent["secret_version"] == nil || sent["page_half"] != nil {
				t.Errorf("sent %v", sent)
			}
		}
	}
	onlyTheSentPart(t, r, key)
}

func TestASessionStartsFromTheSDKAlone(t *testing.T) {
	_, key := stack(t)
	account := need(t, "MULTIFACTOR_TEST_ACCOUNT")[0]
	// The start waits out the API's limit on new sessions a minute (5 per
	// account), as the SDK does by default (Retry-After): the job runs this
	// suite more than once, back to back, on the stack's one account.
	client, r := recordedClient(t, key, WithMaxRetries(2))
	ctx := context.Background()
	session, err := client.Sessions.Start(ctx, &StartSession{Account: account})
	built(t, "POST /v1/sessions", err)
	if err != nil {
		t.Fatal(err)
	}
	// However the test ends, the session ends, so none is left running on the
	// stack's one account. Ending an ended session changes nothing.
	t.Cleanup(func() { _, _ = session.End(context.Background()) })
	if len(session.Key()) != 64 || !strings.HasPrefix(session.ID, "ses_") || session.Host() == "" {
		t.Errorf("session %s, key of %d, host %q", session.ID, len(session.Key()), session.Host())
	}
	if cookie := session.Cookie(); cookie.Name != SessionCookie || cookie.Value != session.Key() || !cookie.Secure || !cookie.HttpOnly || cookie.Path != "/" || cookie.Domain != "" {
		t.Errorf("cookie %+v", cookie)
	}
	if name, value := session.Header(); name != SessionHeader || value != session.Key() {
		t.Errorf("header %s", name)
	}
	encoded, _ := json.Marshal(session)
	if bytes.Contains(encoded, []byte(session.Key())) {
		t.Error("the session's JSON holds its key")
	}
	for i := range r.requests {
		if bytes.Contains(r.bodies[i], []byte(session.Key())) {
			t.Error("our API saw the session's key")
		}
	}
	ended, err := session.End(ctx)
	if err != nil || ended.Status != SessionStatusEnded {
		t.Errorf("end: %v %v", ended, err)
	}
	onlyTheSentPart(t, r, key)
}

func TestAWebhookFromTheRealSenderIsAcceptedAndRefusedOnceOld(t *testing.T) {
	_, key := stack(t)
	values := need(t, "MULTIFACTOR_TEST_WEBHOOK_INBOX", "MULTIFACTOR_TEST_WEBHOOK_URL")
	inbox, hookURL := values[0], values[1]
	client, _ := recordedClient(t, key)
	ctx := context.Background()
	endpoint, err := client.WebhookEndpoints.Create(ctx, &CreateWebhookEndpoint{URL: hookURL})
	built(t, "POST /v1/webhook_endpoints", err)
	if err != nil {
		t.Fatal(err)
	}
	defer client.WebhookEndpoints.Delete(ctx, endpoint.ID)
	delivery, err := client.WebhookEndpoints.Test(ctx, endpoint.ID)
	if err != nil {
		t.Fatal(err)
	}
	type received struct {
		Headers map[string]string `json:"headers"`
		Body    string            `json:"body"`
	}
	var found *received
	for range 60 {
		answer, err := http.Get(inbox)
		if err == nil {
			var items []received
			_ = json.NewDecoder(answer.Body).Decode(&items)
			answer.Body.Close()
			for i := range items {
				if strings.Contains(items[i].Body, delivery.Event) {
					found = &items[i]
				}
			}
		}
		if found != nil {
			break
		}
		time.Sleep(time.Second)
	}
	if found == nil {
		t.Fatal("the stack's sender delivered nothing")
	}
	headers := http.Header{}
	for name, value := range found.Headers {
		headers.Set(name, value)
	}
	var at int64
	fmt.Sscan(headers.Get("webhook-timestamp"), &at)
	event, err := verifyWebhookAt([]byte(found.Body), headers, at+1, endpoint.Secret)
	if err != nil || event.ID != delivery.Event {
		t.Fatalf("the real delivery: %v %v", event, err)
	}
	if _, err := verifyWebhookAt([]byte(found.Body), headers, at+301, endpoint.Secret); err == nil || err.(*WebhookError).Code != "too_old" {
		t.Errorf("six minutes later: %v", err)
	}
}
