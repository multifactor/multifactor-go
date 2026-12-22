package multifactor

import (
	"context"
	"errors"
	"sync"
)

// Client has every call of the API, by resource (Resources, generated from
// the document), and makes by itself what only the API key's kept half can:
// a portal's two halves, and a session's link, keyed code and start token. An
// app never needs the command to do any of it.
type Client struct {
	Resources
	// Portals makes a portal with its halves; the generated call is
	// Portals.PortalsResource.
	Portals *Portals
	// Sessions starts a session by itself; the generated call is
	// Sessions.SessionsResource.
	Sessions *Sessions
	api      *apiClient
}

// New makes a client. Without options it reads MULTIFACTOR_API_KEY, and calls
// https://api.multifactor.com/v1 or MULTIFACTOR_API_URL.
func New(options ...Option) (*Client, error) {
	api, err := newAPIClient(options)
	if err != nil {
		return nil, err
	}
	resources := newResources(api)
	secrets := &appSecrets{api: api, accounts: resources.Accounts, opened: map[int][]byte{}}
	return &Client{
		Resources: resources,
		Portals:   &Portals{PortalsResource: resources.Portals, secrets: secrets},
		Sessions:  &Sessions{SessionsResource: resources.Sessions, secrets: secrets, accounts: resources.Accounts},
		api:       api,
	}, nil
}

// APIKey is the key as this client holds it.
func (c *Client) APIKey() APIKey { return c.api.key }

// appSecrets opens the app's secret: our API hands each key
// its locked copy of every version, and the SDK opens one with the key's kept
// half, which never leaves this process. It is kept in memory only.
type appSecrets struct {
	api      *apiClient
	accounts *AccountsResource
	mu       sync.Mutex
	locks    *SecretLocks
	opened   map[int][]byte
}

func (s *appSecrets) forget() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.locks = nil
	clear(s.opened)
}

func (s *appSecrets) read(ctx context.Context, again bool) (*SecretLocks, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.locks == nil || again {
		locks, err := s.accounts.SecretLocks(ctx)
		if err != nil {
			return nil, err
		}
		s.locks = locks
	}
	return s.locks, nil
}

func (s *appSecrets) current(ctx context.Context) (string, int, []byte, error) {
	locks, err := s.read(ctx, false)
	if err != nil {
		return "", 0, nil, err
	}
	secret, err := s.version(ctx, locks.SecretVersion)
	return locks.App, locks.SecretVersion, secret, err
}

func (s *appSecrets) version(ctx context.Context, version int) ([]byte, error) {
	s.mu.Lock()
	opened, ok := s.opened[version]
	s.mu.Unlock()
	if ok {
		return opened, nil
	}
	if !s.api.key.HasKeptHalf() {
		return nil, errors.New("this call needs the whole API key, with its kept half: the SDK uses that half to open the app's secret, and never sends it")
	}
	find := func(locks *SecretLocks) *SecretLocksLock {
		for i := range locks.Locks {
			if locks.Locks[i].Version == version {
				return &locks.Locks[i]
			}
		}
		return nil
	}
	locks, err := s.read(ctx, false)
	if err != nil {
		return nil, err
	}
	entry := find(locks)
	if entry == nil {
		// A version made since the locks were read: read them once more.
		if locks, err = s.read(ctx, true); err != nil {
			return nil, err
		}
		entry = find(locks)
	}
	if entry == nil {
		return nil, refuse("malformed", "This key holds no lock for that version of the app's secret.")
	}
	secret, err := openAppSecret(locks.App, locks.Key, s.api.key.kept, envelopeOf(entry.Lock))
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.opened[version] = secret
	s.mu.Unlock()
	return secret, nil
}

func envelopeOf(locked Locked) Envelope {
	return Envelope{M: locked.M, IV: locked.IV, CT: locked.Ct}
}

func lockedOf(envelope Envelope) Locked {
	return Locked{M: envelope.M, IV: envelope.IV, Ct: envelope.CT}
}

func secretReplaced(err error) bool {
	var apiError *Error
	return errors.As(err, &apiError) && apiError.Code == "secret_replaced"
}

// Portals holds the portal calls, and makes a portal with its halves.
type Portals struct {
	*PortalsResource
	secrets *appSecrets
}

// CreatedPortal is a portal, and the page's half for the developer's page to
// hand the window. A phone portal's halves both went to our API, so it has none.
type CreatedPortal struct {
	Portal
	PageHalf *string `json:"page_half"`
}

// Create makes a portal: the SDK picks its n, derives its two halves from the
// app's current secret, and sends our API its half (both, for a phone portal).
// It fills N, APIHalf, PageHalf and SecretVersion itself; any given are
// replaced.
func (p *Portals) Create(ctx context.Context, body *CreatePortal, opts ...RequestOption) (*CreatedPortal, error) {
	given := CreatePortal{}
	if body != nil {
		given = *body
	}
	phone := given.Form != nil && *given.Form == CreatePortalFormPhone
	for attempt := 0; ; attempt++ {
		_, version, secret, err := p.secrets.current(ctx)
		if err != nil {
			return nil, err
		}
		n := newPortalSalt()
		h, err := portalHalves(secret, n)
		if err != nil {
			return nil, err
		}
		sent := given
		sent.N = n
		sent.APIHalf = h.api
		sent.SecretVersion = version
		sent.PageHalf = nil
		if phone {
			sent.PageHalf = Ptr(h.page)
		}
		options := opts
		if attempt > 0 {
			// A new body is a new call: it carries a retry key of its own.
			options = nil
		}
		portal, err := p.PortalsResource.Create(ctx, &sent, options...)
		if err != nil {
			if attempt == 0 && secretReplaced(err) {
				p.secrets.forget()
				continue
			}
			return nil, err
		}
		created := &CreatedPortal{Portal: *portal}
		if !phone {
			created.PageHalf = Ptr(h.page)
		}
		return created, nil
	}
}

// Sessions holds the session calls, and starts a session by itself.
type Sessions struct {
	*SessionsResource
	secrets  *appSecrets
	accounts *AccountsResource
}

// Start starts a session on a connected account: one visit, by one browser.
// The SDK opens the share with the halves of its own version of
// the app's secret, makes the session's link and key itself (our API never
// sees the key), proves the start with the share's keyed code,
// and sends the start token of the app's current secret. It fills Link, Code,
// SecretVersion and StartToken itself.
func (s *Sessions) Start(ctx context.Context, body *StartSession, opts ...RequestOption) (*StartedSession, error) {
	if body == nil || body.Account == "" {
		return nil, errors.New("a session needs an account")
	}
	given := *body
	account, err := s.accounts.Get(ctx, given.Account)
	if err != nil {
		return nil, err
	}
	shareSecret, err := s.secrets.version(ctx, account.SecretVersion)
	if err != nil {
		return nil, err
	}
	h, err := portalHalves(shareSecret, account.N)
	if err != nil {
		return nil, err
	}
	shareKey, err := openShareKey(h, envelopeOf(account.ShareKey))
	if err != nil {
		return nil, err
	}
	codeKey, err := sessionCodeKey(h)
	if err != nil {
		return nil, err
	}
	mode := StartSessionModeBrowser
	if given.Mode != nil {
		mode = *given.Mode
	}
	for attempt := 0; ; attempt++ {
		link, err := newSessionLink(shareKey, "", nil, nil)
		if err != nil {
			return nil, err
		}
		start := startLink{ID: link.ID, Verifier: link.Verifier, Wrapped: link.Wrapped}
		code, err := sessionCode(codeKey, account.ID, start, string(mode), 0, "")
		if err != nil {
			return nil, err
		}
		appID, version, secret, err := s.secrets.current(ctx)
		if err != nil {
			return nil, err
		}
		token, err := startToken(secret, appID)
		if err != nil {
			return nil, err
		}
		sent := given
		sent.Mode = Ptr(mode)
		sent.Link = StartSessionLink{ID: start.ID, Verifier: start.Verifier, Wrapped: lockedOf(start.Wrapped)}
		sent.Code = KeyedCode{At: int(code.At), Nonce: code.Nonce, MAC: code.MAC}
		sent.SecretVersion = version
		sent.StartToken = token
		options := opts
		if attempt > 0 {
			// A new body is a new call: it carries a retry key of its own.
			options = nil
		}
		session, err := s.SessionsResource.Start(ctx, &sent, options...)
		if err != nil {
			if attempt == 0 && secretReplaced(err) {
				s.secrets.forget()
				continue
			}
			return nil, err
		}
		return &StartedSession{Session: *session, key: link.Key, sessions: s.SessionsResource}, nil
	}
}
