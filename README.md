go get github.com/multifactor/multifactor-go

# Multifactor for Go

People share their online accounts with your app through Multifactor, and your AI agent uses them in short sessions, without ever seeing a password. This module is the SDK for Go, `github.com/multifactor/multifactor-go`, package `multifactor`.

It supports Go 1.26 and 1.27: every version that Go's makers still support. It uses only the standard library.

## Your key

The SDK reads your app's API key from `MULTIFACTOR_API_KEY`, or takes it as `multifactor.WithAPIKey(...)`. It sends only the key's first half; the second half stays on your server.

## Ask someone to share an account

```go
import multifactor "github.com/multifactor/multifactor-go"

client, err := multifactor.New()
if err != nil {
	return err
}

// On your server: a portal for one person, and the half your page hands the window.
portal, err := client.Portals.Create(ctx, &multifactor.CreatePortal{
	Services: []string{"amazon.com"},
	Access:   multifactor.Ptr(multifactor.AccessFull),
})
```

## Start a session

```go
session, err := client.Sessions.Start(ctx, &multifactor.StartSession{Account: "acc_Q3mZ8vT1sB6n"})
if err != nil {
	return err
}
defer session.End(ctx)

// A browser tool sets the session's cookie on its address, then opens the address.
cookie := session.Cookie() // __Host-plx-session-sync-key, for session.Host()
```

A tool that keeps no cookies sends `session.Header()` with every request; a tool that can only open an address and type opens `session.Address` and types `session.Key()`. A session is one visit, by one browser: if the address refuses your browser, `session.EndIfClaimed(ctx)` ends the session and returns a `*multifactor.SessionClaimedError` with the IP address and the browser of whoever opened it first. It lasts an hour unless you ask for longer, and 24 hours at most.

## Every call

Every call of the API is a method, by resource: `Services`, `Portals`, `Accounts`, `Sessions`, `WebhookEndpoints`, `WebhookDeliveries`, `Events`, and `Usage`. Long lists come a page at a time; `All` reads them all:

```go
page, err := client.Accounts.List(ctx, nil)
if err != nil {
	return err
}
for account, err := range page.All(ctx) {
	if err != nil {
		return err
	}
	fmt.Println(account.ID, account.Status)
}
```

Every call that makes something carries a retry key; pass `multifactor.WithIdempotencyKey(...)` to choose it. Every error the API answers is a `*multifactor.Error` with its `Code`, its sentence, and its `DocsURL`.

## Check a webhook

```go
event, err := multifactor.VerifyWebhookRequest(request, "whsec_...")
```

It refuses a delivery whose signature does not match, or that is more than five minutes old.

## More

The docs: https://multifactor.com/docs. The API's address is `https://api.multifactor.com/v1`; set `MULTIFACTOR_API_URL` to call another.

MIT licence.
