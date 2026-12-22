package multifactor

// The developer platform's cryptography, by hand: the same
// steps as the shared module, which its shared cases pin and every SDK runs
// unchanged. Symmetric only, from the standard library:
// AES-256-GCM, HKDF-SHA-384, HMAC-SHA-384 and SHA-384, with SHA-256 where an
// older format fixes it (Parallax's link format, Standard Webhooks). No
// public-key code.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"hash"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	platformV1        = "multifactor.platform.v1"
	labelAppSecret    = platformV1 + " app-secret"
	labelPageHalf     = platformV1 + " page-half"
	labelAPIHalf      = platformV1 + " api-half"
	labelShareLock    = platformV1 + " share-lock"
	labelSessionCode  = platformV1 + " session-code"
	labelStartToken   = platformV1 + " start-token"
	sessionCodeV1     = "multifactor.session.v1"
	methodAES256GCM   = "mf.v1.aes256gcm"
	secretBytes       = 32
	codeKeyBytes      = 48
	ivBytes           = 12
	webhookTolerance  = 5 * 60
	parallaxDomain    = "parallax-session-sync/v1"
	base32Lower       = "abcdefghijklmnopqrstuvwxyz234567"
	webhookSecretHead = "whsec_"
)

var (
	base64URLText = regexp.MustCompile(`^[A-Za-z0-9_-]*$`)
	lowerHex      = regexp.MustCompile(`^(?:[0-9a-f]{2})*$`)
	keyIDPattern  = regexp.MustCompile(`^[a-z2-7]{12}$`)
	halfPattern   = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	linkIDPattern = regexp.MustCompile(`^[a-z2-7]{16}$`)
	digits        = regexp.MustCompile(`^\d+$`)
)

// CryptoError is why a step refused: Code is malformed, unknown_method,
// wrong_key, key_sent_whole, mismatch, secret_replaced or too_old.
type CryptoError struct {
	Code    string
	Message string
}

func (e *CryptoError) Error() string { return e.Message }

func refuse(code, message string) *CryptoError { return &CryptoError{Code: code, Message: message} }

// Envelope is a locked value: the method, the IV and the ciphertext followed
// by GCM's 16-byte tag, each base64url.
type Envelope struct {
	M  string `json:"m"`
	IV string `json:"iv"`
	CT string `json:"ct"`
}

// ---------------------------------------------------------------- encoding

func toBase64URL(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }

// fromBase64URL is strict: padding, `+`, `/`, white space, or a length no
// encoding gives are refused, and so is a last character with unused bits
// set, so each value has one spelling.
func fromBase64URL(text string) ([]byte, error) {
	if !base64URLText.MatchString(text) || len(text)%4 == 1 {
		return nil, refuse("malformed", "Not base64url.")
	}
	data, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil || toBase64URL(data) != text {
		return nil, refuse("malformed", "Not base64url.")
	}
	return data, nil
}

func fromHex(text string) ([]byte, error) {
	if !lowerHex.MatchString(text) {
		return nil, refuse("malformed", "Not lower-case hex.")
	}
	return hex.DecodeString(text)
}

func decodeSecret(text string, length int) ([]byte, error) {
	data, err := fromBase64URL(text)
	if err != nil {
		return nil, err
	}
	if len(data) != length {
		return nil, refuse("malformed", fmt.Sprintf("Expected %d bytes, got %d.", length, len(data)))
	}
	return data, nil
}

// constantTimeEqual is equal in time that depends only on the lengths.
func constantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func randomBase32(n int) string {
	var out strings.Builder
	for _, b := range randomBytes(n) {
		out.WriteByte(base32Lower[b%32])
	}
	return out.String()
}

// ---------------------------------------------------------------- primitives

func hkdfKey(h func() hash.Hash, ikm, salt []byte, info string, length int) []byte {
	// An empty salt is HashLen zero bytes, as RFC 5869 says.
	key, err := hkdf.Key(h, ikm, salt, info, length)
	if err != nil {
		panic(err)
	}
	return key
}

func hkdfSHA384(ikm, salt []byte, info string, length int) []byte {
	return hkdfKey(sha512.New384, ikm, salt, info, length)
}

func sha384(data []byte) []byte {
	sum := sha512.Sum384(data)
	return sum[:]
}

func hmacSHA384(key, message []byte) []byte {
	mac := hmac.New(sha512.New384, key)
	mac.Write(message)
	return mac.Sum(nil)
}

// fingerprint is base64url of the SHA-384 of a 32-byte value's bytes.
func fingerprint(value string) (string, error) {
	data, err := decodeSecret(value, secretBytes)
	if err != nil {
		return "", err
	}
	return toBase64URL(sha384(data)), nil
}

func matchesFingerprint(value, expected string) bool {
	actual, err := fingerprint(value)
	return err == nil && constantTimeEqual(actual, expected)
}

// ---------------------------------------------------------------- envelopes

func lockWithIV(key, plaintext, ad, iv []byte) (Envelope, error) {
	if iv == nil {
		iv = randomBytes(ivBytes)
	}
	if len(key) != secretBytes || len(iv) != ivBytes {
		return Envelope{}, refuse("malformed", "A 32-byte key, a 12-byte IV.")
	}
	gcm := newGCM(key)
	return Envelope{M: methodAES256GCM, IV: toBase64URL(iv), CT: toBase64URL(gcm.Seal(nil, iv, plaintext, ad))}, nil
}

func newGCM(key []byte) cipher.AEAD {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return gcm
}

// unlock opens a locked value, refusing an unknown method before anything else.
func unlock(key []byte, envelope Envelope, ad []byte) ([]byte, error) {
	if envelope.M != methodAES256GCM {
		if envelope.M == "" {
			return nil, refuse("malformed", "Not a locked value.")
		}
		return nil, refuse("unknown_method", fmt.Sprintf("Unknown method %q.", envelope.M))
	}
	iv, err := fromBase64URL(envelope.IV)
	if err != nil {
		return nil, err
	}
	ct, err := fromBase64URL(envelope.CT)
	if err != nil {
		return nil, err
	}
	if len(key) != secretBytes || len(iv) != ivBytes || len(ct) < 16 {
		return nil, refuse("malformed", "Not a locked value.")
	}
	plain, err := newGCM(key).Open(nil, iv, ct, ad)
	if err != nil {
		return nil, refuse("wrong_key", "The locked value did not open.")
	}
	return plain, nil
}

// ---------------------------------------------------------------- the API key

func formatAPIKey(keyID, sent, kept string) (string, error) {
	if !keyIDPattern.MatchString(keyID) || !halfPattern.MatchString(sent) || !halfPattern.MatchString(kept) {
		return "", refuse("malformed", "Not an API key's parts.")
	}
	if _, err := decodeSecret(sent, secretBytes); err != nil {
		return "", err
	}
	if _, err := decodeSecret(kept, secretBytes); err != nil {
		return "", err
	}
	return "mf_" + keyID + "." + sent + "." + kept, nil
}

// credential is an Authorization header as our API reads it.
type credential struct {
	whole bool
	keyID string
	sent  string
}

func readCredential(header string) *credential {
	rest, ok := strings.CutPrefix(header, "Bearer mf_")
	if !ok || strings.ContainsAny(rest, " \t\r\n") {
		return nil
	}
	parts := strings.Split(rest, ".")
	if !keyIDPattern.MatchString(parts[0]) {
		return nil
	}
	if len(parts) >= 3 {
		return &credential{whole: true, keyID: parts[0]}
	}
	if len(parts) != 2 || !halfPattern.MatchString(parts[1]) {
		return nil
	}
	if _, err := decodeSecret(parts[1], secretBytes); err != nil {
		return nil
	}
	return &credential{keyID: parts[0], sent: parts[1]}
}

// ---------------------------------------------------------------- the app's secret

func appSecretLockKey(kept, keyID string) ([]byte, error) {
	u, err := decodeSecret(kept, secretBytes)
	if err != nil {
		return nil, err
	}
	return hkdfSHA384(u, []byte(keyID), labelAppSecret, secretBytes), nil
}

func appSecretAD(appID, keyID string) []byte { return []byte(appID + "\n" + keyID) }

func lockAppSecret(appID, keyID, kept string, secret, iv []byte) (Envelope, error) {
	if len(secret) != secretBytes {
		return Envelope{}, refuse("malformed", "An app's secret is 32 bytes.")
	}
	key, err := appSecretLockKey(kept, keyID)
	if err != nil {
		return Envelope{}, err
	}
	return lockWithIV(key, secret, appSecretAD(appID, keyID), iv)
}

func openAppSecret(appID, keyID, kept string, locked Envelope) ([]byte, error) {
	key, err := appSecretLockKey(kept, keyID)
	if err != nil {
		return nil, err
	}
	secret, err := unlock(key, locked, appSecretAD(appID, keyID))
	if err != nil {
		return nil, err
	}
	if len(secret) != secretBytes {
		return nil, refuse("malformed", "An app's secret is 32 bytes.")
	}
	return secret, nil
}

// ---------------------------------------------------------------- a portal's halves

// halves are a portal's two one-time halves, base64url: the page's, through
// the developer's page into the window, and the API's, through our API.
type halves struct {
	page string
	api  string
}

func newPortalSalt() string { return toBase64URL(randomBytes(secretBytes)) }

func portalHalves(secret []byte, n string) (halves, error) {
	if len(secret) != secretBytes {
		return halves{}, refuse("malformed", "An app's secret is 32 bytes.")
	}
	salt, err := decodeSecret(n, secretBytes)
	if err != nil {
		return halves{}, err
	}
	return halves{
		page: toBase64URL(hkdfSHA384(secret, salt, labelPageHalf, secretBytes)),
		api:  toBase64URL(hkdfSHA384(secret, salt, labelAPIHalf, secretBytes)),
	}, nil
}

func (h halves) joined() ([]byte, error) {
	page, err := decodeSecret(h.page, secretBytes)
	if err != nil {
		return nil, err
	}
	api, err := decodeSecret(h.api, secretBytes)
	if err != nil {
		return nil, err
	}
	return append(page, api...), nil
}

func shareLockKey(h halves) ([]byte, error) {
	joined, err := h.joined()
	if err != nil {
		return nil, err
	}
	return hkdfSHA384(joined, nil, labelShareLock, secretBytes), nil
}

func lockShareKey(h halves, shareKey, iv []byte) (Envelope, error) {
	if len(shareKey) != secretBytes {
		return Envelope{}, refuse("malformed", "A share's key is 32 bytes.")
	}
	key, err := shareLockKey(h)
	if err != nil {
		return Envelope{}, err
	}
	return lockWithIV(key, shareKey, nil, iv)
}

func openShareKey(h halves, locked Envelope) ([]byte, error) {
	key, err := shareLockKey(h)
	if err != nil {
		return nil, err
	}
	shareKey, err := unlock(key, locked, nil)
	if err != nil {
		return nil, err
	}
	if len(shareKey) != secretBytes {
		return nil, refuse("malformed", "A share's key is 32 bytes.")
	}
	return shareKey, nil
}

// ---------------------------------------------------------------- Parallax's link format

func parallaxLinkKeys(key []byte, linkID string) (wrap, auth []byte, err error) {
	if len(key) != secretBytes {
		return nil, nil, refuse("malformed", "A link's key is 32 bytes.")
	}
	salt := []byte(parallaxDomain + ":link-salt:" + linkID)
	wrap = hkdfKey(sha256.New, key, salt, parallaxDomain+":link-wrap", secretBytes)
	auth = hkdfKey(sha256.New, key, salt, parallaxDomain+":link-auth", secretBytes)
	return wrap, auth, nil
}

func parallaxVerifier(key []byte, linkID string) (string, error) {
	_, auth, err := parallaxLinkKeys(key, linkID)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(auth)
	return hex.EncodeToString(sum[:]), nil
}

func grantWrapKey(grantKeyHex, grantLinkID string) ([]byte, error) {
	key, err := fromHex(grantKeyHex)
	if err != nil {
		return nil, err
	}
	if len(key) != secretBytes {
		return nil, refuse("malformed", "A link's key is 64 hex.")
	}
	wrap, _, err := parallaxLinkKeys(key, grantLinkID)
	return wrap, err
}

func sessionWrapAD(linkID string) []byte {
	return []byte(parallaxDomain + ":wrapped-grant:" + linkID)
}

// sessionLink is a session's link: its id (the host label of its address),
// its key (64 hex, never sent to our API), Parallax's verifier of the key,
// and the share's key wrapped with the link's wrap key.
type sessionLink struct {
	ID       string
	Key      string
	Verifier string
	Wrapped  Envelope
}

func newSessionLink(shareKey []byte, linkID string, key, iv []byte) (sessionLink, error) {
	if len(shareKey) != secretBytes {
		return sessionLink{}, refuse("malformed", "A share's key is 32 bytes.")
	}
	if linkID == "" {
		linkID = randomBase32(16)
	}
	if !linkIDPattern.MatchString(linkID) {
		return sessionLink{}, refuse("malformed", "Not a link id.")
	}
	if key == nil {
		key = randomBytes(secretBytes)
	}
	wrap, _, err := parallaxLinkKeys(key, linkID)
	if err != nil {
		return sessionLink{}, err
	}
	wrapped, err := lockWithIV(wrap, shareKey, sessionWrapAD(linkID), iv)
	if err != nil {
		return sessionLink{}, err
	}
	verifier, err := parallaxVerifier(key, linkID)
	if err != nil {
		return sessionLink{}, err
	}
	return sessionLink{ID: linkID, Key: hex.EncodeToString(key), Verifier: verifier, Wrapped: wrapped}, nil
}

func openSessionLink(linkID, keyHex string, wrapped Envelope) ([]byte, error) {
	key, err := fromHex(keyHex)
	if err != nil {
		return nil, err
	}
	wrap, _, err := parallaxLinkKeys(key, linkID)
	if err != nil {
		return nil, err
	}
	return unlock(wrap, wrapped, sessionWrapAD(linkID))
}

// ---------------------------------------------------------------- the keyed code

func sessionCodeKey(h halves) ([]byte, error) {
	joined, err := h.joined()
	if err != nil {
		return nil, err
	}
	return hkdfSHA384(joined, nil, labelSessionCode, codeKeyBytes), nil
}

// startLink is the link as a start sends it: everything but its key.
type startLink struct {
	ID       string   `json:"id"`
	Verifier string   `json:"verifier"`
	Wrapped  Envelope `json:"wrapped"`
}

func startBodyText(link startLink, mode string) string {
	return strings.Join([]string{link.ID, link.Verifier, link.Wrapped.M, link.Wrapped.IV, link.Wrapped.CT, mode}, "\n")
}

func startBodyHash(link startLink, mode string) string {
	return toBase64URL(sha384([]byte(startBodyText(link, mode))))
}

func sessionCodeMessage(account string, link startLink, mode string, at int64, nonce string) (string, error) {
	if at < 0 {
		return "", refuse("malformed", "A time in whole seconds.")
	}
	return strings.Join([]string{sessionCodeV1, account, link.ID, startBodyHash(link, mode), strconv.FormatInt(at, 10), nonce}, "\n"), nil
}

// keyedCode is the code that proves a start: when, a nonce, and the
// HMAC-SHA-384 of the message.
type keyedCode struct {
	At    int64  `json:"at"`
	Nonce string `json:"nonce"`
	MAC   string `json:"mac"`
}

func sessionCode(codeKey []byte, account string, link startLink, mode string, at int64, nonce string) (keyedCode, error) {
	if at == 0 {
		at = time.Now().Unix()
	}
	if nonce == "" {
		nonce = toBase64URL(randomBytes(16))
	}
	message, err := sessionCodeMessage(account, link, mode, at, nonce)
	if err != nil {
		return keyedCode{}, err
	}
	return keyedCode{At: at, Nonce: nonce, MAC: toBase64URL(hmacSHA384(codeKey, []byte(message)))}, nil
}

func checkSessionCode(codeKey []byte, account string, link startLink, mode string, code keyedCode) bool {
	expected, err := sessionCode(codeKey, account, link, mode, code.At, code.Nonce)
	return err == nil && constantTimeEqual(expected.MAC, code.MAC)
}

// ---------------------------------------------------------------- the start token

func startToken(secret []byte, appID string) (string, error) {
	if len(secret) != secretBytes {
		return "", refuse("malformed", "An app's secret is 32 bytes.")
	}
	return toBase64URL(hkdfSHA384(secret, []byte(appID), labelStartToken, secretBytes)), nil
}

func checkStartToken(currentVersion int, currentFingerprint string, secretVersion int, token string) error {
	if secretVersion != currentVersion {
		return refuse("secret_replaced", "This app's secret was replaced. Start sessions with the current secret.")
	}
	if !matchesFingerprint(token, currentFingerprint) {
		return refuse("mismatch", "The start token does not match.")
	}
	return nil
}

// ---------------------------------------------------------------- Standard Webhooks

func webhookKey(secret string) ([]byte, error) {
	encoded, ok := strings.CutPrefix(secret, webhookSecretHead)
	if !ok {
		return nil, refuse("malformed", "A webhook secret starts whsec_.")
	}
	key, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, refuse("malformed", "Not base64.")
	}
	if len(key) < 24 || len(key) > 64 {
		return nil, refuse("malformed", "A webhook secret is 24 to 64 bytes.")
	}
	return key, nil
}

func signWebhook(secret, id, timestamp, body string) (string, error) {
	key, err := webhookKey(secret)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(id + "." + timestamp + "." + body))
	return "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil)), nil
}

func verifyWebhookParts(secrets []string, id, timestamp, signature, body string, now int64) error {
	if !digits.MatchString(timestamp) {
		return refuse("too_old", "The webhook's timestamp is too old or too new.")
	}
	at, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil || now-at > webhookTolerance || at-now > webhookTolerance {
		return refuse("too_old", "The webhook's timestamp is too old or too new.")
	}
	offered := strings.Fields(signature)
	for _, secret := range secrets {
		expected, err := signWebhook(secret, id, timestamp, body)
		if err != nil {
			return err
		}
		for _, candidate := range offered {
			if constantTimeEqual(candidate, expected) {
				return nil
			}
		}
	}
	return refuse("mismatch", "No webhook signature matched.")
}
