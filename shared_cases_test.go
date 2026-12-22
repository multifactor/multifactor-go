package multifactor

// Every case of the shared file, read from that file (never copied),
// through the SDK's own cryptography.

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

type sharedCase struct {
	Name   string          `json:"name"`
	Input  json.RawMessage `json:"input"`
	Steps  json.RawMessage `json:"steps"`
	Result json.RawMessage `json:"result"`
	Error  string          `json:"error"`
}

func loadCases(t *testing.T) map[string][]sharedCase {
	t.Helper()
	path := filepath.Join("..", "..", "packages", "shared", "lib", "crypto", "platform", "cases.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Cases map[string][]sharedCase `json:"cases"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	return file.Cases
}

// outcome is a step's result, or the code of its refusal.
func outcome(value any, err error) map[string]any {
	if err != nil {
		var refused *CryptoError
		if errors.As(err, &refused) {
			return map[string]any{"error": refused.Code}
		}
		return map[string]any{"threw": err.Error()}
	}
	return map[string]any{"result": value}
}

func expected(t *testing.T, c sharedCase) map[string]any {
	if c.Error != "" {
		return map[string]any{"error": c.Error}
	}
	return map[string]any{"result": decode(t, c.Result)}
}

func decode(t *testing.T, raw json.RawMessage) any {
	t.Helper()
	var value any
	if len(raw) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatal(err)
	}
	return value
}

// same compares two values as JSON would, so numbers and maps compare by content.
func same(t *testing.T, what string, got, want any) {
	t.Helper()
	g, _ := json.Marshal(got)
	w, _ := json.Marshal(want)
	var gv, wv any
	_ = json.Unmarshal(g, &gv)
	_ = json.Unmarshal(w, &wv)
	if !reflect.DeepEqual(gv, wv) {
		t.Errorf("%s: got %s, want %s", what, g, w)
	}
}

func raw(t *testing.T, text string) []byte {
	t.Helper()
	data, err := fromBase64URL(text)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

type caseInput struct {
	KeyID              string          `json:"key_id"`
	SentHalf           string          `json:"sent_half"`
	KeptHalf           string          `json:"kept_half"`
	Header             string          `json:"header"`
	AppID              string          `json:"app_id"`
	Secret             string          `json:"secret"`
	IV                 string          `json:"iv"`
	Lock               Envelope        `json:"lock"`
	N                  string          `json:"n"`
	GrantKey           string          `json:"grant_key"`
	GrantLinkID        string          `json:"grant_link_id"`
	PageHalf           string          `json:"page_half"`
	APIHalf            string          `json:"api_half"`
	ShareLock          Envelope        `json:"share_lock"`
	Key                string          `json:"key"`
	LinkID             string          `json:"link_id"`
	ShareKey           string          `json:"share_key"`
	Wrapped            Envelope        `json:"wrapped"`
	CodeKey            string          `json:"code_key"`
	Account            string          `json:"account"`
	Link               startLink       `json:"link"`
	Mode               string          `json:"mode"`
	At                 int64           `json:"at"`
	Nonce              string          `json:"nonce"`
	MAC                string          `json:"mac"`
	CurrentVersion     *int            `json:"current_version"`
	CurrentFingerprint string          `json:"current_fingerprint"`
	SecretVersion      *int            `json:"secret_version"`
	StartToken         string          `json:"start_token"`
	AppValue           *string         `json:"app_value"`
	AppValueFP         *string         `json:"app_value_fingerprint"`
	Receipt            *string         `json:"receipt"`
	ReceiptFP          *string         `json:"receipt_fingerprint"`
	Secrets            []string        `json:"secrets"`
	ID                 string          `json:"id"`
	Timestamp          json.RawMessage `json:"timestamp"`
	Signature          string          `json:"signature"`
	Body               string          `json:"body"`
	Now                int64           `json:"now"`
	Text               string          `json:"text"`
}

func steps(t *testing.T, c sharedCase) map[string]any {
	value, _ := decode(t, c.Steps).(map[string]any)
	return value
}

func result(t *testing.T, c sharedCase) map[string]any {
	value, _ := decode(t, c.Result).(map[string]any)
	return value
}

func timestampText(raw json.RawMessage) string { return strings.Trim(string(raw), `"`) }

var checks = map[string]func(t *testing.T, c sharedCase, i caseInput, index int){
	"api_key": func(t *testing.T, c sharedCase, i caseInput, _ int) {
		s := steps(t, c)
		key, err := formatAPIKey(i.KeyID, i.SentHalf, i.KeptHalf)
		if err != nil {
			t.Fatal(err)
		}
		parsed, _ := ParseAPIKey(key)
		same(t, "key", key, s["key"])
		same(t, "length", len(key), s["length"])
		same(t, "sent part", parsed.Sent, s["sent_part"])
		same(t, "authorization", "Bearer "+parsed.Sent, s["authorization"])
		same(t, "kept half", parsed.kept, i.KeptHalf)
		print, err := fingerprint(i.SentHalf)
		same(t, "fingerprint", outcome(print, err), map[string]any{"result": result(t, c)["sent_half_fingerprint"]})
	},
	"authorization": func(t *testing.T, c sharedCase, i caseInput, _ int) {
		credential := readCredential(i.Header)
		var got map[string]any
		switch {
		case credential == nil:
			got = map[string]any{"error": "unauthorized"}
		case credential.whole:
			got = map[string]any{"error": "key_sent_whole", "result": map[string]any{"key_id": credential.keyID}}
		default:
			got = map[string]any{"result": map[string]any{"key_id": credential.keyID, "sent_half": credential.sent}}
		}
		want := expected(t, c)
		if c.Error != "" && len(c.Result) > 0 {
			want["result"] = decode(t, c.Result)
		}
		same(t, "credential", got, want)
	},
	"app_secret": func(t *testing.T, c sharedCase, i caseInput, index int) {
		if index == 0 {
			r := result(t, c)
			locked, err := lockAppSecret(i.AppID, i.KeyID, i.KeptHalf, raw(t, i.Secret), raw(t, i.IV))
			same(t, "lock", outcome(locked, err), map[string]any{"result": r["lock"]})
			key, _ := appSecretLockKey(i.KeptHalf, i.KeyID)
			same(t, "lock key", toBase64URL(key), steps(t, c)["lock_key"])
			same(t, "associated data", string(appSecretAD(i.AppID, i.KeyID)), steps(t, c)["associated_data"])
			var lock Envelope
			b, _ := json.Marshal(r["lock"])
			_ = json.Unmarshal(b, &lock)
			opened, err := openAppSecret(i.AppID, i.KeyID, i.KeptHalf, lock)
			same(t, "opened", outcome(toBase64URL(opened), err), map[string]any{"result": r["opened"]})
			return
		}
		opened, err := openAppSecret(i.AppID, i.KeyID, i.KeptHalf, i.Lock)
		same(t, "open", outcome(toBase64URL(opened), err), expected(t, c))
	},
	"portal": func(t *testing.T, c sharedCase, i caseInput, index int) {
		if index == 0 {
			s, r := steps(t, c), result(t, c)
			h, err := portalHalves(raw(t, i.Secret), i.N)
			if err != nil {
				t.Fatal(err)
			}
			same(t, "halves", []string{h.page, h.api}, []any{s["page_half"], s["api_half"]})
			shareKey, err := grantWrapKey(i.GrantKey, i.GrantLinkID)
			same(t, "share key", outcome(toBase64URL(shareKey), err), map[string]any{"result": s["share_key"]})
			lockKey, _ := shareLockKey(h)
			same(t, "share lock key", toBase64URL(lockKey), s["share_lock_key"])
			codeKey, _ := sessionCodeKey(h)
			same(t, "session code key", toBase64URL(codeKey), s["session_code_key"])
			locked, err := lockShareKey(h, shareKey, raw(t, i.IV))
			same(t, "share lock", outcome(locked, err), map[string]any{"result": r["share_lock"]})
			opened, err := openShareKey(h, locked)
			same(t, "opened", outcome(toBase64URL(opened), err), map[string]any{"result": r["opened"]})
			return
		}
		h := halves{page: i.PageHalf, api: i.APIHalf}
		if i.Secret != "" {
			var err error
			if h, err = portalHalves(raw(t, i.Secret), i.N); err != nil {
				t.Fatal(err)
			}
		}
		opened, err := openShareKey(h, i.ShareLock)
		same(t, "open", outcome(toBase64URL(opened), err), expected(t, c))
	},
	"parallax_link": func(t *testing.T, c sharedCase, i caseInput, _ int) {
		key, _ := fromHex(i.Key)
		wrap, auth, err := parallaxLinkKeys(key, i.LinkID)
		if err != nil {
			t.Fatal(err)
		}
		s := steps(t, c)
		same(t, "salt", s["salt"], parallaxDomain+":link-salt:"+i.LinkID)
		same(t, "wrap", toBase64URL(wrap), s["wrap"])
		same(t, "auth", toBase64URL(auth), s["auth"])
		verifier, err := parallaxVerifier(key, i.LinkID)
		same(t, "verifier", outcome(verifier, err), map[string]any{"result": result(t, c)["verifier"]})
	},
	"session_link": func(t *testing.T, c sharedCase, i caseInput, index int) {
		if index == 0 {
			key, _ := fromHex(i.Key)
			link, err := newSessionLink(raw(t, i.ShareKey), i.LinkID, key, raw(t, i.IV))
			if err != nil {
				t.Fatal(err)
			}
			same(t, "link", map[string]any{"id": link.ID, "key": link.Key, "verifier": link.Verifier, "wrapped": link.Wrapped}, decode(t, c.Result))
			wrap, auth, _ := parallaxLinkKeys(key, i.LinkID)
			same(t, "link wrap", toBase64URL(wrap), steps(t, c)["link_wrap"])
			same(t, "link auth", toBase64URL(auth), steps(t, c)["link_auth"])
			same(t, "associated data", string(sessionWrapAD(i.LinkID)), steps(t, c)["associated_data"])
			opened, err := openSessionLink(link.ID, link.Key, link.Wrapped)
			same(t, "opened", outcome(toBase64URL(opened), err), map[string]any{"result": i.ShareKey})
			return
		}
		opened, err := openSessionLink(i.LinkID, i.Key, i.Wrapped)
		same(t, "open", outcome(toBase64URL(opened), err), expected(t, c))
	},
	"session_code": func(t *testing.T, c sharedCase, i caseInput, index int) {
		codeKey := raw(t, i.CodeKey)
		if index == 0 {
			s := steps(t, c)
			same(t, "body text", startBodyText(i.Link, i.Mode), s["body_text"])
			same(t, "body hash", startBodyHash(i.Link, i.Mode), s["body_hash"])
			message, _ := sessionCodeMessage(i.Account, i.Link, i.Mode, i.At, i.Nonce)
			same(t, "message", message, s["message"])
			code, err := sessionCode(codeKey, i.Account, i.Link, i.Mode, i.At, i.Nonce)
			same(t, "code", outcome(code, err), map[string]any{"result": decode(t, c.Result)})
			same(t, "checks", checkSessionCode(codeKey, i.Account, i.Link, i.Mode, code), true)
			return
		}
		passes := checkSessionCode(codeKey, i.Account, i.Link, i.Mode, keyedCode{At: i.At, Nonce: i.Nonce, MAC: i.MAC})
		got := map[string]any{"error": "mismatch"}
		if passes {
			got = map[string]any{"result": true}
		}
		same(t, "check", got, map[string]any{"error": c.Error})
	},
	"start_token": func(t *testing.T, c sharedCase, i caseInput, _ int) {
		if i.CurrentVersion == nil && c.Error == "" && len(c.Result) > 0 && i.Secret != "" {
			r := result(t, c)
			token, err := startToken(raw(t, i.Secret), i.AppID)
			same(t, "token", outcome(token, err), map[string]any{"result": r["start_token"]})
			print, err := fingerprint(token)
			same(t, "fingerprint", outcome(print, err), map[string]any{"result": r["fingerprint"]})
			return
		}
		token := i.StartToken
		if token == "" {
			token, _ = startToken(raw(t, i.Secret), i.AppID)
		}
		current, version := 2, 2
		if i.CurrentVersion != nil {
			current = *i.CurrentVersion
		}
		if i.SecretVersion != nil {
			version = *i.SecretVersion
		}
		err := checkStartToken(current, i.CurrentFingerprint, version, token)
		same(t, "check", outcome(map[string]any{"accepted": true}, err), expected(t, c))
	},
	"envelope": func(t *testing.T, c sharedCase, i caseInput, _ int) {
		opened, err := openAppSecret(i.AppID, i.KeyID, i.KeptHalf, i.Lock)
		same(t, "open", outcome(toBase64URL(opened), err), expected(t, c))
	},
	"confirm": func(t *testing.T, c sharedCase, i caseInput, _ int) {
		value, print := i.AppValue, i.AppValueFP
		if value == nil {
			value, print = i.Receipt, i.ReceiptFP
		}
		if print != nil {
			got := map[string]any{"error": "mismatch"}
			if matchesFingerprint(*value, *print) {
				got = map[string]any{"result": map[string]any{"confirmed": true}}
			}
			same(t, "confirm", got, expected(t, c))
			return
		}
		got, err := fingerprint(*value)
		if c.Error != "" {
			same(t, "fingerprint", outcome(got, err), map[string]any{"error": c.Error})
			return
		}
		r := result(t, c)
		want := r["app_value_fingerprint"]
		if want == nil {
			want = r["receipt_fingerprint"]
		}
		same(t, "fingerprint", outcome(got, err), map[string]any{"result": want})
	},
	"webhook": func(t *testing.T, c sharedCase, i caseInput, _ int) {
		timestamp := timestampText(i.Timestamp)
		if i.Secrets == nil {
			same(t, "signed", steps(t, c)["signed"], i.ID+"."+timestamp+"."+i.Body)
			secret := decode(t, mustField(t, c.Input, "secret")).(string)
			signature, err := signWebhook(secret, i.ID, timestamp, i.Body)
			same(t, "signature", outcome(signature, err), map[string]any{"result": result(t, c)["signature"]})
			return
		}
		err := verifyWebhookParts(i.Secrets, i.ID, timestamp, i.Signature, i.Body, i.Now)
		same(t, "verify", outcome(map[string]any{"verified": true}, err), expected(t, c))
	},
	"encoding": func(t *testing.T, c sharedCase, i caseInput, _ int) {
		data, err := fromBase64URL(i.Text)
		got := outcome(nil, err)
		if err == nil {
			got = outcome(hexOf(data), nil)
		}
		same(t, "decode", got, expected(t, c))
	},
}

func hexOf(data []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, len(data)*2)
	for _, b := range data {
		out = append(out, digits[b>>4], digits[b&15])
	}
	return string(out)
}

func mustField(t *testing.T, input json.RawMessage, name string) json.RawMessage {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(input, &fields); err != nil {
		t.Fatal(err)
	}
	return fields[name]
}

func TestEveryGroupHasACheck(t *testing.T) {
	var groups, known []string
	for group := range loadCases(t) {
		groups = append(groups, group)
	}
	for group := range checks {
		known = append(known, group)
	}
	sort.Strings(groups)
	sort.Strings(known)
	same(t, "groups", groups, known)
}

func TestSharedCases(t *testing.T) {
	ran := 0
	for group, cases := range loadCases(t) {
		check := checks[group]
		if check == nil {
			t.Errorf("%s: the SDK has no check for this group", group)
			continue
		}
		for index, c := range cases {
			t.Run(group+": "+c.Name, func(t *testing.T) {
				var i caseInput
				if err := json.Unmarshal(c.Input, &i); err != nil {
					t.Fatal(err)
				}
				check(t, c, i, index)
			})
			ran++
		}
	}
	if ran == 0 {
		t.Errorf("ran %d cases", ran)
	}
}
