package multifactor

// The package's own facts: no public-key
// code and no plain comparison of a secret, Standard Webhooks' published test
// vector, and the README's install line.

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// Go's public-key packages, in the standard library and beside it.
var publicKey = regexp.MustCompile(`^(crypto/(rsa|ecdsa|ed25519|ecdh|dsa|elliptic|x509|tls)|golang\.org/x/crypto/(curve25519|ed25519|nacl|ssh|openpgp|ocsp|pkcs12)|filippo\.io/(edwards25519|age|mlkem768)|crypto/mlkem)(/|$)`)

// A secret-named value compared with == or != against anything but a literal.
var secretName = regexp.MustCompile(`(?i)(secret|mac|signature|token|key|half|fingerprint|verifier)`)
var notSecret = regexp.MustCompile(`(?i)(version|id|ids|length|bytes|name|kind|count)$`)

func publicKeyImports(t *testing.T, path, source string) []string {
	file, err := parser.ParseFile(token.NewFileSet(), path, source, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, spec := range file.Imports {
		name, _ := strconv.Unquote(spec.Path.Value)
		if publicKey.MatchString(name) {
			found = append(found, name)
		}
	}
	return found
}

func plainComparisons(t *testing.T, path, source string) []string {
	file, err := parser.ParseFile(token.NewFileSet(), path, source, 0)
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	secretSide := func(expr ast.Expr) bool {
		var name string
		switch e := expr.(type) {
		case *ast.Ident:
			name = e.Name
		case *ast.SelectorExpr:
			name = e.Sel.Name
		default:
			return false
		}
		return secretName.MatchString(name) && !notSecret.MatchString(name)
	}
	literal := func(expr ast.Expr) bool {
		switch e := expr.(type) {
		case *ast.BasicLit:
			return true
		case *ast.Ident:
			return e.Name == "nil" || e.Name == "true" || e.Name == "false"
		}
		return false
	}
	ast.Inspect(file, func(node ast.Node) bool {
		binary, ok := node.(*ast.BinaryExpr)
		if !ok || (binary.Op != token.EQL && binary.Op != token.NEQ) {
			return true
		}
		if (secretSide(binary.X) || secretSide(binary.Y)) && !literal(binary.X) && !literal(binary.Y) {
			found = append(found, source[binary.Pos()-file.FileStart:binary.End()-file.FileStart])
		}
		return true
	})
	return found
}

func TestTheCheckFindsAPlantedImportAndComparison(t *testing.T) {
	if len(publicKeyImports(t, "x.go", "package x\nimport _ \"crypto/ecdsa\"\n")) != 1 {
		t.Error("crypto/ecdsa not found")
	}
	if len(publicKeyImports(t, "x.go", "package x\nimport _ \"golang.org/x/crypto/nacl/box\"\n")) != 1 {
		t.Error("nacl not found")
	}
	if len(plainComparisons(t, "x.go", "package x\nfunc f(mac, expectedMAC string) bool { return mac == expectedMAC }\n")) != 1 {
		t.Error("a plain comparison of a MAC was not found")
	}
	if len(plainComparisons(t, "x.go", "package x\nfunc f(secretVersion, v int, key string) bool { return secretVersion == v && key == \"\" }\n")) != 0 {
		t.Error("a version or a literal was taken for a secret")
	}
}

func TestNoFileImportsAPublicKeyFunctionOrComparesASecretPlainly(t *testing.T) {
	paths, _ := filepath.Glob("*.go")
	if len(paths) == 0 {
		t.Fatal("no source")
	}
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if found := publicKeyImports(t, path, string(data)); len(found) > 0 {
			t.Errorf("%s imports %v", path, found)
		}
		if found := plainComparisons(t, path, string(data)); len(found) > 0 {
			t.Errorf("%s compares a secret plainly: %v", path, found)
		}
	}
}

type webhookVector struct {
	Name      string `json:"name"`
	Secret    string `json:"secret"`
	ID        string `json:"id"`
	Timestamp string `json:"timestamp"`
	Body      string `json:"body"`
	Signature string `json:"signature"`
}

func vectors(t *testing.T) []webhookVector {
	data, err := os.ReadFile(filepath.Join("..", "standard-webhooks-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []webhookVector `json:"vectors"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	return file.Vectors
}

func headersOf(v webhookVector, signature string) http.Header {
	headers := http.Header{}
	headers.Set("Webhook-Id", v.ID)
	headers.Set("Webhook-Timestamp", v.Timestamp)
	headers.Set("Webhook-Signature", signature)
	return headers
}

func TestWebhooks(t *testing.T) {
	for _, v := range vectors(t) {
		at, _ := strconv.ParseInt(v.Timestamp, 10, 64)
		t.Run(v.Name, func(t *testing.T) {
			if _, err := verifyWebhookAt([]byte(v.Body), headersOf(v, v.Signature), at+10, v.Secret); err != nil {
				t.Fatalf("the published vector was refused: %v", err)
			}
			if _, err := verifyWebhookAt([]byte(v.Body), headersOf(v, v.Signature), at+300, v.Secret); err != nil {
				t.Fatalf("five minutes old was refused: %v", err)
			}
			for name, test := range map[string]struct {
				body   string
				secret string
				now    int64
				code   string
			}{
				"more than five minutes old":   {v.Body, v.Secret, at + 301, "too_old"},
				"more than five minutes ahead": {v.Body, v.Secret, at - 301, "too_old"},
				"a changed body":               {v.Body + " ", v.Secret, at, "mismatch"},
				"the wrong secret":             {v.Body, "whsec_" + strings.Repeat("A", 32), at, "mismatch"},
			} {
				_, err := verifyWebhookAt([]byte(test.body), headersOf(v, v.Signature), test.now, test.secret)
				refused, ok := err.(*WebhookError)
				if !ok || refused.Code != test.code {
					t.Errorf("%s: got %v, want %s", name, err, test.code)
				}
			}
		})
	}
	if _, err := VerifyWebhook([]byte("{}"), http.Header{}, "whsec_x"); err == nil || err.(*WebhookError).Code != "malformed" {
		t.Errorf("a delivery with no headers: got %v", err)
	}
}

func TestThePackage(t *testing.T) {
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	if first := strings.SplitN(string(readme), "\n", 2)[0]; first != "go get github.com/multifactor/multifactor-go" {
		t.Errorf("README's first line is %q", first)
	}
	mod, _ := os.ReadFile("go.mod")
	if !strings.HasPrefix(string(mod), "module github.com/multifactor/multifactor-go\n") {
		t.Errorf("go.mod names another module")
	}
	version, _ := os.ReadFile(filepath.Join("..", "VERSION"))
	if Version != strings.TrimSpace(string(version)) {
		t.Errorf("Version is %s, sdks/VERSION %s", Version, version)
	}
}
