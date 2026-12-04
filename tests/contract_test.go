package tests

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Ulzuhan/analyticsdrop/internal/auth"
	"github.com/Ulzuhan/analyticsdrop/internal/config"
	"github.com/Ulzuhan/analyticsdrop/internal/database"
	"github.com/Ulzuhan/analyticsdrop/internal/handlers"
	"github.com/Ulzuhan/analyticsdrop/internal/services"
)

func testRouter(t *testing.T) http.Handler {
	t.Helper()
	cfg := config.Load()
	cfg.DBPath = filepath.Join(t.TempDir(), "test.db")
	db, err := database.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	keyCache := services.NewKeyCache(5000)
	return handlers.NewRouter(cfg, db, auth.NewAuthService(cfg, db), nil, keyCache)
}

func TestHealthz(t *testing.T) {
	r := testRouter(t)
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz = %d, want 200", rec.Code)
	}
}

func TestIngestRejectsAnonymousAndSetsNoCookie(t *testing.T) {
	r := testRouter(t)
	req := httptest.NewRequest(http.MethodPost, "/a/e", strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous ingest = %d, want 401", rec.Code)
	}
	if c := rec.Header().Get("Set-Cookie"); c != "" {
		t.Fatalf("ingest sets cookie %q, want none", c)
	}
}

// PrivacyViolation records a forbidden visitor network identifier detected in Go source AST.
type PrivacyViolation struct {
	File      string
	Position  token.Position
	NodeKind  string
	Forbidden string
	Snippet   string
}

func (v PrivacyViolation) String() string {
	return fmt.Sprintf("%s:%d:%d: [%s] forbidden identifier %q (%s)",
		v.File, v.Position.Line, v.Position.Column, v.NodeKind, v.Forbidden, v.Snippet)
}

func astExprToString(expr ast.Expr) string {
	if expr == nil {
		return ""
	}
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return astExprToString(e.X) + "." + e.Sel.Name
	case *ast.CallExpr:
		return astExprToString(e.Fun) + "(...)"
	case *ast.BasicLit:
		return e.Value
	default:
		var buf bytes.Buffer
		_ = printer.Fprint(&buf, token.NewFileSet(), expr)
		return buf.String()
	}
}

// inspectASTForPrivacyViolations inspects Go AST nodes for forbidden visitor network identifiers:
// RemoteAddr, X-Forwarded-For, X-Real-IP, and User-Agent across Ident, SelectorExpr, CallExpr, and BasicLit.
// Since AST parsing ignores comment text, doc comments (such as in ADR 0001) never trigger violations.
func inspectASTForPrivacyViolations(fset *token.FileSet, filename string, node ast.Node) []PrivacyViolation {
	var violations []PrivacyViolation
	seen := make(map[string]bool)

	addViolation := func(n ast.Node, kind, forbidden, snippet string) {
		pos := fset.Position(n.Pos())
		key := fmt.Sprintf("%s:%d:%d:%s", pos.Filename, pos.Line, pos.Column, forbidden)
		if seen[key] {
			return
		}
		seen[key] = true
		violations = append(violations, PrivacyViolation{
			File:      filename,
			Position:  pos,
			NodeKind:  kind,
			Forbidden: forbidden,
			Snippet:   snippet,
		})
	}

	bannedIdentNames := map[string]string{
		"remoteaddr":      "RemoteAddr",
		"useragent":       "UserAgent",
		"user_agent":      "User_Agent",
		"xforwardedfor":   "XForwardedFor",
		"x_forwarded_for": "X_Forwarded_For",
		"xrealip":         "XRealIP",
		"x_real_ip":       "X_Real_IP",
	}

	bannedLitSubstrings := []struct {
		substr string
		label  string
	}{
		{"remoteaddr", "RemoteAddr"},
		{"user-agent", "User-Agent"},
		{"useragent", "UserAgent"},
		{"x-forwarded-for", "X-Forwarded-For"},
		{"x-real-ip", "X-Real-IP"},
	}

	ast.Inspect(node, func(n ast.Node) bool {
		if n == nil {
			return false
		}

		switch x := n.(type) {
		case *ast.Ident:
			lower := strings.ToLower(x.Name)
			if canonical, ok := bannedIdentNames[lower]; ok {
				addViolation(x, "Ident", canonical, x.Name)
			}

		case *ast.SelectorExpr:
			selLower := strings.ToLower(x.Sel.Name)
			if canonical, ok := bannedIdentNames[selLower]; ok {
				snippet := fmt.Sprintf("%s.%s", astExprToString(x.X), x.Sel.Name)
				addViolation(x, "SelectorExpr", canonical, snippet)
			}

		case *ast.CallExpr:
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
				selLower := strings.ToLower(sel.Sel.Name)
				if canonical, ok := bannedIdentNames[selLower]; ok {
					snippet := fmt.Sprintf("%s.%s()", astExprToString(sel.X), sel.Sel.Name)
					addViolation(x, "CallExpr", canonical, snippet)
				}
			}
			for _, arg := range x.Args {
				if lit, ok := arg.(*ast.BasicLit); ok && lit.Kind == token.STRING {
					val, err := strconv.Unquote(lit.Value)
					if err != nil {
						val = strings.Trim(lit.Value, "\"`")
					}
					valLower := strings.ToLower(val)
					for _, b := range bannedLitSubstrings {
						if strings.Contains(valLower, b.substr) {
							snippet := fmt.Sprintf("%s(%s)", astExprToString(x.Fun), lit.Value)
							addViolation(x, "CallExpr", b.label, snippet)
						}
					}
				}
			}

		case *ast.BasicLit:
			if x.Kind == token.STRING {
				val, err := strconv.Unquote(x.Value)
				if err != nil {
					val = strings.Trim(x.Value, "\"`")
				}
				valLower := strings.ToLower(val)
				for _, b := range bannedLitSubstrings {
					if strings.Contains(valLower, b.substr) {
						addViolation(x, "BasicLit", b.label, x.Value)
					}
				}
			}
		}
		return true
	})

	return violations
}

// checkSourceForPrivacyViolations parses Go source code without comments into an AST
// and inspects it for forbidden visitor network identifiers.
func checkSourceForPrivacyViolations(fset *token.FileSet, filename string, src []byte) []PrivacyViolation {
	fileNode, err := parser.ParseFile(fset, filename, src, 0)
	if err != nil {
		return []PrivacyViolation{{
			File:      filename,
			Forbidden: "parse_error: " + err.Error(),
		}}
	}
	return inspectASTForPrivacyViolations(fset, filename, fileNode)
}

// checkFileForPrivacyViolations reads a Go file and inspects its AST for privacy violations.
func checkFileForPrivacyViolations(fset *token.FileSet, path string) ([]PrivacyViolation, error) {
	src, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return checkSourceForPrivacyViolations(fset, path, src), nil
}

// TestNoVisitorIdentifiersInSource verifies ADR 0001 privacy invariant via authentic Go AST parsing:
// no visitor network identifiers (RemoteAddr, X-Forwarded-For, X-Real-IP, User-Agent) may appear
// in executable source code across cmd/ and internal/. AST parsing ignores comment text,
// ensuring doc comments explaining ADR 0001 do not trigger false positives.
func TestNoVisitorIdentifiersInSource(t *testing.T) {
	candidates := [][]string{
		{"../internal", "../cmd"},
		{"internal", "cmd"},
	}
	var targetDirs []string
	for _, cand := range candidates {
		if _, err := os.Stat(cand[0]); err == nil {
			targetDirs = cand
			break
		}
	}
	if len(targetDirs) == 0 {
		t.Fatal("unable to locate cmd and internal directories")
	}

	fset := token.NewFileSet()
	var checkedCount int

	for _, dir := range targetDirs {
		err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if info.IsDir() || !strings.HasSuffix(path, ".go") {
				return nil
			}
			checkedCount++
			violations, err := checkFileForPrivacyViolations(fset, path)
			if err != nil {
				t.Fatalf("failed to inspect %s: %v", path, err)
			}
			for _, v := range violations {
				t.Errorf("Privacy violation in %s: %s", path, v)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", dir, err)
		}
	}

	if checkedCount == 0 {
		t.Fatal("expected to inspect .go files in cmd/ and internal/, found 0")
	}
}

// TestASTPrivacyChecker_CatchesForbiddenConstructs validates that the AST inspector
// reliably catches forbidden visitor identifiers in executable code constructs
// (Ident, SelectorExpr, CallExpr, BasicLit) while strictly ignoring comments.
func TestASTPrivacyChecker_CatchesForbiddenConstructs(t *testing.T) {
	t.Run("DocCommentsAllowed_NoFalsePositives", func(t *testing.T) {
		code := `package dummy
// ADR 0001: Under no circumstances may RemoteAddr, User-Agent, X-Forwarded-For, or X-Real-IP be read.
/* Multi-line doc:
   Visitor IP addresses (RemoteAddr, X-Forwarded-For, X-Real-IP) and User-Agent are strictly prohibited.
*/
func SafeHandler() string {
	return "ok"
}
`
		fset := token.NewFileSet()
		violations := checkSourceForPrivacyViolations(fset, "dummy.go", []byte(code))
		if len(violations) > 0 {
			t.Fatalf("expected 0 violations for doc comments, got %d: %v", len(violations), violations)
		}
	})

	t.Run("CatchesSelector_RemoteAddr", func(t *testing.T) {
		code := `package dummy
import "net/http"
func GetIP(r *http.Request) string {
	return r.RemoteAddr
}
`
		fset := token.NewFileSet()
		violations := checkSourceForPrivacyViolations(fset, "dummy.go", []byte(code))
		if len(violations) == 0 {
			t.Fatal("expected violation for r.RemoteAddr, got none")
		}
		found := false
		for _, v := range violations {
			if v.Forbidden == "RemoteAddr" && v.NodeKind == "SelectorExpr" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected SelectorExpr violation for RemoteAddr, got: %v", violations)
		}
	})

	t.Run("CatchesSelector_UserAgent", func(t *testing.T) {
		code := `package dummy
type FakeReq struct { UserAgent string }
func GetUA(r *FakeReq) string {
	return r.UserAgent
}
`
		fset := token.NewFileSet()
		violations := checkSourceForPrivacyViolations(fset, "dummy.go", []byte(code))
		if len(violations) == 0 {
			t.Fatal("expected violation for r.UserAgent, got none")
		}
		found := false
		for _, v := range violations {
			if v.Forbidden == "UserAgent" && (v.NodeKind == "SelectorExpr" || v.NodeKind == "Ident") {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected violation for UserAgent, got: %v", violations)
		}
	})

	t.Run("CatchesCall_UserAgentMethod", func(t *testing.T) {
		code := `package dummy
import "net/http"
func CheckUA(r *http.Request) string {
	return r.UserAgent()
}
`
		fset := token.NewFileSet()
		violations := checkSourceForPrivacyViolations(fset, "dummy.go", []byte(code))
		if len(violations) == 0 {
			t.Fatal("expected violation for r.UserAgent(), got none")
		}
		found := false
		for _, v := range violations {
			if v.Forbidden == "UserAgent" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected violation for UserAgent call, got: %v", violations)
		}
	})

	t.Run("CatchesCall_HeaderGet_UserAgent", func(t *testing.T) {
		code := `package dummy
import "net/http"
func CheckHeader(r *http.Request) string {
	return r.Header.Get("User-Agent")
}
`
		fset := token.NewFileSet()
		violations := checkSourceForPrivacyViolations(fset, "dummy.go", []byte(code))
		if len(violations) == 0 {
			t.Fatal("expected violation for Header.Get(\"User-Agent\"), got none")
		}
		found := false
		for _, v := range violations {
			if v.Forbidden == "User-Agent" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected violation for Header.Get(\"User-Agent\"), got: %v", violations)
		}
	})

	t.Run("CatchesCall_HeaderGet_XForwardedFor", func(t *testing.T) {
		code := `package dummy
import "net/http"
func CheckIP(r *http.Request) string {
	return r.Header.Get("X-Forwarded-For")
}
`
		fset := token.NewFileSet()
		violations := checkSourceForPrivacyViolations(fset, "dummy.go", []byte(code))
		if len(violations) == 0 {
			t.Fatal("expected violation for Header.Get(\"X-Forwarded-For\"), got none")
		}
		found := false
		for _, v := range violations {
			if v.Forbidden == "X-Forwarded-For" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected violation for Header.Get(\"X-Forwarded-For\"), got: %v", violations)
		}
	})

	t.Run("CatchesCall_HeaderGet_XRealIP", func(t *testing.T) {
		code := `package dummy
import "net/http"
func CheckIP(r *http.Request) string {
	return r.Header.Get("X-Real-IP")
}
`
		fset := token.NewFileSet()
		violations := checkSourceForPrivacyViolations(fset, "dummy.go", []byte(code))
		if len(violations) == 0 {
			t.Fatal("expected violation for Header.Get(\"X-Real-IP\"), got none")
		}
		found := false
		for _, v := range violations {
			if v.Forbidden == "X-Real-IP" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected violation for Header.Get(\"X-Real-IP\"), got: %v", violations)
		}
	})

	t.Run("CatchesBasicLit_Strings", func(t *testing.T) {
		code := `package dummy
var (
	headerA = "user-agent"
	headerB = "X-Forwarded-For"
	headerC = "X-Real-IP"
	headerD = "remoteaddr"
)
`
		fset := token.NewFileSet()
		violations := checkSourceForPrivacyViolations(fset, "dummy.go", []byte(code))
		if len(violations) < 4 {
			t.Fatalf("expected at least 4 BasicLit violations, got %d: %v", len(violations), violations)
		}
	})

	t.Run("CatchesIdent_VariablesAndFunctions", func(t *testing.T) {
		code := `package dummy
var RemoteAddr string
var UserAgent string
var XForwardedFor string
var XRealIP string
func remoteaddr() {}
`
		fset := token.NewFileSet()
		violations := checkSourceForPrivacyViolations(fset, "dummy.go", []byte(code))
		if len(violations) < 5 {
			t.Fatalf("expected at least 5 Ident violations, got %d: %v", len(violations), violations)
		}
	})
}

func TestIngestCORS(t *testing.T) {
	r := testRouter(t)

	// OPTIONS /a/e preflight
	req := httptest.NewRequest(http.MethodOptions, "/a/e", nil)
	req.Header.Set("Origin", "https://external.example.com")
	req.Header.Set("Access-Control-Request-Method", "POST")
	req.Header.Set("Access-Control-Request-Headers", "Content-Type, X-Write-Key")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("OPTIONS /a/e = %d, want 204", rec.Code)
	}
	if origin := rec.Header().Get("Access-Control-Allow-Origin"); origin != "*" {
		t.Fatalf("OPTIONS allow origin = %q, want *", origin)
	}
	if methods := rec.Header().Get("Access-Control-Allow-Methods"); !strings.Contains(methods, "POST") {
		t.Fatalf("OPTIONS allow methods = %q, want POST", methods)
	}
	if headers := rec.Header().Get("Access-Control-Allow-Headers"); !strings.Contains(headers, "X-Write-Key") {
		t.Fatalf("OPTIONS allow headers = %q, want X-Write-Key", headers)
	}

	// POST /a/e has Access-Control-Allow-Origin
	postReq := httptest.NewRequest(http.MethodPost, "/a/e", strings.NewReader(`{}`))
	postReq.Header.Set("Content-Type", "application/json")
	postReq.Header.Set("Origin", "https://external.example.com")
	postRec := httptest.NewRecorder()
	r.ServeHTTP(postRec, postReq)
	if origin := postRec.Header().Get("Access-Control-Allow-Origin"); origin != "*" {
		t.Fatalf("POST allow origin = %q, want *", origin)
	}
}

func TestBeaconScriptAutoResolvesEndpoint(t *testing.T) {
	r := testRouter(t)
	req := httptest.NewRequest(http.MethodGet, "/b.js", nil)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("beacon status = %d, want 200", rec.Code)
	}
	if origin := rec.Header().Get("Access-Control-Allow-Origin"); origin != "*" {
		t.Fatalf("beacon allow origin = %q, want *", origin)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "new URL(s.src).origin") {
		t.Fatalf("beacon script does not auto-resolve endpoint from s.src")
	}
	if len([]byte(body)) >= 1024 {
		t.Fatalf("beacon script is %d bytes, must be < 1KB (1024 bytes)", len([]byte(body)))
	}
}
