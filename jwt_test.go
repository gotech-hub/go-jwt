package jwt_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	"github.com/gotech-hub/go-jwt"
)

var secret = []byte("test-secret-key")

func TestSign_And_Parse(t *testing.T) {
	claims := jwt.Claims{UserID: "u1", Roles: []string{"admin"}}
	tok, err := jwt.Sign(claims, secret)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	got, err := jwt.Parse(tok, secret)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got.UserID != "u1" {
		t.Errorf("UserID: got %s, want u1", got.UserID)
	}
	if len(got.Roles) != 1 || got.Roles[0] != "admin" {
		t.Errorf("Roles: got %v", got.Roles)
	}
}

func TestParse_WrongSecret(t *testing.T) {
	tok, _ := jwt.Sign(jwt.Claims{UserID: "x"}, secret)
	_, err := jwt.Parse(tok, []byte("wrong-secret"))
	if err == nil {
		t.Error("expected error for wrong secret")
	}
}

func TestParse_ExpiredToken(t *testing.T) {
	claims := jwt.Claims{
		RegisteredClaims: gojwt.RegisteredClaims{
			ExpiresAt: gojwt.NewNumericDate(time.Now().Add(-time.Minute)),
		},
		UserID: "x",
	}
	tok, _ := jwt.Sign(claims, secret)
	_, err := jwt.Parse(tok, secret)
	if err == nil {
		t.Error("expected error for expired token")
	}
}

func TestEchoMiddleware_ValidToken(t *testing.T) {
	tok, _ := jwt.Sign(jwt.Claims{UserID: "42"}, secret)

	e := echo.New()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	mw := jwt.EchoMiddleware(secret)
	err := mw(func(c echo.Context) error {
		claims := jwt.FromEcho(c)
		if claims == nil || claims.UserID != "42" {
			t.Errorf("expected claims with UserID=42")
		}
		return c.NoContent(http.StatusOK)
	})(c)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", rec.Code)
	}
}

func TestEchoMiddleware_MissingToken(t *testing.T) {
	e := echo.New()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	mw := jwt.EchoMiddleware(secret)
	_ = mw(func(c echo.Context) error { return c.NoContent(http.StatusOK) })(c)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", rec.Code)
	}
}

func TestEchoMiddleware_Skipper(t *testing.T) {
	e := echo.New()
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	skipHealth := func(c echo.Context) bool { return c.Request().URL.Path == "/health" }
	mw := jwt.EchoMiddleware(secret, skipHealth)
	_ = mw(func(c echo.Context) error { return c.NoContent(http.StatusOK) })(c)
	if rec.Code != http.StatusOK {
		t.Errorf("skipper: expected 200, got %d", rec.Code)
	}
}

func TestGRPCInterceptor_ValidToken(t *testing.T) {
	tok, _ := jwt.Sign(jwt.Claims{UserID: "grpc-user"}, secret)
	interceptor := jwt.UnaryServerInterceptor(secret)

	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+tok))
	_, err := interceptor(ctx, nil, &grpc.UnaryServerInfo{}, func(ctx context.Context, req any) (any, error) {
		claims := jwt.FromContext(ctx)
		if claims == nil || claims.UserID != "grpc-user" {
			t.Errorf("expected claims with UserID=grpc-user")
		}
		return nil, nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestGRPCInterceptor_MissingMetadata(t *testing.T) {
	interceptor := jwt.UnaryServerInterceptor(secret)
	_, err := interceptor(context.Background(), nil, &grpc.UnaryServerInfo{}, func(ctx context.Context, req any) (any, error) {
		return nil, nil
	})
	if err == nil {
		t.Error("expected error for missing authorization metadata")
	}
}
