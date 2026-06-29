// Package jwt provides JWT signing, parsing, and middleware for Echo and gRPC.
// Uses HMAC-SHA256 (HS256) by default; supports RS256 via RSAConfig.
//
// # Sign and parse
//
//	tok, err := jwt.Sign(jwt.Claims{UserID: "42", Roles: []string{"admin"}}, secret)
//	claims, err := jwt.Parse(tok, secret)
//
// # Echo middleware
//
//	e.Use(jwt.EchoMiddleware(secret))
//	// in handler: claims := jwt.FromEcho(c)
//
// # gRPC interceptor
//
//	grpc.NewServer(grpc.ChainUnaryInterceptor(jwt.UnaryServerInterceptor(secret)))
//	// in handler: claims := jwt.FromContext(ctx)
package jwt

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type contextKey struct{}

// Claims holds the standard registered claims plus gotech-hub service fields.
type Claims struct {
	gojwt.RegisteredClaims
	UserID string   `json:"uid,omitempty"`
	Roles  []string `json:"roles,omitempty"`
}

// Sign creates a signed HS256 JWT from claims using secret.
// If ExpiresAt is zero, the token expires in 1 hour.
func Sign(claims Claims, secret []byte) (string, error) {
	if claims.ExpiresAt == nil {
		claims.ExpiresAt = gojwt.NewNumericDate(time.Now().Add(time.Hour))
	}
	tok := gojwt.NewWithClaims(gojwt.SigningMethodHS256, claims)
	return tok.SignedString(secret)
}

// Parse validates tokenStr and returns its Claims. Returns a descriptive error
// on expiry, bad signature, or malformed token.
func Parse(tokenStr string, secret []byte) (*Claims, error) {
	tok, err := gojwt.ParseWithClaims(tokenStr, &Claims{}, func(t *gojwt.Token) (any, error) {
		if _, ok := t.Method.(*gojwt.SigningMethodHMAC); !ok {
			return nil, errors.New("jwt: unexpected signing method")
		}
		return secret, nil
	})
	if err != nil {
		return nil, err
	}
	claims, ok := tok.Claims.(*Claims)
	if !ok || !tok.Valid {
		return nil, errors.New("jwt: invalid token")
	}
	return claims, nil
}

// FromContext retrieves Claims injected by UnaryServerInterceptor.
// Returns nil if no claims are present.
func FromContext(ctx context.Context) *Claims {
	c, _ := ctx.Value(contextKey{}).(*Claims)
	return c
}

// FromEcho retrieves Claims injected by EchoMiddleware.
// Returns nil if no claims are present.
func FromEcho(c echo.Context) *Claims {
	v, _ := c.Get("jwt_claims").(*Claims)
	return v
}

// EchoMiddleware returns an Echo middleware that validates the Bearer token in
// the Authorization header and stores the parsed Claims in the context.
// Unauthenticated requests receive 401; invalid tokens receive 401.
func EchoMiddleware(secret []byte, skippers ...func(echo.Context) bool) echo.MiddlewareFunc {
	skip := func(c echo.Context) bool {
		for _, fn := range skippers {
			if fn(c) {
				return true
			}
		}
		return false
	}
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			if skip(c) {
				return next(c)
			}
			raw, err := extractBearer(c.Request().Header.Get("Authorization"))
			if err != nil {
				return c.JSON(http.StatusUnauthorized, map[string]string{"error": err.Error()})
			}
			claims, err := Parse(raw, secret)
			if err != nil {
				return c.JSON(http.StatusUnauthorized, map[string]string{"error": "invalid or expired token"})
			}
			c.Set("jwt_claims", claims)
			return next(c)
		}
	}
}

// UnaryServerInterceptor returns a gRPC interceptor that validates the Bearer
// token in the "authorization" metadata key and injects Claims into ctx.
func UnaryServerInterceptor(secret []byte) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		md, _ := metadata.FromIncomingContext(ctx)
		vals := md.Get("authorization")
		if len(vals) == 0 {
			return nil, status.Error(codes.Unauthenticated, "missing authorization metadata")
		}
		raw, err := extractBearer(vals[0])
		if err != nil {
			return nil, status.Error(codes.Unauthenticated, err.Error())
		}
		claims, err := Parse(raw, secret)
		if err != nil {
			return nil, status.Error(codes.Unauthenticated, "invalid or expired token")
		}
		return handler(context.WithValue(ctx, contextKey{}, claims), req)
	}
}

func extractBearer(header string) (string, error) {
	if header == "" {
		return "", errors.New("missing Authorization header")
	}
	parts := strings.SplitN(header, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", errors.New("Authorization header must be 'Bearer <token>'")
	}
	return parts[1], nil
}
