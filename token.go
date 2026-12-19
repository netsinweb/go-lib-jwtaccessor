package jwtaccessor

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v4"
)

type JwtAccessConfig struct {
	ApiSecret string `json:"ApiSecret"`
}

type JwtAccessor struct {
	conf JwtAccessConfig
}

func NewJwtAccessor(c JwtAccessConfig) *JwtAccessor {
	return &JwtAccessor{
		conf: c,
	}
}

func extractTokenString(c *gin.Context) string {
	bearToken := c.Request.Header.Get("Authorization")
	strArr := strings.Split(bearToken, " ")
	if len(strArr) == 2 {
		return strArr[1]
	}

	return ""
}

func (t *JwtAccessor) parseToken(tokenString string) (*jwt.Token, error) {
	token, err := jwt.Parse(tokenString, func(token *jwt.Token) (any, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("parseToken: invalid token (tokenString=%s)", tokenString)
		}
		return []byte(t.conf.ApiSecret), nil
	})
	if err != nil {
		return nil, fmt.Errorf("parseToken: jwt parse error: %w", err)
	}

	return token, nil
}

func (t *JwtAccessor) tokenValid(c *gin.Context) error {
	tokenString := extractTokenString(c)
	token, err := t.parseToken(tokenString)
	if err != nil {
		return fmt.Errorf("tokenValid: %w", err)
	}

	if !token.Valid {
		return errors.New("tokenValid: invalid token")
	}
	return nil
}

// JwtAuthMiddlewareはhttpのmidlewareとして、JWT Tokenの検証を行います。
// Tokenが不正とされた場合、http.StatusUnauthorized(401)でエラーレスポンスを返します。
// レスポンスには、有効期限切れの場合は「TIME_EXPIRE」、それ以外は「INVALID_TOKEN」をcodeとして返信します。
// JwtAuthMiddleware acts as an HTTP middleware that validates JWT tokens.
// If a token is determined to be invalid, it returns an error response with an HTTP status of 401 (Unauthorized).
// The response includes a 'code' field: 'TIME_EXPIRE' if the token has expired, or 'INVALID_TOKEN' otherwise.
func (t *JwtAccessor) JwtAuthMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		err := t.tokenValid(c)
		if err != nil {
			if errors.Is(err, jwt.ErrTokenExpired) || errors.Is(err, jwt.ErrTokenNotValidYet) {
				c.Header("Content-Type", "application/problem+json; charset=utf-8")
				c.JSON(http.StatusUnauthorized, gin.H{
					"Title":    "Token is expired",
					"Status":   http.StatusUnauthorized,
					"Instance": c.Request.URL.Path,
					"code":     errCodeTimeExpire,
				})
				c.Abort()
				return
			}
			slog.Error("JwtAccessor.JwtAuthMiddleware", slog.Int("StatusCode", http.StatusUnauthorized), slog.String("error", err.Error()))
			c.Header("Content-Type", "application/problem+json; charset=utf-8")
			c.JSON(http.StatusUnauthorized, gin.H{
				"Title":    "Invalid Token",
				"Status":   http.StatusUnauthorized,
				"Instance": c.Request.URL.Path,
				"code":     errCodeTimeExpire,
			})
			c.Abort()
			return
		}
		c.Next()
	}
}

// ExtracthToken はTokenの中に格納されているデータを取得します。
// 返値はmap[string]any 型になりますので `.(string)` などで適切な形に定義し直して利用します。
// ExtractToken retrieves the data stored within a token.
// The return value is of type `map[string]any`,
// so you should cast it to the appropriate type (e.g., using `.(string)`) before use.
func (t *JwtAccessor) ExtracthToken(c *gin.Context) (map[string]any, error) {
	const METHOD_NAME = "jwtgenerater.ExtracthToken"
	tokenString := extractTokenString(c)
	token, err := t.parseToken(tokenString)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", METHOD_NAME, err)
	}

	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok || !token.Valid {
		return nil, fmt.Errorf("%s: not get claims", METHOD_NAME)
	}

	return claims, nil
}
