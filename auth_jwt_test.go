package jwt

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/appleboy/gin-jwt/v3/core"

	"github.com/appleboy/gofight/v2"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

// Login form structure.
type Login struct {
	Username string `form:"username" json:"username" binding:"required"`
	Password string `form:"password" json:"password" binding:"required"`
}

const (
	testAdmin      = "admin"
	testJWT        = "jwt"
	testUser       = "test"
	testPassword   = testAdmin
	testUserPasswd = testUser
)

var (
	key                  = []byte("secret key")
	defaultAuthenticator = func(c *gin.Context) (any, error) {
		var loginVals Login
		userID := loginVals.Username
		password := loginVals.Password

		if userID == testAdmin && password == testPassword {
			return userID, nil
		}

		return userID, ErrFailedAuthentication
	}
)

func makeTokenString(signingAlgorithm, username string) string {
	if signingAlgorithm == "" {
		signingAlgorithm = "HS256"
	}

	token := jwt.New(jwt.GetSigningMethod(signingAlgorithm))
	claims := token.Claims.(jwt.MapClaims)
	claims["identity"] = username
	claims["exp"] = time.Now().Add(time.Hour).Unix()
	claims["orig_iat"] = time.Now().Unix()
	var tokenString string
	if signingAlgorithm == "RS256" {
		keyData, _ := os.ReadFile("testdata/jwtRS256.key")
		signKey, _ := jwt.ParseRSAPrivateKeyFromPEM(keyData)
		tokenString, _ = token.SignedString(signKey)
	} else {
		tokenString, _ = token.SignedString(key)
	}

	return tokenString
}

func keyFunc(token *jwt.Token) (any, error) {
	cert, err := os.ReadFile("testdata/jwtRS256.key.pub")
	if err != nil {
		return nil, err
	}
	return jwt.ParseRSAPublicKeyFromPEM(cert)
}

func TestMissingKey(t *testing.T) {
	_, err := New(&GinJWTMiddleware{
		Realm:         "test zone",
		Timeout:       time.Hour,
		MaxRefresh:    time.Hour * 24,
		Authenticator: defaultAuthenticator,
	})

	require.Error(t, err)
	assert.Equal(t, ErrMissingSecretKey, err)
}

func TestMissingPrivKey(t *testing.T) {
	_, err := New(&GinJWTMiddleware{
		Realm:            "zone",
		SigningAlgorithm: "RS256",
		PrivKeyFile:      "nonexisting",
	})

	require.Error(t, err)
	assert.Equal(t, ErrNoPrivKeyFile, err)
}

func TestMissingPubKey(t *testing.T) {
	_, err := New(&GinJWTMiddleware{
		Realm:            "zone",
		SigningAlgorithm: "RS256",
		PrivKeyFile:      "testdata/jwtRS256.key",
		PubKeyFile:       "nonexisting",
	})

	require.Error(t, err)
	assert.Equal(t, ErrNoPubKeyFile, err)
}

func TestInvalidPrivKey(t *testing.T) {
	_, err := New(&GinJWTMiddleware{
		Realm:            "zone",
		SigningAlgorithm: "RS256",
		PrivKeyFile:      "testdata/invalidprivkey.key",
		PubKeyFile:       "testdata/jwtRS256.key.pub",
	})

	require.Error(t, err)
	assert.Equal(t, ErrInvalidPrivKey, err)
}

func TestInvalidPrivKeyBytes(t *testing.T) {
	_, err := New(&GinJWTMiddleware{
		Realm:            "zone",
		SigningAlgorithm: "RS256",
		PrivKeyBytes:     []byte("Invalid_Private_Key"),
		PubKeyFile:       "testdata/jwtRS256.key.pub",
	})

	require.Error(t, err)
	assert.Equal(t, ErrInvalidPrivKey, err)
}

func TestInvalidPubKey(t *testing.T) {
	_, err := New(&GinJWTMiddleware{
		Realm:            "zone",
		SigningAlgorithm: "RS256",
		PrivKeyFile:      "testdata/jwtRS256.key",
		PubKeyFile:       "testdata/invalidpubkey.key",
	})

	require.Error(t, err)
	assert.Equal(t, ErrInvalidPubKey, err)
}

func TestInvalidPubKeyBytes(t *testing.T) {
	_, err := New(&GinJWTMiddleware{
		Realm:            "zone",
		SigningAlgorithm: "RS256",
		PrivKeyFile:      "testdata/jwtRS256.key",
		PubKeyBytes:      []byte("Invalid_Private_Key"),
	})

	require.Error(t, err)
	assert.Equal(t, ErrInvalidPubKey, err)
}

func TestMissingTimeOut(t *testing.T) {
	authMiddleware, err := New(&GinJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Authenticator: defaultAuthenticator,
	})

	require.NoError(t, err)
	assert.Equal(t, time.Hour, authMiddleware.Timeout)
}

func TestMissingTokenLookup(t *testing.T) {
	authMiddleware, err := New(&GinJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Authenticator: defaultAuthenticator,
	})

	require.NoError(t, err)
	assert.Equal(t, "header:Authorization", authMiddleware.TokenLookup)
}

func helloHandler(c *gin.Context) {
	c.JSON(200, gin.H{
		"text":  "Hello World.",
		"token": GetToken(c),
	})
}

// getRefreshTokenFromLogin performs a login and returns the refresh token from the response
func getRefreshTokenFromLogin(handler *gin.Engine) string {
	r := gofight.New()
	var refreshToken string

	r.POST("/login").
		SetJSON(gofight.D{
			"username": testAdmin,
			"password": testAdmin,
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			if r.Code == http.StatusOK {
				refreshToken = gjson.Get(r.Body.String(), "refresh_token").String()
			}
		})

	return refreshToken
}

func ginHandler(auth *GinJWTMiddleware) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()

	r.POST("/login", auth.LoginHandler)
	r.POST("/logout", auth.LogoutHandler)
	r.POST("/refresh", auth.RefreshHandler)

	group := r.Group("/auth")
	// Refresh time can be longer than token timeout
	group.POST("/refresh_token", auth.RefreshHandler)
	group.Use(auth.MiddlewareFunc())
	{
		group.GET("/hello", helloHandler)
	}

	// Add back the param-based endpoint for testing
	r.GET("/g/:token/hello", auth.MiddlewareFunc(), helloHandler)

	return r
}

func TestMissingAuthenticatorForLoginHandler(t *testing.T) {
	authMiddleware, err := New(&GinJWTMiddleware{
		Realm:      "test zone",
		Key:        key,
		Timeout:    time.Hour,
		MaxRefresh: time.Hour * 24,
	})

	require.NoError(t, err)

	handler := ginHandler(authMiddleware)
	r := gofight.New()

	r.POST("/login").
		SetJSON(gofight.D{
			"username": testAdmin,
			"password": testAdmin,
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			message := gjson.Get(r.Body.String(), "message")

			assert.Equal(t, ErrMissingAuthenticatorFunc.Error(), message.String())
			assert.Equal(t, http.StatusInternalServerError, r.Code)
		})
}

func TestLoginHandler(t *testing.T) {
	// the middleware to test
	cookieName := testJWT
	cookieDomain := "example.com"
	authMiddleware, err := New(&GinJWTMiddleware{
		Realm: "test zone",
		Key:   key,
		PayloadFunc: func(data any) jwt.MapClaims {
			// Set custom claim, to be checked in Authorizer method
			return jwt.MapClaims{"testkey": "testval", "exp": 0}
		},
		Authenticator: func(c *gin.Context) (any, error) {
			var loginVals Login
			if binderr := c.ShouldBind(&loginVals); binderr != nil {
				return "", ErrMissingLoginValues
			}
			userID := loginVals.Username
			password := loginVals.Password
			if userID == testAdmin && password == testPassword {
				return userID, nil
			}
			return "", ErrFailedAuthentication
		},
		Authorizer: func(c *gin.Context, user any) bool {
			return true
		},
		LoginResponse: func(c *gin.Context, token *core.Token) {
			cookie, err := c.Cookie(testJWT)
			if err != nil {
				log.Println(err)
			}

			expire := time.Unix(token.ExpiresAt, 0)
			c.JSON(http.StatusOK, gin.H{
				"code":    http.StatusOK,
				"token":   token.AccessToken,
				"expire":  expire.Format(time.RFC3339),
				"message": "login successfully",
				"cookie":  cookie,
			})
		},
		SendCookie:   true,
		CookieName:   cookieName,
		CookieDomain: cookieDomain,
		TimeFunc:     func() time.Time { return time.Now().Add(time.Duration(5) * time.Minute) },
	})

	require.NoError(t, err)

	handler := ginHandler(authMiddleware)

	r := gofight.New()

	r.POST("/login").
		SetJSON(gofight.D{
			"username": testAdmin,
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			message := gjson.Get(r.Body.String(), "message")

			assert.Equal(t, ErrMissingLoginValues.Error(), message.String())
			assert.Equal(t, http.StatusUnauthorized, r.Code)

			assert.Equal(t, "application/json; charset=utf-8", r.HeaderMap.Get("Content-Type"))
		})

	r.POST("/login").
		SetJSON(gofight.D{
			"username": testAdmin,
			"password": "test",
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			message := gjson.Get(r.Body.String(), "message")
			assert.Equal(t, ErrFailedAuthentication.Error(), message.String())
			assert.Equal(t, http.StatusUnauthorized, r.Code)
		})

	r.POST("/login").
		SetJSON(gofight.D{
			"username": testAdmin,
			"password": testAdmin,
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			message := gjson.Get(r.Body.String(), "message")
			assert.Equal(t, "login successfully", message.String())
			assert.Equal(t, http.StatusOK, r.Code)

			assert.True(t, strings.HasPrefix(r.HeaderMap.Get("Set-Cookie"), "jwt="))

			assert.True(
				t,
				strings.HasSuffix(
					r.HeaderMap.Get("Set-Cookie"),
					"; Path=/; Domain=example.com; Max-Age=3600",
				),
			)
		})
}

func TestParseToken(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&GinJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Timeout:       time.Hour,
		MaxRefresh:    time.Hour * 24,
		Authenticator: defaultAuthenticator,
	})

	handler := ginHandler(authMiddleware)

	r := gofight.New()

	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "",
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusUnauthorized, r.Code)
		})

	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "Test 1234",
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusUnauthorized, r.Code)
		})

	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "Bearer " + makeTokenString("HS384", testAdmin),
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusUnauthorized, r.Code)
		})

	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "Bearer " + makeTokenString("HS256", testAdmin),
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusOK, r.Code)
		})
}

func TestParseTokenRS256(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&GinJWTMiddleware{
		Realm:            "test zone",
		Key:              key,
		Timeout:          time.Hour,
		MaxRefresh:       time.Hour * 24,
		SigningAlgorithm: "RS256",
		PrivKeyFile:      "testdata/jwtRS256.key",
		PubKeyFile:       "testdata/jwtRS256.key.pub",
		Authenticator:    defaultAuthenticator,
	})

	handler := ginHandler(authMiddleware)

	r := gofight.New()

	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "",
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusUnauthorized, r.Code)
		})

	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "Test 1234",
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusUnauthorized, r.Code)
		})

	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "Bearer " + makeTokenString("HS384", testAdmin),
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusUnauthorized, r.Code)
		})

	tokenString := makeTokenString("RS256", testAdmin)
	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "Bearer " + tokenString,
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusOK, r.Code)
			assert.Equal(t, tokenString, gjson.Get(r.Body.String(), "token").String())
		})
}

func TestParseTokenKeyFunc(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&GinJWTMiddleware{
		Realm:         "test zone",
		KeyFunc:       keyFunc,
		Timeout:       time.Hour,
		MaxRefresh:    time.Hour * 24,
		Authenticator: defaultAuthenticator,
		// make sure it skips these settings
		Key:              []byte(""),
		SigningAlgorithm: "RS256",
		PrivKeyFile:      "",
		PubKeyFile:       "",
	})

	handler := ginHandler(authMiddleware)

	r := gofight.New()

	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "",
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusUnauthorized, r.Code)
		})

	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "Test 1234",
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusUnauthorized, r.Code)
		})

	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "Bearer " + makeTokenString("HS384", testAdmin),
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusUnauthorized, r.Code)
		})

	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "Bearer " + makeTokenString("RS256", testAdmin),
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusOK, r.Code)
		})
}

func TestRefreshHandlerRS256(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&GinJWTMiddleware{
		Realm:            "test zone",
		Key:              key,
		Timeout:          time.Hour,
		MaxRefresh:       time.Hour * 24,
		SigningAlgorithm: "RS256",
		PrivKeyFile:      "testdata/jwtRS256.key",
		PubKeyFile:       "testdata/jwtRS256.key.pub",
		SendCookie:       true,
		CookieName:       testJWT,
		Authenticator:    defaultAuthenticator,
		RefreshResponse: func(c *gin.Context, token *core.Token) {
			cookie, err := c.Cookie(testJWT)
			if err != nil {
				log.Println(err)
			}

			expire := time.Unix(token.ExpiresAt, 0)
			c.JSON(http.StatusOK, gin.H{
				"code":    http.StatusOK,
				"token":   token.AccessToken,
				"expire":  expire.Format(time.RFC3339),
				"message": "refresh successfully",
				"cookie":  cookie,
			})
		},
	})

	handler := ginHandler(authMiddleware)

	r := gofight.New()

	// Test missing refresh token
	r.POST("/auth/refresh_token").
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusBadRequest, r.Code)
		})

	// Test invalid refresh token
	r.POST("/auth/refresh_token").
		SetJSON(gofight.D{
			"refresh_token": "invalid_token",
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusUnauthorized, r.Code)
		})

	// Test valid refresh token
	refreshToken := getRefreshTokenFromLogin(handler)
	if refreshToken != "" {
		r.POST("/auth/refresh_token").
			SetJSON(gofight.D{
				"refresh_token": refreshToken,
			}).
			Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
				message := gjson.Get(r.Body.String(), "message")
				assert.Equal(t, "refresh successfully", message.String())
				assert.Equal(t, http.StatusOK, r.Code)
				// Verify we get new tokens
				accessToken := gjson.Get(r.Body.String(), "access_token")
				newRefreshToken := gjson.Get(r.Body.String(), "refresh_token")
				assert.NotEmpty(t, accessToken.String())
				assert.NotEmpty(t, newRefreshToken.String())
				assert.NotEqual(
					t,
					refreshToken,
					newRefreshToken.String(),
				) // New refresh token should be different
			})
	}
}

func TestRefreshHandler(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&GinJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Timeout:       time.Hour,
		MaxRefresh:    time.Hour * 24,
		Authenticator: defaultAuthenticator,
	})

	handler := ginHandler(authMiddleware)

	r := gofight.New()

	// Test missing refresh token
	r.POST("/auth/refresh_token").
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusBadRequest, r.Code)
		})

	// Test invalid refresh token
	r.POST("/auth/refresh_token").
		SetJSON(gofight.D{
			"refresh_token": "invalid_token",
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusUnauthorized, r.Code)
		})

	// Test valid refresh token
	refreshToken := getRefreshTokenFromLogin(handler)
	if refreshToken != "" {
		r.POST("/auth/refresh_token").
			SetJSON(gofight.D{
				"refresh_token": refreshToken,
			}).
			Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
				assert.Equal(t, http.StatusOK, r.Code)
				// Verify we get new tokens
				accessToken := gjson.Get(r.Body.String(), "access_token")
				newRefreshToken := gjson.Get(r.Body.String(), "refresh_token")
				assert.NotEmpty(t, accessToken.String())
				assert.NotEmpty(t, newRefreshToken.String())
			})
	}
}

func TestValidRefreshToken(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&GinJWTMiddleware{
		Realm:               "test zone",
		Key:                 key,
		Timeout:             time.Hour,
		MaxRefresh:          2 * time.Hour,
		RefreshTokenTimeout: 24 * time.Hour, // Long refresh token timeout
		Authenticator:       defaultAuthenticator,
	})

	handler := ginHandler(authMiddleware)

	r := gofight.New()

	// Test that a valid refresh token still works
	refreshToken := getRefreshTokenFromLogin(handler)
	if refreshToken != "" {
		r.POST("/auth/refresh_token").
			SetJSON(gofight.D{
				"refresh_token": refreshToken,
			}).
			Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
				assert.Equal(t, http.StatusOK, r.Code)
			})
	}
}

func TestExpiredTokenOnRefreshHandler(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&GinJWTMiddleware{
		Realm:               "test zone",
		Key:                 key,
		Timeout:             time.Hour,
		RefreshTokenTimeout: time.Millisecond, // Very short refresh token timeout
		Authenticator:       defaultAuthenticator,
	})

	handler := ginHandler(authMiddleware)

	r := gofight.New()

	// Get a refresh token and wait for it to expire
	refreshToken := getRefreshTokenFromLogin(handler)
	if refreshToken != "" {
		// Wait for the refresh token to expire
		time.Sleep(2 * time.Millisecond)

		r.POST("/auth/refresh_token").
			SetJSON(gofight.D{
				"refresh_token": refreshToken,
			}).
			Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
				assert.Equal(t, http.StatusUnauthorized, r.Code)
			})
	}
}

func TestMaxRefreshEnforcedOnRefreshHandler(t *testing.T) {
	// Regression test for https://github.com/appleboy/gin-jwt/issues/359
	// MaxRefresh must be enforced by the RFC 6749 RefreshHandler, not just
	// CheckIfTokenExpire. The refresh token store expiry is capped at
	// min(RefreshTokenTimeout, MaxRefresh) so the token becomes invalid
	// once MaxRefresh elapses.
	//
	// Note: TimeFunc cannot be used to avoid sleep because the in-memory
	// store's IsExpired() uses time.Now() directly, not TimeFunc.
	authMiddleware, _ := New(&GinJWTMiddleware{
		Realm:               "test zone",
		Key:                 key,
		Timeout:             time.Hour,
		MaxRefresh:          2 * time.Second,
		RefreshTokenTimeout: 24 * time.Hour,
		Authenticator:       validAuthenticator,
	})

	handler := ginHandler(authMiddleware)

	r := gofight.New()

	refreshToken := getRefreshTokenFromLogin(handler)
	require.NotEmpty(t, refreshToken, "expected a refresh token from login")

	// Wait until MaxRefresh has elapsed, then verify the original refresh
	// token is rejected. We cannot poll with require.Eventually because a
	// successful refresh revokes the token (rotation), producing a false
	// positive on subsequent attempts.
	time.Sleep(3 * time.Second)

	r.POST("/auth/refresh_token").
		SetJSON(gofight.D{
			"refresh_token": refreshToken,
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusUnauthorized, r.Code)
		})
}

func TestMaxRefreshAllowsRefreshWithinWindow(t *testing.T) {
	// Verify that refresh works when MaxRefresh has NOT elapsed
	authMiddleware, _ := New(&GinJWTMiddleware{
		Realm:               "test zone",
		Key:                 key,
		Timeout:             time.Hour,
		MaxRefresh:          time.Hour,      // Long MaxRefresh
		RefreshTokenTimeout: 24 * time.Hour, // Long refresh token timeout
		Authenticator:       validAuthenticator,
	})

	handler := ginHandler(authMiddleware)

	r := gofight.New()

	refreshToken := getRefreshTokenFromLogin(handler)
	require.NotEmpty(t, refreshToken, "expected a refresh token from login")

	r.POST("/auth/refresh_token").
		SetJSON(gofight.D{
			"refresh_token": refreshToken,
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusOK, r.Code)
		})
}

func TestAuthorizer(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&GinJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Timeout:       time.Hour,
		MaxRefresh:    time.Hour * 24,
		Authenticator: defaultAuthenticator,
		Authorizer: func(c *gin.Context, data any) bool {
			return data.(string) == testAdmin
		},
	})

	handler := ginHandler(authMiddleware)

	r := gofight.New()

	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "Bearer " + makeTokenString("HS256", "test"),
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusForbidden, r.Code)
		})

	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "Bearer " + makeTokenString("HS256", testAdmin),
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusOK, r.Code)
		})
}

func TestParseTokenWithJsonNumber(t *testing.T) {
	authMiddleware, _ := New(&GinJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Timeout:       time.Hour,
		MaxRefresh:    time.Hour * 24,
		Authenticator: defaultAuthenticator,
		Unauthorized: func(c *gin.Context, code int, message string) {
			c.String(code, message)
		},
		ParseOptions: []jwt.ParserOption{jwt.WithJSONNumber()},
	})

	handler := ginHandler(authMiddleware)

	r := gofight.New()

	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "Bearer " + makeTokenString("HS256", testAdmin),
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusOK, r.Code)
		})
}

func TestClaimsDuringAuthorization(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&GinJWTMiddleware{
		Realm:      "test zone",
		Key:        key,
		Timeout:    time.Hour,
		MaxRefresh: time.Hour * 24,
		PayloadFunc: func(data any) jwt.MapClaims {
			if v, ok := data.(jwt.MapClaims); ok {
				return v
			}

			if reflect.TypeOf(data).String() != "string" {
				return jwt.MapClaims{}
			}

			var testkey string
			switch data.(string) {
			case testAdmin:
				testkey = "1234"
			case testUser:
				testkey = "5678"
			case "Guest":
				testkey = ""
			}
			// Set custom claim, to be checked in Authorizer method
			now := time.Now()
			return jwt.MapClaims{
				"identity": data.(string),
				"testkey":  testkey,
				"exp":      now.Add(time.Hour).Unix(),
				"iat":      now.Unix(),
				"nbf":      now.Unix(),
			}
		},
		Authenticator: func(c *gin.Context) (any, error) {
			var loginVals Login

			if err := c.BindJSON(&loginVals); err != nil {
				return "", ErrMissingLoginValues
			}

			userID := loginVals.Username
			password := loginVals.Password

			if userID == testAdmin && password == testPassword {
				return userID, nil
			}

			if userID == testUser && password == testUserPasswd {
				return userID, nil
			}

			return "Guest", ErrFailedAuthentication
		},
		Authorizer: func(c *gin.Context, user any) bool {
			jwtClaims := ExtractClaims(c)

			if jwtClaims["identity"] == "administrator" {
				return true
			}

			if jwtClaims["testkey"] == "1234" && jwtClaims["identity"] == testAdmin {
				return true
			}

			if jwtClaims["testkey"] == "5678" && jwtClaims["identity"] == testUser {
				return true
			}

			return false
		},
	})

	r := gofight.New()
	handler := ginHandler(authMiddleware)

	userToken, _, _ := authMiddleware.generateAccessToken(jwt.MapClaims{
		"identity": "administrator",
	})

	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "Bearer " + userToken,
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusOK, r.Code)
		})

	r.POST("/login").
		SetJSON(gofight.D{
			"username": testAdmin,
			"password": testAdmin,
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			token := gjson.Get(r.Body.String(), "access_token")
			userToken = token.String()
			assert.Equal(t, http.StatusOK, r.Code)
		})

	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "Bearer " + userToken,
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusOK, r.Code)
		})

	r.POST("/login").
		SetJSON(gofight.D{
			"username": "test",
			"password": "test",
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			token := gjson.Get(r.Body.String(), "access_token")
			userToken = token.String()
			assert.Equal(t, http.StatusOK, r.Code)
		})

	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "Bearer " + userToken,
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusOK, r.Code)
		})
}

func ConvertClaims(claims jwt.MapClaims) map[string]any {
	return map[string]any{}
}

func TestEmptyClaims(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&GinJWTMiddleware{
		Realm:      "test zone",
		Key:        key,
		Timeout:    time.Hour,
		MaxRefresh: time.Hour * 24,
		Authenticator: func(c *gin.Context) (any, error) {
			var loginVals Login
			userID := loginVals.Username
			password := loginVals.Password

			if userID == testAdmin && password == testPassword {
				return "", nil
			}

			if userID == testUser && password == testUserPasswd {
				return "Administrator", nil
			}

			return userID, ErrFailedAuthentication
		},
		Unauthorized: func(c *gin.Context, code int, message string) {
			assert.Empty(t, ExtractClaims(c))
			assert.Empty(t, ConvertClaims(ExtractClaims(c)))
			c.String(code, message)
		},
	})

	r := gofight.New()
	handler := ginHandler(authMiddleware)

	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "Bearer 1234",
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusUnauthorized, r.Code)
		})

	assert.Empty(t, jwt.MapClaims{})
}

func TestUnauthorized(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&GinJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Timeout:       time.Hour,
		MaxRefresh:    time.Hour * 24,
		Authenticator: defaultAuthenticator,
		Unauthorized: func(c *gin.Context, code int, message string) {
			c.String(code, message)
		},
	})

	handler := ginHandler(authMiddleware)

	r := gofight.New()

	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "Bearer 1234",
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusUnauthorized, r.Code)
		})
}

func TestTokenExpire(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&GinJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Timeout:       time.Hour,
		MaxRefresh:    -time.Second,
		Authenticator: defaultAuthenticator,
		Unauthorized: func(c *gin.Context, code int, message string) {
			c.String(code, message)
		},
	})

	handler := ginHandler(authMiddleware)

	r := gofight.New()

	// Test with missing refresh token (should return 400 bad request)
	r.POST("/auth/refresh_token").
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusBadRequest, r.Code)
		})
}

func TestTokenFromQueryString(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&GinJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Timeout:       time.Hour,
		Authenticator: defaultAuthenticator,
		Unauthorized: func(c *gin.Context, code int, message string) {
			c.String(code, message)
		},
		TokenLookup: "query:token",
	})

	handler := ginHandler(authMiddleware)

	r := gofight.New()

	userToken, _, _ := authMiddleware.generateAccessToken(jwt.MapClaims{
		"identity": testAdmin,
	})

	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "Bearer " + userToken,
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusUnauthorized, r.Code)
		})

	r.GET("/auth/hello?token="+userToken).
		SetHeader(gofight.H{
			"Authorization": "Bearer " + userToken,
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusOK, r.Code)
		})
}

func TestTokenFromParamPath(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&GinJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Timeout:       time.Hour,
		Authenticator: defaultAuthenticator,
		Unauthorized: func(c *gin.Context, code int, message string) {
			c.String(code, message)
		},
		TokenLookup: "param:token",
	})

	handler := ginHandler(authMiddleware)

	r := gofight.New()

	userToken, _, _ := authMiddleware.generateAccessToken(jwt.MapClaims{
		"identity": testAdmin,
	})

	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "Bearer " + userToken,
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusUnauthorized, r.Code)
		})

	r.GET("/g/"+userToken+"/hello").
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusOK, r.Code)
		})
}

func TestTokenFromCookieString(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&GinJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Timeout:       time.Hour,
		Authenticator: defaultAuthenticator,
		Unauthorized: func(c *gin.Context, code int, message string) {
			c.String(code, message)
		},
		TokenLookup: "cookie:token",
	})

	handler := ginHandler(authMiddleware)

	r := gofight.New()

	userToken, _, _ := authMiddleware.generateAccessToken(jwt.MapClaims{
		"identity": testAdmin,
	})

	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "Bearer " + userToken,
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusUnauthorized, r.Code)
		})

	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "Bearer " + userToken,
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			token := gjson.Get(r.Body.String(), "token")
			assert.Equal(t, http.StatusUnauthorized, r.Code)
			assert.Empty(t, token.String())
		})

	r.GET("/auth/hello").
		SetCookie(gofight.H{
			"token": userToken,
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusOK, r.Code)
		})

	r.GET("/auth/hello").
		SetCookie(gofight.H{
			"token": userToken,
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			token := gjson.Get(r.Body.String(), "token")
			assert.Equal(t, http.StatusOK, r.Code)
			assert.Equal(t, userToken, token.String())
		})
}

func TestDefineTokenHeadName(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&GinJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Timeout:       time.Hour,
		TokenHeadName: "JWTTOKEN       ",
		Authenticator: defaultAuthenticator,
	})

	handler := ginHandler(authMiddleware)

	r := gofight.New()

	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "Bearer " + makeTokenString("HS256", testAdmin),
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusUnauthorized, r.Code)
		})

	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "JWTTOKEN " + makeTokenString("HS256", "admin"),
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusOK, r.Code)
		})
}

func TestHTTPStatusMessageFunc(t *testing.T) {
	successError := errors.New("Successful test error")
	failedError := errors.New("Failed test error")
	successMessage := "Overwrite error message."

	authMiddleware, _ := New(&GinJWTMiddleware{
		Key:           key,
		Timeout:       time.Hour,
		MaxRefresh:    time.Hour * 24,
		Authenticator: defaultAuthenticator,

		HTTPStatusMessageFunc: func(c *gin.Context, e error) string {
			if e == successError {
				return successMessage
			}

			return e.Error()
		},
	})

	successString := authMiddleware.HTTPStatusMessageFunc(nil, successError)
	failedString := authMiddleware.HTTPStatusMessageFunc(nil, failedError)

	assert.Equal(t, successMessage, successString)
	assert.NotEqual(t, successMessage, failedString)
}

func TestSendAuthorizationBool(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&GinJWTMiddleware{
		Realm:             "test zone",
		Key:               key,
		Timeout:           time.Hour,
		MaxRefresh:        time.Hour * 24,
		Authenticator:     defaultAuthenticator,
		SendAuthorization: true,
		Authorizer: func(c *gin.Context, data any) bool {
			return data.(string) == testAdmin
		},
	})

	handler := ginHandler(authMiddleware)

	r := gofight.New()

	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "Bearer " + makeTokenString("HS256", "test"),
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusForbidden, r.Code)
		})

	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "Bearer " + makeTokenString("HS256", testAdmin),
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			token := r.HeaderMap.Get("Authorization")
			assert.Equal(t, "Bearer "+makeTokenString("HS256", testAdmin), token)
			assert.Equal(t, http.StatusOK, r.Code)
		})
}

func TestExpiredTokenOnAuth(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&GinJWTMiddleware{
		Realm:             "test zone",
		Key:               key,
		Timeout:           time.Hour,
		MaxRefresh:        time.Hour * 24,
		Authenticator:     defaultAuthenticator,
		SendAuthorization: true,
		Authorizer: func(c *gin.Context, data any) bool {
			return data.(string) == testAdmin
		},
		TimeFunc: func() time.Time {
			return time.Now().AddDate(0, 0, 1)
		},
	})

	handler := ginHandler(authMiddleware)

	r := gofight.New()

	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "Bearer " + makeTokenString("HS256", testAdmin),
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusUnauthorized, r.Code)
		})
}

func TestBadTokenOnRefreshHandler(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&GinJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Timeout:       time.Hour,
		Authenticator: defaultAuthenticator,
	})

	handler := ginHandler(authMiddleware)

	r := gofight.New()

	// Test with bad refresh token
	r.POST("/auth/refresh_token").
		SetJSON(gofight.D{
			"refresh_token": "BadToken",
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusUnauthorized, r.Code)
		})
}

func TestExpiredField(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&GinJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Timeout:       time.Hour,
		Authenticator: defaultAuthenticator,
	})

	handler := ginHandler(authMiddleware)

	r := gofight.New()

	token := jwt.New(jwt.GetSigningMethod("HS256"))
	claims := token.Claims.(jwt.MapClaims)
	claims["identity"] = testAdmin
	claims["orig_iat"] = 0
	tokenString, _ := token.SignedString(key)

	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "Bearer " + tokenString,
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			message := gjson.Get(r.Body.String(), "message")

			assert.Equal(t, ErrMissingExpField.Error(), message.String())
			assert.Equal(t, http.StatusBadRequest, r.Code)
		})

	// wrong format
	claims["exp"] = "wrongFormatForExpiry"
	tokenString, _ = token.SignedString(key)

	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "Bearer " + tokenString,
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			message := gjson.Get(r.Body.String(), "message")

			assert.Equal(t, ErrWrongFormatOfExp.Error(), strings.ToLower(message.String()))
			assert.Equal(t, http.StatusBadRequest, r.Code)
		})
}

func TestExpiredFieldRequiredParserOption(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&GinJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Timeout:       time.Hour,
		Authenticator: defaultAuthenticator,
		ParseOptions:  []jwt.ParserOption{jwt.WithExpirationRequired()},
	})

	handler := ginHandler(authMiddleware)

	r := gofight.New()

	token := jwt.New(jwt.GetSigningMethod("HS256"))
	claims := token.Claims.(jwt.MapClaims)
	claims["identity"] = testAdmin
	claims["orig_iat"] = 0
	tokenString, _ := token.SignedString(key)

	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "Bearer " + tokenString,
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			message := gjson.Get(r.Body.String(), "message")

			assert.Equal(t, ErrMissingExpField.Error(), message.String())
			assert.Equal(t, http.StatusBadRequest, r.Code)
		})

	// wrong format
	claims["exp"] = "wrongFormatForExpiry"
	tokenString, _ = token.SignedString(key)

	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "Bearer " + tokenString,
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			message := gjson.Get(r.Body.String(), "message")

			assert.Equal(t, ErrWrongFormatOfExp.Error(), strings.ToLower(message.String()))
			assert.Equal(t, http.StatusBadRequest, r.Code)
		})
}

func TestCheckTokenString(t *testing.T) {
	// the middleware to test
	authMiddleware, _ := New(&GinJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Timeout:       1 * time.Second,
		Authenticator: defaultAuthenticator,
		Unauthorized: func(c *gin.Context, code int, message string) {
			c.String(code, message)
		},
		PayloadFunc: func(data any) jwt.MapClaims {
			if v, ok := data.(jwt.MapClaims); ok {
				return v
			}

			return nil
		},
	})

	handler := ginHandler(authMiddleware)

	r := gofight.New()

	userToken, _, _ := authMiddleware.generateAccessToken(jwt.MapClaims{
		"identity": testAdmin,
	})

	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "Bearer " + userToken,
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusOK, r.Code)
		})

	token, err := authMiddleware.ParseTokenString(userToken)
	require.NoError(t, err)
	claims := ExtractClaimsFromToken(token)
	assert.Equal(t, testAdmin, claims["identity"])

	time.Sleep(2 * time.Second)

	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "Bearer " + userToken,
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusUnauthorized, r.Code)
		})

	_, err = authMiddleware.ParseTokenString(userToken)
	require.Error(t, err)
	assert.Equal(t, jwt.MapClaims{}, ExtractClaimsFromToken(nil))
}

func TestLogout(t *testing.T) {
	cookieName := testJWT
	cookieDomain := "example.com"
	// the middleware to test
	authMiddleware, _ := New(&GinJWTMiddleware{
		Realm:         "test zone",
		Key:           key,
		Timeout:       time.Hour,
		Authenticator: defaultAuthenticator,
		SendCookie:    true,
		CookieName:    cookieName,
		CookieDomain:  cookieDomain,
	})

	handler := ginHandler(authMiddleware)

	r := gofight.New()

	r.POST("/logout").
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusOK, r.Code)

			assert.Equal(
				t,
				fmt.Sprintf("%s=; Path=/; Domain=%s; Max-Age=0", cookieName, cookieDomain),
				r.HeaderMap.Get("Set-Cookie"),
			)
		})
}

func TestSetCookie(t *testing.T) {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)

	mw, _ := New(&GinJWTMiddleware{
		Realm:          "test zone",
		Key:            key,
		Timeout:        time.Hour,
		Authenticator:  defaultAuthenticator,
		SendCookie:     true,
		CookieName:     testJWT,
		CookieMaxAge:   time.Hour,
		CookieDomain:   "example.com",
		SecureCookie:   false,
		CookieHTTPOnly: true,
		TimeFunc:       time.Now,
	})

	token := makeTokenString("HS384", testAdmin)

	mw.SetCookie(c, token)

	cookies := w.Result().Cookies()

	assert.Len(t, cookies, 1)

	cookie := cookies[0]
	assert.Equal(t, testJWT, cookie.Name)
	assert.Equal(t, token, cookie.Value)
	assert.Equal(t, "/", cookie.Path)
	assert.Equal(t, "example.com", cookie.Domain)
	assert.True(t, cookie.HttpOnly)
}

func TestTokenGenerator(t *testing.T) {
	authMiddleware, err := New(&GinJWTMiddleware{
		Realm:      "test zone",
		Key:        key,
		Timeout:    time.Hour,
		MaxRefresh: time.Hour * 24,
		Authenticator: func(c *gin.Context) (any, error) {
			return testAdmin, nil
		},
		PayloadFunc: func(data any) jwt.MapClaims {
			return jwt.MapClaims{
				"identity": data,
			}
		},
		Authorizer: func(c *gin.Context, data any) bool {
			return data == testAdmin
		},
		Unauthorized: func(c *gin.Context, code int, message string) {
			c.JSON(code, gin.H{
				"code":    code,
				"message": message,
			})
		},
	})

	require.NoError(t, err)

	userData := testAdmin
	ctx := t.Context()
	tokenPair, err := authMiddleware.TokenGenerator(ctx, userData)

	require.NoError(t, err)
	assert.NotNil(t, tokenPair)
	assert.NotEmpty(t, tokenPair.AccessToken)
	assert.NotEmpty(t, tokenPair.RefreshToken)
	assert.Equal(t, "Bearer", tokenPair.TokenType)
	assert.Greater(t, tokenPair.ExpiresAt, time.Now().Unix())
	assert.LessOrEqual(t, tokenPair.CreatedAt, time.Now().Unix())
	assert.Positive(t, tokenPair.ExpiresIn())

	// Validate that the access token is properly signed
	token, err := authMiddleware.ParseTokenString(tokenPair.AccessToken)
	require.NoError(t, err)
	assert.True(t, token.Valid)

	claims, ok := token.Claims.(jwt.MapClaims)
	assert.True(t, ok)
	assert.Equal(t, userData, claims["identity"])
}

func TestTokenGeneratorWithRevocation(t *testing.T) {
	authMiddleware, err := New(&GinJWTMiddleware{
		Realm:      "test zone",
		Key:        key,
		Timeout:    time.Hour,
		MaxRefresh: time.Hour * 24,
		Authenticator: func(c *gin.Context) (any, error) {
			return testAdmin, nil
		},
		PayloadFunc: func(data any) jwt.MapClaims {
			return jwt.MapClaims{
				"identity": data,
			}
		},
	})

	require.NoError(t, err)

	userData := testAdmin
	ctx := t.Context()

	// Generate first token pair
	oldTokenPair, err := authMiddleware.TokenGenerator(ctx, userData)
	require.NoError(t, err)

	// Verify old refresh token exists in store
	storedData, err := authMiddleware.validateRefreshToken(ctx, oldTokenPair.RefreshToken)
	require.NoError(t, err)
	assert.Equal(t, userData, storedData)

	// Generate new token pair with revocation
	newTokenPair, err := authMiddleware.TokenGeneratorWithRevocation(
		ctx,
		userData,
		oldTokenPair.RefreshToken,
	)
	require.NoError(t, err)
	assert.NotNil(t, newTokenPair)

	// Verify refresh tokens are different (access tokens might be the same if generated in same second)
	assert.NotEqual(t, oldTokenPair.RefreshToken, newTokenPair.RefreshToken)

	// Verify old refresh token is revoked
	_, err = authMiddleware.validateRefreshToken(ctx, oldTokenPair.RefreshToken)
	require.Error(t, err)

	// Verify new refresh token works
	storedData, err = authMiddleware.validateRefreshToken(ctx, newTokenPair.RefreshToken)
	require.NoError(t, err)
	assert.Equal(t, userData, storedData)

	// Test revoking already revoked token (should not fail)
	anotherTokenPair, err := authMiddleware.TokenGeneratorWithRevocation(
		ctx,
		userData,
		oldTokenPair.RefreshToken,
	)
	require.NoError(t, err)
	assert.NotNil(t, anotherTokenPair)

	// Test revoking non-existent token (should not fail)
	finalTokenPair, err := authMiddleware.TokenGeneratorWithRevocation(
		ctx,
		userData,
		"non_existent_token",
	)
	require.NoError(t, err)
	assert.NotNil(t, finalTokenPair)
}

func TestTokenStruct(t *testing.T) {
	authMiddleware, err := New(&GinJWTMiddleware{
		Realm:      "test zone",
		Key:        key,
		Timeout:    time.Hour,
		MaxRefresh: time.Hour * 24,
		Authenticator: func(c *gin.Context) (any, error) {
			return testAdmin, nil
		},
	})

	require.NoError(t, err)

	userData := testAdmin
	ctx := t.Context()
	tokenPair, err := authMiddleware.TokenGenerator(ctx, userData)
	require.NoError(t, err)

	// Test ExpiresIn method
	expiresIn := tokenPair.ExpiresIn()
	assert.Greater(t, expiresIn, int64(3500)) // Should be close to 3600 (1 hour)
	assert.LessOrEqual(t, expiresIn, int64(3600))

	// Test Token struct fields directly
	assert.NotEmpty(t, tokenPair.AccessToken)
	assert.Equal(t, "Bearer", tokenPair.TokenType)
	assert.NotEmpty(t, tokenPair.RefreshToken)
	assert.Greater(t, tokenPair.ExpiresAt, time.Now().Unix())
	assert.Positive(t, tokenPair.CreatedAt)
	assert.LessOrEqual(t, tokenPair.CreatedAt, time.Now().Unix())
}

func TestWWWAuthenticateHeader(t *testing.T) {
	testCases := []struct {
		name           string
		realm          string
		expectedHeader string
		authHeader     string
		tokenLookup    string
		setupRequest   func(r *gofight.RequestConfig)
		endpoint       string
	}{
		{
			name:           "default realm with invalid token",
			realm:          "test zone",
			expectedHeader: `Bearer realm="test zone"`,
			authHeader:     "Bearer invalid_token",
			endpoint:       "/auth/hello",
			setupRequest: func(r *gofight.RequestConfig) {
				r.SetHeader(gofight.H{
					"Authorization": "Bearer invalid_token",
				})
			},
		},
		{
			name:           "custom realm with empty auth header",
			realm:          "my custom realm",
			expectedHeader: `Bearer realm="my custom realm"`,
			authHeader:     "",
			endpoint:       "/auth/hello",
			setupRequest: func(r *gofight.RequestConfig) {
				// No Authorization header set
			},
		},
		{
			name:           "realm with special characters",
			realm:          `test-zone_123`,
			expectedHeader: `Bearer realm="test-zone_123"`,
			authHeader:     "Bearer invalid",
			endpoint:       "/auth/hello",
			setupRequest: func(r *gofight.RequestConfig) {
				r.SetHeader(gofight.H{
					"Authorization": "Bearer invalid",
				})
			},
		},
		{
			name:           "expired token",
			realm:          "test zone",
			expectedHeader: `Bearer realm="test zone"`,
			endpoint:       "/auth/hello",
			setupRequest: func(r *gofight.RequestConfig) {
				// Create an expired token
				token := jwt.New(jwt.GetSigningMethod("HS256"))
				claims := token.Claims.(jwt.MapClaims)
				claims["identity"] = testAdmin
				claims["exp"] = time.Now().Add(-time.Hour).Unix() // Expired 1 hour ago
				claims["orig_iat"] = time.Now().Add(-2 * time.Hour).Unix()
				tokenString, _ := token.SignedString(key)
				r.SetHeader(gofight.H{
					"Authorization": "Bearer " + tokenString,
				})
			},
		},
		{
			name:           "malformed token",
			realm:          "api realm",
			expectedHeader: `Bearer realm="api realm"`,
			endpoint:       "/auth/hello",
			setupRequest: func(r *gofight.RequestConfig) {
				r.SetHeader(gofight.H{
					"Authorization": "Bearer not.a.valid.jwt.token",
				})
			},
		},
		{
			name:           "missing Bearer prefix",
			realm:          "test zone",
			expectedHeader: `Bearer realm="test zone"`,
			endpoint:       "/auth/hello",
			setupRequest: func(r *gofight.RequestConfig) {
				r.SetHeader(gofight.H{
					"Authorization": "invalid_token_without_bearer",
				})
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			authMiddleware, err := New(&GinJWTMiddleware{
				Realm:         tc.realm,
				Key:           key,
				Timeout:       time.Hour,
				MaxRefresh:    time.Hour * 24,
				Authenticator: defaultAuthenticator,
			})
			require.NoError(t, err)

			handler := ginHandler(authMiddleware)
			r := gofight.New()

			request := r.GET(tc.endpoint)
			if tc.setupRequest != nil {
				tc.setupRequest(request)
			}

			request.Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
				assert.Equal(t, http.StatusUnauthorized, r.Code)
				assert.Equal(
					t,
					tc.expectedHeader,
					r.HeaderMap.Get("WWW-Authenticate"),
				)
			})
		})
	}
}

func TestWWWAuthenticateHeaderOnRefresh(t *testing.T) {
	authMiddleware, err := New(&GinJWTMiddleware{
		Realm:         "refresh realm",
		Key:           key,
		Timeout:       time.Hour,
		MaxRefresh:    time.Hour * 24,
		Authenticator: defaultAuthenticator,
	})
	require.NoError(t, err)

	handler := ginHandler(authMiddleware)
	r := gofight.New()

	// Test with invalid refresh token
	r.POST("/auth/refresh_token").
		SetJSON(gofight.D{
			"refresh_token": "invalid_refresh_token",
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusUnauthorized, r.Code)

			assert.Equal(t, `Bearer realm="refresh realm"`, r.HeaderMap.Get("WWW-Authenticate"))
		})
}

func TestWWWAuthenticateHeaderNotSetOnSuccess(t *testing.T) {
	authMiddleware, err := New(&GinJWTMiddleware{
		Realm:      "test zone",
		Key:        key,
		Timeout:    time.Hour,
		MaxRefresh: time.Hour * 24,
		Authenticator: func(c *gin.Context) (any, error) {
			var loginVals Login
			if err := c.ShouldBind(&loginVals); err != nil {
				return "", ErrMissingLoginValues
			}

			if loginVals.Username == testAdmin && loginVals.Password == testPassword {
				return loginVals.Username, nil
			}

			return "", ErrFailedAuthentication
		},
	})
	require.NoError(t, err)

	handler := ginHandler(authMiddleware)
	r := gofight.New()

	// Test successful login - WWW-Authenticate should not be set
	r.POST("/login").
		SetJSON(gofight.D{
			"username": testAdmin,
			"password": testAdmin,
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusOK, r.Code)
			assert.Empty(t, r.HeaderMap.Get("WWW-Authenticate"))
		})

	// Get a valid token for authenticated request
	token := makeTokenString("HS256", testAdmin)

	// Test successful authenticated request - WWW-Authenticate should not be set
	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "Bearer " + token,
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusOK, r.Code)
			assert.Empty(t, r.HeaderMap.Get("WWW-Authenticate"))
		})
}

func TestWWWAuthenticateHeaderWithDifferentRealms(t *testing.T) {
	realms := []string{
		"gin jwt",    // default
		"API Server", // with space
		"my-api",     // with dash
		"realm_test", // with underscore
		"MyApp v1.0", // with version
		"",           // empty (should use default)
	}

	for _, realm := range realms {
		t.Run(fmt.Sprintf("realm=%q", realm), func(t *testing.T) {
			authMiddleware, err := New(&GinJWTMiddleware{
				Realm:         realm,
				Key:           key,
				Timeout:       time.Hour,
				MaxRefresh:    time.Hour * 24,
				Authenticator: defaultAuthenticator,
			})
			require.NoError(t, err)

			handler := ginHandler(authMiddleware)
			r := gofight.New()

			expectedRealm := realm
			if expectedRealm == "" {
				expectedRealm = "gin jwt" // default realm
			}

			r.GET("/auth/hello").
				SetHeader(gofight.H{
					"Authorization": "Bearer invalid",
				}).
				Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
					assert.Equal(t, http.StatusUnauthorized, r.Code)
					assert.Equal(
						t,
						fmt.Sprintf(`Bearer realm="%s"`, expectedRealm),
						r.HeaderMap.Get("WWW-Authenticate"),
					)
				})
		})
	}
}

func TestStandardJWTClaimsInPayloadFunc(t *testing.T) {
	// Test that standard JWT claims (sub, iss, aud, nbf, iat, jti) can be set via PayloadFunc
	// This ensures RFC 7519 compliance by allowing users to set standard claims
	authMiddleware, err := New(&GinJWTMiddleware{
		Realm:      "test zone",
		Key:        key,
		Timeout:    time.Hour,
		MaxRefresh: time.Hour * 24,
		Authenticator: func(c *gin.Context) (any, error) {
			return "user123", nil
		},
		PayloadFunc: func(data any) jwt.MapClaims {
			userID := data.(string)
			now := time.Now()
			return jwt.MapClaims{
				// Standard JWT claims (RFC 7519)
				"sub": userID,                        // Subject - the user ID
				"iss": "my-app",                      // Issuer
				"aud": "my-api",                      // Audience
				"nbf": now.Unix(),                    // Not Before
				"iat": now.Unix(),                    // Issued At
				"jti": "unique-token-id-12345",       // JWT ID
				"exp": now.Add(time.Hour * 2).Unix(), // This should be overwritten by framework

				// Custom claims
				"identity": userID,
				"role":     "admin",
			}
		},
	})

	require.NoError(t, err)

	// Generate a token
	ctx := t.Context()
	tokenPair, err := authMiddleware.TokenGenerator(ctx, "user123")
	require.NoError(t, err)
	assert.NotNil(t, tokenPair)

	// Parse the token and verify claims
	token, err := authMiddleware.ParseTokenString(tokenPair.AccessToken)
	require.NoError(t, err)
	assert.True(t, token.Valid)

	claims, ok := token.Claims.(jwt.MapClaims)
	assert.True(t, ok)

	// Verify standard claims are present and have correct values
	assert.Equal(t, "user123", claims["sub"], "sub claim should be set from PayloadFunc")
	assert.Equal(t, "my-app", claims["iss"], "iss claim should be set from PayloadFunc")
	assert.Equal(t, "my-api", claims["aud"], "aud claim should be set from PayloadFunc")
	assert.NotNil(t, claims["nbf"], "nbf claim should be set from PayloadFunc")
	assert.NotNil(t, claims["iat"], "iat claim should be set from PayloadFunc")
	assert.Equal(
		t,
		"unique-token-id-12345",
		claims["jti"],
		"jti claim should be set from PayloadFunc",
	)

	// Verify custom claims are present
	assert.Equal(t, "user123", claims["identity"])
	assert.Equal(t, "admin", claims["role"])

	// Verify framework-controlled claims are NOT overwritten by PayloadFunc
	// exp should be set by the framework based on Timeout, not the value from PayloadFunc
	assert.NotNil(t, claims["exp"])
	assert.NotNil(t, claims["orig_iat"])
}

func TestFrameworkClaimsCannotBeOverwritten(t *testing.T) {
	// Test that framework-controlled claims (exp, orig_iat) cannot be overwritten by PayloadFunc
	fixedTime := time.Date(2024, 1, 1, 12, 0, 0, 0, time.UTC)

	authMiddleware, err := New(&GinJWTMiddleware{
		Realm:      "test zone",
		Key:        key,
		Timeout:    time.Hour,
		MaxRefresh: time.Hour * 24,
		TimeFunc:   func() time.Time { return fixedTime },
		Authenticator: func(c *gin.Context) (any, error) {
			return "user123", nil
		},
		PayloadFunc: func(data any) jwt.MapClaims {
			// Try to overwrite framework claims
			return jwt.MapClaims{
				"exp":      int64(9999999999), // Should be ignored
				"orig_iat": int64(1111111111), // Should be ignored
				"identity": data.(string),
			}
		},
	})

	require.NoError(t, err)

	// Generate a token
	ctx := t.Context()
	tokenPair, err := authMiddleware.TokenGenerator(ctx, "user123")
	require.NoError(t, err)

	// Parse the token and verify claims
	token, err := authMiddleware.ParseTokenString(tokenPair.AccessToken)
	require.NoError(t, err)

	claims, ok := token.Claims.(jwt.MapClaims)
	assert.True(t, ok)

	// Verify exp is set by framework (fixedTime + Timeout), not the PayloadFunc value
	expValue, ok := claims["exp"].(float64)
	assert.True(t, ok)
	expectedExp := fixedTime.Add(time.Hour).Unix()
	assert.Equal(
		t,
		expectedExp,
		int64(expValue),
		"exp should be calculated by framework, not from PayloadFunc",
	)

	// Verify orig_iat is set by framework (fixedTime), not the PayloadFunc value
	origIatValue, ok := claims["orig_iat"].(float64)
	assert.True(t, ok)
	assert.Equal(
		t,
		fixedTime.Unix(),
		int64(origIatValue),
		"orig_iat should be set by framework, not from PayloadFunc",
	)

	// Verify custom claims are still present
	assert.Equal(t, "user123", claims["identity"])
}

func TestAllStandardClaimsCanBeSet(t *testing.T) {
	// Comprehensive test for all standard JWT claims from IANA registry
	testCases := []struct {
		name       string
		claimKey   string
		claimValue any
	}{
		{"sub (Subject)", "sub", "user-12345"},
		{"iss (Issuer)", "iss", "https://auth.example.com"},
		{"aud (Audience)", "aud", "https://api.example.com"},
		{"nbf (Not Before)", "nbf", time.Now().Unix()},
		{"iat (Issued At)", "iat", time.Now().Unix()},
		{"jti (JWT ID)", "jti", "550e8400-e29b-41d4-a716-446655440000"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			authMiddleware, err := New(&GinJWTMiddleware{
				Realm:   "test zone",
				Key:     key,
				Timeout: time.Hour,
				Authenticator: func(c *gin.Context) (any, error) {
					return "user", nil
				},
				PayloadFunc: func(data any) jwt.MapClaims {
					return jwt.MapClaims{
						tc.claimKey: tc.claimValue,
						"identity":  data,
					}
				},
			})
			require.NoError(t, err)

			ctx := t.Context()
			tokenPair, err := authMiddleware.TokenGenerator(ctx, "user")
			require.NoError(t, err)

			token, err := authMiddleware.ParseTokenString(tokenPair.AccessToken)
			require.NoError(t, err)

			claims, ok := token.Claims.(jwt.MapClaims)
			assert.True(t, ok)

			// For numeric claims, compare as float64 (JWT library stores numbers as float64)
			switch expected := tc.claimValue.(type) {
			case int64:
				actual, ok := claims[tc.claimKey].(float64)
				assert.True(t, ok, "claim %s should be a number", tc.claimKey)
				assert.InDelta(
					t,
					float64(expected),
					actual,
					1e-9,
					"claim %s should match",
					tc.claimKey,
				)
			default:
				assert.Equal(
					t,
					tc.claimValue,
					claims[tc.claimKey],
					"claim %s should be set correctly",
					tc.claimKey,
				)
			}
		})
	}
}

func TestSubClaimAsUserIdentifier(t *testing.T) {
	// Test using 'sub' claim as the primary user identifier (common use case per RFC 7519)
	authMiddleware, err := New(&GinJWTMiddleware{
		Realm:       "test zone",
		Key:         key,
		Timeout:     time.Hour,
		IdentityKey: "sub", // Use standard 'sub' claim as identity
		Authenticator: func(c *gin.Context) (any, error) {
			var loginVals Login
			if err := c.ShouldBind(&loginVals); err != nil {
				return "", ErrMissingLoginValues
			}
			return loginVals.Username, nil
		},
		PayloadFunc: func(data any) jwt.MapClaims {
			userID := data.(string)
			return jwt.MapClaims{
				"sub":   userID, // Standard claim for subject/user ID
				"name":  "Test User",
				"email": "test@example.com",
			}
		},
		IdentityHandler: func(c *gin.Context) any {
			claims := ExtractClaims(c)
			return claims["sub"]
		},
		Authorizer: func(c *gin.Context, data any) bool {
			userID, ok := data.(string)
			if !ok {
				return false
			}
			return userID == testAdmin
		},
	})
	require.NoError(t, err)

	handler := ginHandler(authMiddleware)
	r := gofight.New()

	// Login and get token
	var accessToken string
	r.POST("/login").
		SetJSON(gofight.D{
			"username": testAdmin,
			"password": testAdmin,
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusOK, r.Code)
			accessToken = gjson.Get(r.Body.String(), "access_token").String()
			assert.NotEmpty(t, accessToken)
		})

	// Use token to access protected resource
	r.GET("/auth/hello").
		SetHeader(gofight.H{
			"Authorization": "Bearer " + accessToken,
		}).
		Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusOK, r.Code)
		})

	// Verify the token contains the 'sub' claim
	token, err := authMiddleware.ParseTokenString(accessToken)
	require.NoError(t, err)
	claims := ExtractClaimsFromToken(token)
	assert.Equal(t, testAdmin, claims["sub"])
	assert.Equal(t, "Test User", claims["name"])
	assert.Equal(t, "test@example.com", claims["email"])
}

func TestLeewayForClockSkew(t *testing.T) {
	// Test that leeway allows for clock skew tolerance
	// This simulates distributed systems with slightly unsynchronized clocks

	// Fixed time for predictable testing
	fixedTime := time.Date(2024, 1, 1, 12, 0, 0, 0, time.UTC)

	// Test 1: Without leeway, recently expired token should be rejected
	t.Run("WithoutLeeway_RejectsExpiredToken", func(t *testing.T) {
		authMiddleware, _ := New(&GinJWTMiddleware{
			Realm:         "test zone",
			Key:           key,
			Timeout:       time.Hour,
			Authenticator: defaultAuthenticator,
			TimeFunc: func() time.Time {
				// Simulate time 45 seconds after token expiry
				return fixedTime.Add(time.Hour + 45*time.Second)
			},
		})

		handler := ginHandler(authMiddleware)
		r := gofight.New()

		// Create a token that expired 45 seconds ago
		token := jwt.New(jwt.GetSigningMethod("HS256"))
		claims := token.Claims.(jwt.MapClaims)
		claims["identity"] = testAdmin
		claims["exp"] = fixedTime.Add(time.Hour).Unix() // Expired 45 seconds ago
		claims["orig_iat"] = fixedTime.Unix()
		tokenString, _ := token.SignedString(key)

		r.GET("/auth/hello").
			SetHeader(gofight.H{
				"Authorization": "Bearer " + tokenString,
			}).
			Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
				// Should fail - token expired 45 seconds ago without leeway
				assert.Equal(t, http.StatusUnauthorized, r.Code)
			})
	})

	// Test 2: With 60 second leeway, token expired 45 seconds ago should be accepted
	t.Run("WithLeeway_AcceptsRecentlyExpiredToken", func(t *testing.T) {
		authMiddleware, _ := New(&GinJWTMiddleware{
			Realm:         "test zone",
			Key:           key,
			Timeout:       time.Hour,
			Authenticator: defaultAuthenticator,
			ParseOptions: []jwt.ParserOption{
				jwt.WithLeeway(60 * time.Second), // 60 second leeway
			},
			TimeFunc: func() time.Time {
				// Simulate time 45 seconds after token expiry
				return fixedTime.Add(time.Hour + 45*time.Second)
			},
		})

		handler := ginHandler(authMiddleware)
		r := gofight.New()

		// Create a token that expired 45 seconds ago
		token := jwt.New(jwt.GetSigningMethod("HS256"))
		claims := token.Claims.(jwt.MapClaims)
		claims["identity"] = testAdmin
		claims["exp"] = fixedTime.Add(time.Hour).Unix() // Expired 45 seconds ago
		claims["orig_iat"] = fixedTime.Unix()
		tokenString, _ := token.SignedString(key)

		r.GET("/auth/hello").
			SetHeader(gofight.H{
				"Authorization": "Bearer " + tokenString,
			}).
			Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
				// Should succeed - token within 60 second leeway window
				assert.Equal(t, http.StatusOK, r.Code)
				data := gjson.Get(r.Body.String(), "text")
				assert.Equal(t, "Hello World.", data.String())
			})
	})

	// Test 3: With leeway, token expired beyond leeway window should still be rejected
	t.Run("WithLeeway_RejectsTokenBeyondLeewayWindow", func(t *testing.T) {
		authMiddleware, _ := New(&GinJWTMiddleware{
			Realm:         "test zone",
			Key:           key,
			Timeout:       time.Hour,
			Authenticator: defaultAuthenticator,
			ParseOptions: []jwt.ParserOption{
				jwt.WithLeeway(60 * time.Second), // 60 second leeway
			},
			TimeFunc: func() time.Time {
				// Simulate time 90 seconds after token expiry (beyond 60s leeway)
				return fixedTime.Add(time.Hour + 90*time.Second)
			},
		})

		handler := ginHandler(authMiddleware)
		r := gofight.New()

		// Create a token that expired 90 seconds ago
		token := jwt.New(jwt.GetSigningMethod("HS256"))
		claims := token.Claims.(jwt.MapClaims)
		claims["identity"] = testAdmin
		claims["exp"] = fixedTime.Add(time.Hour).Unix() // Expired 90 seconds ago
		claims["orig_iat"] = fixedTime.Unix()
		tokenString, _ := token.SignedString(key)

		r.GET("/auth/hello").
			SetHeader(gofight.H{
				"Authorization": "Bearer " + tokenString,
			}).
			Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
				// Should fail - token expired beyond 60 second leeway window
				assert.Equal(t, http.StatusUnauthorized, r.Code)
			})
	})

	// Test 4: With leeway, token with nbf (not before) in near future should be accepted
	t.Run("WithLeeway_AcceptsTokenWithNbfInNearFuture", func(t *testing.T) {
		authMiddleware, _ := New(&GinJWTMiddleware{
			Realm:         "test zone",
			Key:           key,
			Timeout:       time.Hour,
			Authenticator: defaultAuthenticator,
			ParseOptions: []jwt.ParserOption{
				jwt.WithLeeway(60 * time.Second), // 60 second leeway
			},
			TimeFunc: func() time.Time {
				// Current time is 30 seconds before nbf
				return fixedTime
			},
		})

		handler := ginHandler(authMiddleware)
		r := gofight.New()

		// Create a token with nbf 30 seconds in the future
		token := jwt.New(jwt.GetSigningMethod("HS256"))
		claims := token.Claims.(jwt.MapClaims)
		claims["identity"] = testAdmin
		claims["exp"] = fixedTime.Add(2 * time.Hour).Unix()
		claims["nbf"] = fixedTime.Add(30 * time.Second).Unix() // Not valid for another 30 seconds
		claims["orig_iat"] = fixedTime.Unix()
		tokenString, _ := token.SignedString(key)

		r.GET("/auth/hello").
			SetHeader(gofight.H{
				"Authorization": "Bearer " + tokenString,
			}).
			Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
				// Should succeed - nbf within 60 second leeway window
				assert.Equal(t, http.StatusOK, r.Code)
				data := gjson.Get(r.Body.String(), "text")
				assert.Equal(t, "Hello World.", data.String())
			})
	})

	// Test 5: Combine leeway with other ParseOptions
	t.Run("CombineLeewayWithOtherParseOptions", func(t *testing.T) {
		authMiddleware, _ := New(&GinJWTMiddleware{
			Realm:         "test zone",
			Key:           key,
			Timeout:       time.Hour,
			Authenticator: defaultAuthenticator,
			ParseOptions: []jwt.ParserOption{
				jwt.WithLeeway(60 * time.Second),
				jwt.WithJSONNumber(),
			},
			TimeFunc: func() time.Time {
				// Simulate time 45 seconds after token expiry
				return fixedTime.Add(time.Hour + 45*time.Second)
			},
		})

		handler := ginHandler(authMiddleware)
		r := gofight.New()

		// Create a token that expired 45 seconds ago with numeric claims
		token := jwt.New(jwt.GetSigningMethod("HS256"))
		claims := token.Claims.(jwt.MapClaims)
		claims["identity"] = testAdmin
		claims["exp"] = fixedTime.Add(time.Hour).Unix()
		claims["orig_iat"] = fixedTime.Unix()
		claims["user_id"] = 12345 // Numeric claim for WithJSONNumber test
		tokenString, _ := token.SignedString(key)

		r.GET("/auth/hello").
			SetHeader(gofight.H{
				"Authorization": "Bearer " + tokenString,
			}).
			Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
				// Should succeed - both leeway and JSONNumber options work together
				assert.Equal(t, http.StatusOK, r.Code)
			})
	})
}

// TestPublicKeyOnlyVerification verifies that a service which only validates
// tokens can be configured with the public key alone.
// See https://github.com/appleboy/gin-jwt/issues/236
func TestPublicKeyOnlyVerification(t *testing.T) {
	pubKeyBytes, err := os.ReadFile("testdata/jwtRS256.key.pub")
	require.NoError(t, err)

	tests := []struct {
		name       string
		middleware *GinJWTMiddleware
	}{
		{
			name: "PubKeyFile",
			middleware: &GinJWTMiddleware{
				SigningAlgorithm: "RS256",
				PubKeyFile:       "testdata/jwtRS256.key.pub",
			},
		},
		{
			name: "PubKeyBytes",
			middleware: &GinJWTMiddleware{
				SigningAlgorithm: "RS256",
				PubKeyBytes:      pubKeyBytes,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			authMiddleware, err := New(tt.middleware)
			require.NoError(t, err)

			handler := ginHandler(authMiddleware)
			r := gofight.New()

			// A token signed by the matching private key elsewhere is accepted.
			r.GET("/auth/hello").
				SetHeader(gofight.H{
					"Authorization": "Bearer " + makeTokenString("RS256", testAdmin),
				}).
				Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
					assert.Equal(t, http.StatusOK, r.Code)
				})

			// A token signed with a different algorithm is still rejected.
			r.GET("/auth/hello").
				SetHeader(gofight.H{
					"Authorization": "Bearer " + makeTokenString("HS256", testAdmin),
				}).
				Run(handler, func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
					assert.Equal(t, http.StatusUnauthorized, r.Code)
				})
		})
	}
}

// TestPublicKeyOnlyCannotSign verifies that signing fails with a clear error
// instead of panicking when no private key is configured.
func TestPublicKeyOnlyCannotSign(t *testing.T) {
	authMiddleware, err := New(&GinJWTMiddleware{
		SigningAlgorithm: "RS256",
		PubKeyFile:       "testdata/jwtRS256.key.pub",
		Authenticator: func(c *gin.Context) (any, error) {
			return testAdmin, nil
		},
	})
	require.NoError(t, err)

	token, err := authMiddleware.TokenGenerator(t.Context(), testAdmin)
	require.ErrorIs(t, err, ErrMissingPrivKey)
	assert.Nil(t, token)

	gofight.New().POST("/login").
		Run(ginHandler(authMiddleware), func(r gofight.HTTPResponse, rq gofight.HTTPRequest) {
			assert.Equal(t, http.StatusInternalServerError, r.Code)
			assert.Equal(
				t,
				ErrFailedTokenCreation.Error(),
				gjson.Get(r.Body.String(), "message").String(),
			)
		})
}
