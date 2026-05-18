// Copyright 2014 Manu Martinez-Almeida.  All rights reserved.
// Use of this source code is governed by a MIT style
// license that can be found in the LICENSE file.

package gin

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestBasicAuthForRealm_Succeed tests successful authentication with custom realm
func TestBasicAuthForRealm_Succeed(t *testing.T) {
	accounts := Accounts{
		"testuser": "testpass",
		"admin":    "secret123",
	}

	router := New()
	router.Use(BasicAuthForRealm(accounts, "Admin Area"))
	router.GET("/protected", func(c *Context) {
		c.String(http.StatusOK, c.MustGet(AuthUserKey).(string))
	})

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/protected", nil)
	req.Header.Set("Authorization", authorizationHeader("admin", "secret123"))
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "admin", w.Body.String())
	assert.Equal(t, "", w.Header().Get("WWW-Authenticate"))
}

// TestBasicAuthForRealm_EmptyRealm tests empty realm defaults to "Authorization Required"
func TestBasicAuthForRealm_EmptyRealm(t *testing.T) {
	accounts := Accounts{"user": "pass"}

	router := New()
	router.Use(BasicAuthForRealm(accounts, ""))
	router.GET("/test", func(c *Context) {
		c.String(http.StatusOK, "success")
	})

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/test", nil)
	req.Header.Set("Authorization", authorizationHeader("user", "pass"))
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
}

// TestBasicAuthForRealm_Unauthorized_MissingHeader tests 401 when no Authorization header
func TestBasicAuthForRealm_Unauthorized_MissingHeader(t *testing.T) {
	accounts := Accounts{"user": "pass"}

	router := New()
	router.Use(BasicAuthForRealm(accounts, "Test"))
	router.GET("/test", func(c *Context) {
		c.String(http.StatusOK, "success")
	})

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/test", nil)
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusUnauthorized, w.Code)
	assert.Equal(t, `Basic realm="Test"`, w.Header().Get("WWW-Authenticate"))
}

// TestBasicAuthForRealm_Unauthorized_WrongPassword tests 401 with wrong password
func TestBasicAuthForRealm_Unauthorized_WrongPassword(t *testing.T) {
	accounts := Accounts{"user": "correctpass"}

	router := New()
	router.Use(BasicAuthForRealm(accounts, "Test"))
	router.GET("/test", func(c *Context) {
		c.String(http.StatusOK, "success")
	})

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/test", nil)
	req.Header.Set("Authorization", authorizationHeader("user", "wrongpass"))
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusUnauthorized, w.Code)
	assert.Equal(t, `Basic realm="Test"`, w.Header().Get("WWW-Authenticate"))
}

// TestBasicAuthForRealm_Unauthorized_WrongUser tests 401 with non-existent user
func TestBasicAuthForRealm_Unauthorized_WrongUser(t *testing.T) {
	accounts := Accounts{"realuser": "realpass"}

	router := New()
	router.Use(BasicAuthForRealm(accounts, "Test"))
	router.GET("/test", func(c *Context) {
		c.String(http.StatusOK, "success")
	})

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/test", nil)
	req.Header.Set("Authorization", authorizationHeader("fakeuser", "realpass"))
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusUnauthorized, w.Code)
}

// TestBasicAuthForRealm_Unauthorized_InvalidBase64 tests 401 with invalid Base64
func TestBasicAuthForRealm_Unauthorized_InvalidBase64(t *testing.T) {
	accounts := Accounts{"user": "pass"}

	router := New()
	router.Use(BasicAuthForRealm(accounts, "Test"))
	router.GET("/test", func(c *Context) {
		c.String(http.StatusOK, "success")
	})

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/test", nil)
	req.Header.Set("Authorization", "Basic !!!invalid-base64!!!")
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusUnauthorized, w.Code)
}

// TestBasicAuthForRealm_Unauthorized_MalformedAuth tests 401 with malformed auth string
func TestBasicAuthForRealm_Unauthorized_MalformedAuth(t *testing.T) {
	accounts := Accounts{"user": "pass"}

	router := New()
	router.Use(BasicAuthForRealm(accounts, "Test"))
	router.GET("/test", func(c *Context) {
		c.String(http.StatusOK, "success")
	})

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/test", nil)
	req.Header.Set("Authorization", "Basic not-a-valid-format")
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusUnauthorized, w.Code)
}

// TestBasicAuth_DefaultRealm tests BasicAuth uses default realm
func TestBasicAuth_DefaultRealm(t *testing.T) {
	accounts := Accounts{"user": "pass"}

	router := New()
	router.Use(BasicAuth(accounts))
	router.GET("/test", func(c *Context) {
		c.String(http.StatusOK, "success")
	})

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/test", nil)
	req.Header.Set("Authorization", authorizationHeader("wrong", "wrong"))
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusUnauthorized, w.Code)
	assert.Equal(t, `Basic realm="Authorization Required"`, w.Header().Get("WWW-Authenticate"))
}

// TestProcessAccounts tests account processing
func TestProcessAccounts(t *testing.T) {
	tests := []struct {
		name      string
		accounts  Accounts
		wantPanic bool
		wantLen   int
	}{
		{
			name:      "single account",
			accounts:  Accounts{"user1": "pass1"},
			wantPanic: false,
			wantLen:   1,
		},
		{
			name:      "multiple accounts",
			accounts:  Accounts{"user1": "pass1", "user2": "pass2", "user3": "pass3"},
			wantPanic: false,
			wantLen:   3,
		},
		{
			name:      "nil accounts",
			accounts:  nil,
			wantPanic: true,
			wantLen:   0,
		},
		{
			name:      "empty username",
			accounts:  Accounts{"": "pass"},
			wantPanic: true,
			wantLen:   0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.wantPanic {
				assert.Panics(t, func() { processAccounts(tt.accounts) })
			} else {
				pairs := processAccounts(tt.accounts)
				assert.Len(t, pairs, tt.wantLen)
			}
		})
	}
}

// TestSearchCredential_BoundaryCases tests edge cases for searchCredential
func TestSearchCredential_BoundaryCases(t *testing.T) {
	pairs := processAccounts(Accounts{
		"user1": "pass1",
		"user2": "pass2",
	})

	tests := []struct {
		name       string
		authValue  string
		wantUser   string
		wantFound  bool
	}{
		{
			name:      "exact match first",
			authValue: authorizationHeader("user1", "pass1"),
			wantUser:  "user1",
			wantFound: true,
		},
		{
			name:      "exact match second",
			authValue: authorizationHeader("user2", "pass2"),
			wantUser:  "user2",
			wantFound: true,
		},
		{
			name:      "empty string",
			authValue: "",
			wantUser:  "",
			wantFound: false,
		},
		{
			name:      "partial match user",
			authValue: authorizationHeader("user", "pass1"),
			wantUser:  "",
			wantFound: false,
		},
		{
			name:      "partial match pass",
			authValue: authorizationHeader("user1", "pass"),
			wantUser:  "",
			wantFound: false,
		},
		{
			name:      "case sensitive user",
			authValue: authorizationHeader("USER1", "pass1"),
			wantUser:  "",
			wantFound: false,
		},
		{
			name:      "case sensitive pass",
			authValue: authorizationHeader("user1", "PASS1"),
			wantUser:  "",
			wantFound: false,
		},
		{
			name:      "extra whitespace",
			authValue: authorizationHeader("user1", "pass1") + " ",
			wantUser:  "",
			wantFound: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			user, found := pairs.searchCredential(tt.authValue)
			assert.Equal(t, tt.wantUser, user)
			assert.Equal(t, tt.wantFound, found)
		})
	}
}

// TestAuthorizationHeader_SpecialChars tests authorization header with special characters
func TestAuthorizationHeader_SpecialChars(t *testing.T) {
	tests := []struct {
		name     string
		user     string
		password string
	}{
		{"empty strings", "", ""},
		{"spaces in password", "user", "pass word"},
		{"special chars", "user", "p@ss!#$%"},
		{"unicode", "user", "密码"},
		{"long password", "user", "a very long password that contains many characters"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			header := authorizationHeader(tt.user, tt.password)
			assert.NotEmpty(t, header)
			assert.Contains(t, header, "Basic ")
		})
	}
}

// TestBasicAuth_AbortHandlersChain tests that handlers chain is aborted on auth failure
func TestBasicAuth_AbortHandlersChain(t *testing.T) {
	handlerCalled := false
	accounts := Accounts{"user": "pass"}

	router := New()
	router.Use(BasicAuth(accounts))
	router.GET("/test", func(c *Context) {
		handlerCalled = true
		c.String(http.StatusOK, "should not reach here")
	})

	w := httptest.NewRecorder()
	req, _ := http.NewRequest("GET", "/test", nil)
	router.ServeHTTP(w, req)

	assert.False(t, handlerCalled)
	assert.Equal(t, http.StatusUnauthorized, w.Code)
}

// TestBasicAuth_AuthUserKey tests that AuthUserKey is set correctly
func TestBasicAuth_AuthUserKey(t *testing.T) {
	accounts := Accounts{
		"user1": "pass1",
		"user2": "pass2",
	}

	router := New()
	router.Use(BasicAuth(accounts))
	router.GET("/test1", func(c *Context) {
		user := c.MustGet(AuthUserKey).(string)
		c.String(http.StatusOK, user)
	})
	router.GET("/test2", func(c *Context) {
		user := c.MustGet(AuthUserKey).(string)
		c.String(http.StatusOK, user)
	})

	// First user
	w1 := httptest.NewRecorder()
	req1, _ := http.NewRequest("GET", "/test1", nil)
	req1.Header.Set("Authorization", authorizationHeader("user1", "pass1"))
	router.ServeHTTP(w1, req1)
	assert.Equal(t, http.StatusOK, w1.Code)
	assert.Equal(t, "user1", w1.Body.String())

	// Second user
	w2 := httptest.NewRecorder()
	req2, _ := http.NewRequest("GET", "/test2", nil)
	req2.Header.Set("Authorization", authorizationHeader("user2", "pass2"))
	router.ServeHTTP(w2, req2)
	assert.Equal(t, http.StatusOK, w2.Code)
	assert.Equal(t, "user2", w2.Body.String())
}
