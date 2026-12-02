// Package auth puts a login in front of the hub: user accounts, cookie sessions,
// first-run setup and user management. Linked agents tunnel the browser's cookie to
// the hub, so the desktop apps use the same accounts.
package auth

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mstras/lanlens/internal/model"
	"github.com/mstras/lanlens/internal/store"
)

const (
	CookieName = "lanlens_session"
	sessionTTL = 30 * 24 * time.Hour
	iterations = 600_000
	minPassLen = 8
)

type ctxKey struct{}

// UserFrom returns the signed-in user name for a request that passed Middleware.
func UserFrom(r *http.Request) string { s, _ := r.Context().Value(ctxKey{}).(string); return s }

type Service struct {
	S         *store.Store
	SetupCode string // required to create the first account through the UI

	mu    sync.Mutex
	fails map[string][]time.Time
}

func New(s *store.Store) *Service {
	a := &Service{S: s, fails: map[string][]time.Time{}}
	if a.userCount() == 0 {
		a.SetupCode = strings.ToUpper(randHex(3) + "-" + randHex(3))
	}
	return a
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func tokenKey(tok string) string { s := sha256.Sum256([]byte(tok)); return hex.EncodeToString(s[:]) }

func (a *Service) userCount() int { a.S.RLock(); defer a.S.RUnlock(); return len(a.S.Users) }

func hashPassword(pw, saltHex string, iter int) (string, error) {
	salt, _ := hex.DecodeString(saltHex)
	k, err := pbkdf2.Key(sha256.New, pw, salt, iter, 32)
	return hex.EncodeToString(k), err
}

func validName(n string) bool {
	if len(n) < 1 || len(n) > 64 {
		return false
	}
	for _, r := range n {
		if !(r == '.' || r == '_' || r == '-' || r == '@' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			return false
		}
	}
	return true
}

// SetPassword creates or updates a user.
func (a *Service) SetPassword(name, pw string) error {
	name = strings.TrimSpace(name)
	if !validName(name) {
		return errors.New("username may use letters, digits and . _ - @ (max 64)")
	}
	if len(pw) < minPassLen {
		return errors.New("password must be at least 8 characters")
	}
	u := &model.User{Name: name, Salt: randHex(16), Iter: iterations, Created: model.Now()}
	h, err := hashPassword(pw, u.Salt, u.Iter)
	if err != nil {
		return err
	}
	u.Hash = h
	a.S.Lock()
	if old := a.S.Users[strings.ToLower(name)]; old != nil {
		u.Created = old.Created
	}
	a.S.Users[strings.ToLower(name)] = u
	a.S.Touch()
	a.S.Unlock()
	a.SetupCode = ""
	return a.S.Save()
}

// Bootstrap creates the first account from configuration (ADMIN_USER / ADMIN_PASSWORD).
func (a *Service) Bootstrap(name, pw string) {
	if name == "" || pw == "" || a.userCount() > 0 {
		return
	}
	if err := a.SetPassword(name, pw); err != nil {
		log.Printf("auth: could not create %q from env: %v", name, err)
		return
	}
	log.Printf("auth: created account %q from environment", name)
}

func (a *Service) LogSetupHint() {
	if a.SetupCode != "" {
		log.Printf("auth: no accounts yet. Open the hub and create the first one with setup code %s (or set ADMIN_USER / ADMIN_PASSWORD).", a.SetupCode)
	}
}

func (a *Service) verify(name, pw string) bool {
	a.S.RLock()
	u := a.S.Users[strings.ToLower(strings.TrimSpace(name))]
	a.S.RUnlock()
	if u == nil {
		_, _ = hashPassword(pw, "00", iterations) // equalize timing
		return false
	}
	h, err := hashPassword(pw, u.Salt, u.Iter)
	return err == nil && subtle.ConstantTimeCompare([]byte(h), []byte(u.Hash)) == 1
}

func clientIP(r *http.Request) string {
	if f := r.Header.Get("X-Forwarded-For"); f != "" {
		return strings.TrimSpace(strings.Split(f, ",")[0])
	}
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

// throttled allows 10 failed logins per user+IP per 15 minutes.
func (a *Service) throttled(key string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	cut := time.Now().Add(-15 * time.Minute)
	var keep []time.Time
	for _, t := range a.fails[key] {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	a.fails[key] = keep
	return len(keep) >= 10
}

func (a *Service) fail(key string) {
	a.mu.Lock()
	a.fails[key] = append(a.fails[key], time.Now())
	a.mu.Unlock()
}

func secure(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func (a *Service) startSession(w http.ResponseWriter, r *http.Request, user string) {
	tok := randHex(32)
	now := time.Now()
	a.S.Lock()
	a.S.Sessions[tokenKey(tok)] = &model.Session{User: user, Created: model.Now(), LastSeen: model.Now(),
		Expires: float64(now.Add(sessionTTL).Unix())}
	a.S.Touch()
	a.S.Unlock()
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: tok, Path: "/", HttpOnly: true, Secure: secure(r),
		SameSite: http.SameSiteLaxMode, MaxAge: int(sessionTTL.Seconds())})
}

// Session returns the user for the request's cookie, sliding its expiry.
func (a *Service) Session(r *http.Request) string {
	c, err := r.Cookie(CookieName)
	if err != nil || c.Value == "" {
		return ""
	}
	k := tokenKey(c.Value)
	now := model.Now()
	a.S.Lock()
	defer a.S.Unlock()
	s := a.S.Sessions[k]
	if s == nil {
		return ""
	}
	if s.Expires < now || a.S.Users[strings.ToLower(s.User)] == nil {
		delete(a.S.Sessions, k)
		a.S.Touch()
		return ""
	}
	if now-s.LastSeen > 3600 {
		s.LastSeen, s.Expires = now, now+sessionTTL.Seconds()
		a.S.Touch()
	}
	return a.S.Users[strings.ToLower(s.User)].Name
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func errJSON(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"detail": msg})
}

// Middleware requires a session for /api/* except auth, agent and health endpoints.
func (a *Service) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if !strings.HasPrefix(p, "/api/") || strings.HasPrefix(p, "/api/auth/") || strings.HasPrefix(p, "/api/agent/") {
			next.ServeHTTP(w, r)
			return
		}
		u := a.Session(r)
		if u == "" {
			errJSON(w, http.StatusUnauthorized, "sign in required")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, u)))
	})
}

type creds struct {
	Username        string `json:"username"`
	Password        string `json:"password"`
	Code            string `json:"code"`
	CurrentPassword string `json:"current_password"`
}

// Routes registers /api/auth/* and /api/users*.
func (a *Service) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/auth/me", func(w http.ResponseWriter, r *http.Request) {
		u := a.Session(r)
		out := map[string]any{"enabled": true, "user": nil, "setup_required": a.userCount() == 0}
		if u != "" {
			out["user"] = u
		}
		writeJSON(w, 200, out)
	})
	mux.HandleFunc("POST /api/auth/setup", func(w http.ResponseWriter, r *http.Request) {
		var c creds
		_ = json.NewDecoder(r.Body).Decode(&c)
		key := "setup|" + clientIP(r)
		if a.throttled(key) {
			errJSON(w, 429, "too many attempts; try again later")
			return
		}
		if a.userCount() > 0 {
			errJSON(w, 409, "an account already exists; sign in instead")
			return
		}
		code := strings.ToUpper(strings.TrimSpace(c.Code))
		if a.SetupCode == "" || subtle.ConstantTimeCompare([]byte(code), []byte(a.SetupCode)) != 1 {
			a.fail(key)
			errJSON(w, 403, "wrong setup code (it's printed in the hub's log)")
			return
		}
		if err := a.SetPassword(c.Username, c.Password); err != nil {
			errJSON(w, 400, err.Error())
			return
		}
		a.startSession(w, r, strings.TrimSpace(c.Username))
		writeJSON(w, 200, map[string]any{"user": strings.TrimSpace(c.Username)})
	})
	mux.HandleFunc("POST /api/auth/login", func(w http.ResponseWriter, r *http.Request) {
		var c creds
		_ = json.NewDecoder(r.Body).Decode(&c)
		key := strings.ToLower(c.Username) + "|" + clientIP(r)
		if a.throttled(key) {
			errJSON(w, 429, "too many failed attempts; try again in a few minutes")
			return
		}
		if !a.verify(c.Username, c.Password) {
			a.fail(key)
			time.Sleep(400 * time.Millisecond)
			errJSON(w, 401, "wrong username or password")
			return
		}
		a.S.RLock()
		name := a.S.Users[strings.ToLower(strings.TrimSpace(c.Username))].Name
		a.S.RUnlock()
		a.startSession(w, r, name)
		writeJSON(w, 200, map[string]any{"user": name})
	})
	mux.HandleFunc("POST /api/auth/logout", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie(CookieName); err == nil {
			a.S.Lock()
			delete(a.S.Sessions, tokenKey(c.Value))
			a.S.Touch()
			a.S.Unlock()
		}
		http.SetCookie(w, &http.Cookie{Name: CookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		writeJSON(w, 200, map[string]bool{"ok": true})
	})

	// --- user management (any signed-in user; all accounts are admins) ---
	mux.HandleFunc("GET /api/users", func(w http.ResponseWriter, r *http.Request) {
		a.S.RLock()
		var out []map[string]any
		for _, u := range a.S.Users {
			out = append(out, map[string]any{"name": u.Name, "created": u.Created})
		}
		a.S.RUnlock()
		sort.Slice(out, func(i, j int) bool {
			return strings.ToLower(out[i]["name"].(string)) < strings.ToLower(out[j]["name"].(string))
		})
		writeJSON(w, 200, out)
	})
	mux.HandleFunc("POST /api/users", func(w http.ResponseWriter, r *http.Request) {
		var c creds
		_ = json.NewDecoder(r.Body).Decode(&c)
		a.S.RLock()
		exists := a.S.Users[strings.ToLower(strings.TrimSpace(c.Username))] != nil
		a.S.RUnlock()
		if exists {
			errJSON(w, 409, "that username is taken")
			return
		}
		if err := a.SetPassword(c.Username, c.Password); err != nil {
			errJSON(w, 400, err.Error())
			return
		}
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	mux.HandleFunc("PATCH /api/users/{name}", func(w http.ResponseWriter, r *http.Request) {
		var c creds
		_ = json.NewDecoder(r.Body).Decode(&c)
		name := r.PathValue("name")
		a.S.RLock()
		u := a.S.Users[strings.ToLower(name)]
		a.S.RUnlock()
		if u == nil {
			errJSON(w, 404, "no such user")
			return
		}
		if strings.EqualFold(u.Name, UserFrom(r)) && !a.verify(u.Name, c.CurrentPassword) {
			errJSON(w, 403, "current password is wrong")
			return
		}
		if err := a.SetPassword(u.Name, c.Password); err != nil {
			errJSON(w, 400, err.Error())
			return
		}
		// sign out that user's other sessions
		cur := ""
		if ck, err := r.Cookie(CookieName); err == nil {
			cur = tokenKey(ck.Value)
		}
		a.S.Lock()
		for k, s := range a.S.Sessions {
			if strings.EqualFold(s.User, u.Name) && k != cur {
				delete(a.S.Sessions, k)
			}
		}
		a.S.Touch()
		a.S.Unlock()
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
	mux.HandleFunc("DELETE /api/users/{name}", func(w http.ResponseWriter, r *http.Request) {
		name := strings.ToLower(r.PathValue("name"))
		a.S.Lock()
		defer a.S.Unlock()
		if a.S.Users[name] == nil {
			errJSON(w, 404, "no such user")
			return
		}
		if len(a.S.Users) == 1 {
			errJSON(w, 400, "can't delete the last account")
			return
		}
		delete(a.S.Users, name)
		for k, s := range a.S.Sessions {
			if strings.EqualFold(s.User, name) {
				delete(a.S.Sessions, k)
			}
		}
		a.S.Touch()
		writeJSON(w, 200, map[string]bool{"ok": true})
	})
}
