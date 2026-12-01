// Package web embeds the single-page UI and provides small HTTP helpers shared by hub and agent.
package web

import (
	"embed"
	"io/fs"
	"net"
	"net/http"
	"strings"
)

//go:embed static
var static embed.FS

func Static() http.Handler {
	sub, _ := fs.Sub(static, "static")
	return http.FileServer(http.FS(sub))
}

// Guard blocks cross-site requests: mutating API calls must carry X-LANLens (which a foreign
// page can't send without a CORS preflight we never answer). With loopbackOnly it also rejects
// unexpected Host headers to defeat DNS rebinding against the desktop agent.
func Guard(next http.Handler, loopbackOnly bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if loopbackOnly {
			host, _, err := net.SplitHostPort(r.Host)
			if err != nil {
				host = r.Host
			}
			if host != "localhost" && host != "127.0.0.1" && host != "::1" && host != "[::1]" {
				http.Error(w, "forbidden host", http.StatusForbidden)
				return
			}
		}
		if strings.HasPrefix(r.URL.Path, "/api/") && !strings.HasPrefix(r.URL.Path, "/api/agent/") &&
			r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get("X-LANLens") == "" {
			http.Error(w, "missing X-LANLens header", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
