package handlers

import (
	"log"
	"net/http"

	"github.com/Ulzuhan/analyticsdrop/internal/auth"
	"github.com/Ulzuhan/analyticsdrop/internal/config"
)

type AuthHandler struct {
	cfg  *config.Config
	auth *auth.AuthService
}

func NewAuthHandler(cfg *config.Config, authService *auth.AuthService) *AuthHandler {
	return &AuthHandler{cfg: cfg, auth: authService}
}

// Login starts the OIDC code flow, or mints a dev session on loopback.
func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) {
	if !h.cfg.IsOIDCConfigured() {
		if h.cfg.DevMode {
			_ = h.auth.SetSessionCookie(w, &auth.Session{
				UserID: "dev-user-id", Username: "dev-user",
				Email: "dev@localhost", IsAdmin: true,
			})
			http.Redirect(w, r, "/s/", http.StatusSeeOther)
			return
		}
		http.Error(w, "OIDC authentication is not configured on this server.", http.StatusServiceUnavailable)
		return
	}
	authURL, err := h.auth.GetAuthURL(w)
	if err != nil {
		log.Printf("[AUTH] Failed to initiate OIDC flow: %v", err)
		http.Error(w, "Authentication provider error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, authURL, http.StatusSeeOther)
}

// Callback verifies the provider response and seals the session.
func (h *AuthHandler) Callback(w http.ResponseWriter, r *http.Request) {
	h.auth.ClearStateCookie(w)
	session, err := h.auth.HandleCallback(r)
	if err != nil {
		log.Printf("[AUTH] OIDC callback verification failed: %v", err)
		http.Error(w, "Authentication failed.", http.StatusBadRequest)
		return
	}
	if err := h.auth.SetSessionCookie(w, session); err != nil {
		log.Printf("[AUTH] Failed to set session cookie: %v", err)
		http.Error(w, "Failed to establish session", http.StatusInternalServerError)
		return
	}
	log.Printf("[AUTH] User '%s' signed in via OIDC", session.Username)
	http.Redirect(w, r, "/s/", http.StatusSeeOther)
}

// Logout revokes server-side and clears the browser cookies. It does not
// end the provider SSO session; that lives at the provider.
func (h *AuthHandler) Logout(w http.ResponseWriter, r *http.Request) {
	if err := h.auth.RevokeSession(r); err != nil {
		http.Error(w, "Failed to revoke session", http.StatusServiceUnavailable)
		return
	}
	h.auth.ClearSessionCookie(w)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// BackchannelLogout accepts only a signed OIDC logout token, never a cookie.
func (h *AuthHandler) BackchannelLogout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	if err := r.ParseForm(); err != nil || len(r.PostForm["logout_token"]) != 1 {
		http.Error(w, "Invalid logout request", http.StatusBadRequest)
		return
	}
	if err := h.auth.BackchannelLogout(r.Context(), r.PostForm.Get("logout_token")); err != nil {
		http.Error(w, "Logout rejected", http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// Me reports who the caller is, or 401. Only identity and the admin flag:
// the server-side session ID and the groups stay on the server.
func (h *AuthHandler) Me(w http.ResponseWriter, r *http.Request) {
	session, err := h.auth.GetSession(r)
	if err != nil || session == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "sign in at /auth/login")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user_id":  session.UserID,
		"username": session.Username,
		"email":    session.Email,
		"is_admin": session.IsAdmin,
	})
}
