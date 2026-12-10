package config

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"log"
	"os"
	"strconv"
	"strings"
)

type Config struct {
	Port             int
	Host             string
	PublicHost       string
	SessionSecret    []byte
	OIDCClientID     string
	OIDCClientSecret string
	OIDCIssuerURL    string
	OIDCInternalBase string
	OIDCRedirectURI  string
	AccountURL       string
	DBPath           string
	AdminUsers       map[string]bool
	AdminGroup       string
	RequiredGroup    string
	AccessMode       string
	MaxSitesPerUser  int
	DevMode          bool
	FooterLinks      bool
	RetentionDays    int
	AllowQuerystring bool
	SiteKeyPepper    string
	RateLimitPerMin  int
	CountryHeader    string
	MaxBufferCells   int
	MaxCellsPerSite  int
}

func Load() *Config {
	cfg := &Config{
		Port:             getEnvAsInt("ANALYTICSDROP_PORT", 3469),
		Host:             getEnv("ANALYTICSDROP_HOST", "0.0.0.0"),
		PublicHost:       getEnv("ANALYTICSDROP_PUBLIC_HOST", "localhost:3469"),
		OIDCClientID:     getEnv("ANALYTICSDROP_OIDC_CLIENT_ID", ""),
		OIDCClientSecret: getEnv("ANALYTICSDROP_OIDC_CLIENT_SECRET", ""),
		OIDCIssuerURL:    trimDiscoverySuffix(strings.TrimSpace(getEnv("ANALYTICSDROP_OIDC_ISSUER", getEnv("ANALYTICSDROP_OIDC_DISCOVERY_URL", "")))),
		OIDCInternalBase: strings.TrimRight(getEnv("ANALYTICSDROP_OIDC_INTERNAL_BASE", ""), "/"),
		OIDCRedirectURI:  getEnv("ANALYTICSDROP_OIDC_REDIRECT_URI", "http://localhost:3469/auth/callback"),
		AccountURL:       strings.TrimSpace(getEnv("ANALYTICSDROP_ACCOUNT_URL", "")),
		DBPath:           getEnv("ANALYTICSDROP_DB_PATH", "./data/analyticsdrop.db"),
		AdminGroup:       getEnv("ANALYTICSDROP_ADMIN_GROUP", ""),
		RequiredGroup:    strings.TrimSpace(getEnv("ANALYTICSDROP_REQUIRED_GROUP", "")),
		MaxSitesPerUser:  max(1, getEnvAsInt("ANALYTICSDROP_MAX_SITES_PER_USER", 5)),
		DevMode:          getEnvAsBool("ANALYTICSDROP_DEV_MODE", false),
		FooterLinks:      strings.TrimSpace(getEnv("KAICORP_FOOTER_LINKS", "")) != "",
		RetentionDays:    getEnvAsInt("ANALYTICSDROP_RETENTION_DAYS", 365),
		AllowQuerystring: getEnvAsBool("ANALYTICSDROP_ALLOW_QUERYSTRING", false),
		SiteKeyPepper:    getEnv("ANALYTICSDROP_SITE_KEY_PEPPER", ""),
		RateLimitPerMin:  getEnvAsInt("ANALYTICSDROP_RATE_LIMIT_PER_MIN", 120),
		CountryHeader:    strings.TrimSpace(getEnv("ANALYTICSDROP_COUNTRY_HEADER", "")),
		MaxBufferCells:   getEnvAsInt("ANALYTICSDROP_MAX_BUFFER_CELLS", 10000),
		// 0 means no per-site cap: only MaxBufferCells bounds the buffer.
		MaxCellsPerSite: max(0, getEnvAsInt("ANALYTICSDROP_MAX_CELLS_PER_SITE", 2000)),
	}
	rawMode := strings.ToLower(strings.TrimSpace(getEnv("ANALYTICSDROP_ACCESS_MODE", "admin")))
	switch rawMode {
	case "", "admin":
		cfg.AccessMode = "admin"
	case "multi":
		cfg.AccessMode = "multi"
	default:
		log.Printf("[WARN] Unrecognized ANALYTICSDROP_ACCESS_MODE=%q; defaulting to \"admin\".", rawMode)
		cfg.AccessMode = "admin"
	}
	cfg.AdminUsers = parseUsers(getEnv("ANALYTICSDROP_ADMIN_USERS", ""))

	if cfg.SiteKeyPepper == "" && !cfg.DevMode {
		log.Println("[WARN] ANALYTICSDROP_SITE_KEY_PEPPER is not set. Site write keys are hashed without pepper. Set a secret pepper for defense-in-depth.")
	}

	secretStr := os.Getenv("ANALYTICSDROP_SESSION_SECRET")
	if secretStr == "" {
		if !cfg.DevMode {
			log.Println("[WARN] ANALYTICSDROP_SESSION_SECRET is not set. Generating an ephemeral 32-byte secret (sessions will reset on restart).")
		}
		cfg.SessionSecret = make([]byte, 32)
		_, _ = rand.Read(cfg.SessionSecret)
	} else {
		cfg.SessionSecret = []byte(secretStr)
		if len(cfg.SessionSecret) < 32 {
			log.Println("[WARN] ANALYTICSDROP_SESSION_SECRET is shorter than 32 bytes; deriving a 32-byte key via SHA-256.")
			hash := sha256.Sum256(cfg.SessionSecret)
			cfg.SessionSecret = hash[:]
		}
	}

	cfg.refuseUnsafeDevMode()
	if err := cfg.CheckAccess(); err != nil {
		log.Fatalf("[FATAL] %v. Refusing to start.", err)
	}
	if cfg.IsMultiTenant() && cfg.RequiredGroup == "" {
		log.Println("[WARN] ANALYTICSDROP_ACCESS_MODE=multi without ANALYTICSDROP_REQUIRED_GROUP: any account the provider signs in can create sites.")
	}
	return cfg
}

// CheckAccess refuses an admin-mode server that would let any signed-in
// account administer: with OIDC on, admin mode needs an admin group or
// admin users. Only development mode keeps the open rule.
func (c *Config) CheckAccess() error {
	if !c.IsOIDCConfigured() || c.DevMode || c.IsMultiTenant() {
		return nil
	}
	if c.AdminGroup == "" && len(c.AdminUsers) == 0 {
		return errors.New("ANALYTICSDROP_ACCESS_MODE=admin with OIDC needs ANALYTICSDROP_ADMIN_GROUP or ANALYTICSDROP_ADMIN_USERS: otherwise every signed-in account would administer")
	}
	return nil
}

func (c *Config) refuseUnsafeDevMode() {
	if !c.DevMode || c.IsOIDCConfigured() {
		return
	}
	if isLoopbackHost(c.Host) {
		return
	}
	log.Fatalf("[FATAL] ANALYTICSDROP_DEV_MODE is on, OIDC is not configured and the server would listen on %q. Refusing to start.", c.Host)
}

func isLoopbackHost(host string) bool {
	switch strings.ToLower(strings.TrimSpace(host)) {
	case "127.0.0.1", "localhost", "::1", "[::1]":
		return true
	}
	return false
}

func trimDiscoverySuffix(raw string) string {
	const suffix = ".well-known/openid-configuration"
	trimmed := strings.TrimSuffix(raw, "/")
	if strings.HasSuffix(trimmed, suffix) {
		return strings.TrimSuffix(trimmed, suffix)
	}
	return raw
}

func (c *Config) IsOIDCConfigured() bool {
	return c.OIDCIssuerURL != "" && c.OIDCClientID != ""
}

func (c *Config) IsAdmin(username string, groups []string) bool {
	if c.AdminGroup != "" {
		for _, g := range groups {
			if strings.EqualFold(strings.TrimSpace(g), c.AdminGroup) {
				return true
			}
		}
		return false
	}
	if len(c.AdminUsers) == 0 {
		return false
	}
	return c.AdminUsers[username]
}

func (c *Config) IsMultiTenant() bool {
	return c.AccessMode == "multi"
}

func (c *Config) IsBootstrapAdmin() bool {
	if c.IsMultiTenant() {
		return false
	}
	return c.AdminGroup == "" && len(c.AdminUsers) == 0
}

func parseUsers(s string) map[string]bool {
	m := make(map[string]bool)
	for _, u := range strings.Split(s, ",") {
		if u = strings.TrimSpace(u); u != "" {
			m[u] = true
		}
	}
	return m
}

func getEnv(key, fallback string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}
	return fallback
}

func getEnvAsInt(key string, fallback int) int {
	if s := os.Getenv(key); s != "" {
		if v, err := strconv.Atoi(s); err == nil {
			return v
		}
	}
	return fallback
}

func getEnvAsBool(key string, fallback bool) bool {
	if s := os.Getenv(key); s != "" {
		if v, err := strconv.ParseBool(s); err == nil {
			return v
		}
	}
	return fallback
}
