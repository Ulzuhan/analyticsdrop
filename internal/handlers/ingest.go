package handlers

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"time"

	"github.com/Ulzuhan/analyticsdrop/internal/database"
	"github.com/Ulzuhan/analyticsdrop/internal/services"
)

type ingestBody struct {
	Sid  string `json:"sid"`
	Key  string `json:"key"`
	Path string `json:"path"`
	Ref  string `json:"ref"`
}

// ingest records one page view as +1 on an aggregate cell and answers
// 204. It sets no cookies, stores no per-view row, and reads nothing
// about the visitor beyond the three beacon fields.
//
// The key arrives as a header on the fetch path and inside the body on
// the sendBeacon path (beacons cannot set headers). Either is accepted;
// a missing or wrong key is always the same 401.
func (h *Handler) ingest(w http.ResponseWriter, r *http.Request) {
	var in ingestBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body")
		return
	}
	key := r.Header.Get("X-Write-Key")
	if key == "" {
		key = in.Key
	}
	if key == "" || in.Sid == "" {
		writeError(w, http.StatusUnauthorized, "invalid_site_key", "unknown site or key")
		return
	}
	keyHash := database.KeyHash(h.cfg.SiteKeyPepper, key)
	var siteID string
	if h.keyCache != nil {
		if h.keyCache.IsNegative(keyHash) {
			writeError(w, http.StatusUnauthorized, "invalid_site_key", "unknown site or key")
			return
		}
		if cachedID, ok := h.keyCache.Get(keyHash); ok {
			if cachedID == "" {
				writeError(w, http.StatusUnauthorized, "invalid_site_key", "unknown site or key")
				return
			}
			siteID = cachedID
		}
	}
	if siteID == "" {
		site, err := database.GetSiteByKeyHash(h.db, keyHash)
		if err != nil {
			if h.keyCache != nil {
				h.keyCache.SetNegative(keyHash)
			}
			writeError(w, http.StatusUnauthorized, "invalid_site_key", "unknown site or key")
			return
		}
		siteID = site.ID
		if h.keyCache != nil {
			h.keyCache.Set(keyHash, siteID)
		}
	}
	if subtle.ConstantTimeCompare([]byte(siteID), []byte(in.Sid)) != 1 {
		writeError(w, http.StatusUnauthorized, "invalid_site_key", "unknown site or key")
		return
	}
	if !h.lim.Allow(siteID) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "site budget exhausted, retry in a minute")
		return
	}
	path := services.NormalizePath(in.Path, h.cfg.AllowQuerystring)
	refHost := services.RefHost(in.Ref)
	country := services.ExtractCountry(r)
	day := time.Now().UTC().Format("2006-01-02")
	if h.flusher != nil {
		h.flusher.Record(siteID, day, path, refHost, country)
	} else {
		if err := database.RecordView(h.db, siteID, day, path, refHost, country); err != nil {
			writeError(w, http.StatusInternalServerError, "internal", "could not record view")
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}
