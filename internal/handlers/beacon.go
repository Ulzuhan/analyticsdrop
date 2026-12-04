package handlers

import (
	"net/http"

	"github.com/Ulzuhan/analyticsdrop/internal/web"
)

func (h *Handler) beacon(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Content-Type", "application/javascript")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(web.BeaconJS))
}
