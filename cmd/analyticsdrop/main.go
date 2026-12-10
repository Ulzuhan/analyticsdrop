package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/Ulzuhan/analyticsdrop/internal/auth"
	"github.com/Ulzuhan/analyticsdrop/internal/buildinfo"
	"github.com/Ulzuhan/analyticsdrop/internal/config"
	"github.com/Ulzuhan/analyticsdrop/internal/database"
	"github.com/Ulzuhan/analyticsdrop/internal/handlers"
	"github.com/Ulzuhan/analyticsdrop/internal/services"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Println(buildinfo.Version)
		return
	}
	log.Printf("AnalyticsDrop v%s", buildinfo.Version)

	cfg := config.Load()

	db, err := database.Open(cfg.DBPath)
	if err != nil {
		log.Fatalf("[FATAL] Failed to initialize database: %v", err)
	}
	defer db.Close()

	keyCache := services.NewKeyCache(5000)

	flusherCtx, cancelFlusher := context.WithCancel(context.Background())
	defer cancelFlusher()
	flusher := services.NewBatchFlusherWithLimits(flusherCtx, db, time.Second, 500, cfg.MaxBufferCells, cfg.MaxCellsPerSite)

	router := handlers.NewRouter(cfg, db, auth.NewAuthService(cfg, db), flusher, keyCache)

	// Retention is a product promise: expired aggregates are deleted by
	// this loop, not by someone remembering a cron entry.
	var retentionWg sync.WaitGroup
	retentionCtx, stopRetention := context.WithCancel(context.Background())
	defer stopRetention()
	retentionWg.Add(1)
	go services.StartRetentionWithWG(retentionCtx, db, cfg.RetentionDays, &retentionWg)

	addr := fmt.Sprintf("%s:%d", cfg.Host, cfg.Port)
	server := &http.Server{
		Addr:         addr,
		Handler:      router,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	go func() {
		log.Printf("[HTTP] AnalyticsDrop listening on http://%s (public host: %s)", addr, cfg.PublicHost)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[FATAL] HTTP server error: %v", err)
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, os.Interrupt, syscall.SIGTERM)
	<-quit

	log.Println("[SHUTDOWN] Shutting down AnalyticsDrop...")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		log.Printf("[SHUTDOWN] Forced: %v", err)
	}
	flusher.Close()
	stopRetention()
	retentionWg.Wait()
	log.Println("[SHUTDOWN] AnalyticsDrop stopped.")
}
