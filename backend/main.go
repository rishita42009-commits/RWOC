package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	chimiddleware "github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"
	"github.com/go-chi/httprate"
	"github.com/vknow360/Rwoc_Backend/config"
	"github.com/vknow360/Rwoc_Backend/handlers"
	"github.com/vknow360/Rwoc_Backend/middleware"
	"github.com/vknow360/Rwoc_Backend/models"
	"github.com/vknow360/Rwoc_Backend/repositories"
	"github.com/vknow360/Rwoc_Backend/services"
	wsv2 "github.com/vknow360/Rwoc_Backend/websocket/v2"
)

func main() {
	// Initialize structured logger
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	cfg := config.Load()

	if err := config.ConnectDB(); err != nil {
		slog.Error("DB connection failed", "error", err)
	}

	if err := config.ConnectRedis(); err != nil {
		slog.Error("Redis connection failed", "error", err)
	}

	// Ensure database indexes
	if config.MongoDB != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		models.EnsureAdminIndexes(ctx)
		models.EnsureEventIndexes(ctx)
		models.EnsureIssueIndexes(ctx)
		models.EnsureTeamIndexes(ctx)
		models.EnsureQuizIndexes(ctx)
		models.EnsureResultIndexes(ctx)
		models.EnsureTeamRoundStatusIndexes(ctx)
		models.EnsureTeamPointsIndexes(ctx)
		slog.Info("Database indexes ensured")
	}

	r := chi.NewRouter()

	// Global Middlewares (Always safe)
	r.Use(chimiddleware.Logger)
	r.Use(chimiddleware.Recoverer)

	// CORS must be applied globally (before socket.io) for WebSocket support
	r.Use(cors.Handler(cors.Options{
		AllowedOrigins:   cfg.CORSOrigins,
		AllowedMethods:   []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowedHeaders:   []string{"Accept", "Authorization", "Content-Type"},
		ExposedHeaders:   []string{"Link"},
		AllowCredentials: true,
		MaxAge:           300,
	}))

	// Mount WebSocket v2 (new gorilla/websocket based server)
	wsv2Server := wsv2.NewServer()
	wsv2Server.Run()
	r.Handle("/ws", wsv2Server)

	// Protected/Standard Route Middlewares
	r.Group(func(r chi.Router) {
		r.Use(chimiddleware.Timeout(30 * time.Second))
		r.Use(httprate.LimitByIP(100, 1*time.Minute))
		r.Use(middleware.RequestCacheMiddleware) // Request-scoped caching

		// Initialize Repositories
		issueRepo := repositories.NewIssueRepository()

		// Initialize Services
		issueService := services.NewIssueService(issueRepo)
		quizService := services.NewQuizService()
		cacheService := services.NewCacheService()

		// Initialize Handlers
		issueHandler := handlers.NewIssueHandler(issueService, cacheService)
		quizHandler := handlers.NewQuizHandler(quizService)
		teamHandler := handlers.NewTeamHandler()
		eventHandler := handlers.NewEventHandler()
		submissionHandler := handlers.NewSubmissionHandler()
		roundHandler := handlers.NewRoundHandler()

		// ADMIN ROUTES
		r.Route("/api/admin", func(r chi.Router) {
			r.Post("/login", handlers.LoginAdmin)
			r.Group(func(r chi.Router) {
				r.Use(middleware.AdminAuth)
				r.Get("/me", handlers.GetCurrentAdmin)
				r.Put("/me", handlers.UpdateCurrentAdmin)
				r.Get("/audit", handlers.GetAuditLogs)
				r.Get("/websocket/status", handlers.GetWebSocketStatus)
				r.Put("/websocket/status", handlers.SetWebSocketStatus)

				// Analytics
				r.Get("/analytics", handlers.GetAnalyticsOverview)

				// Super admin only
				r.Group(func(r chi.Router) {
					r.Use(middleware.RequireSuperAdmin)
					r.Post("/register", handlers.RegisterAdmin)
					r.Get("/list", handlers.ListAdmins)
					r.Put("/{id}", handlers.UpdateAdminByID)
					r.Delete("/{id}", handlers.DeleteAdminByID)
				})
			})
		})

		// Health check
		r.Get("/api/health", func(w http.ResponseWriter, req *http.Request) {
			dbStatus := "disconnected"
			if config.MongoDB != nil {
				if err := config.MongoDB.Client().Ping(context.Background(), nil); err == nil {
					dbStatus = "connected"
				}
			}
			json.NewEncoder(w).Encode(map[string]interface{}{
				"success":   true,
				"status":    "ok",
				"database":  dbStatus,
				"timestamp": time.Now().Format(time.RFC3339),
			})
		})

		r.Post("/api/upload", handlers.UploadImage)

		// Swagger UI
		r.Get("/docs/swagger", http.RedirectHandler("/docs/swagger/", http.StatusMovedPermanently).ServeHTTP)
		r.Get("/docs/swagger/*", func(w http.ResponseWriter, req *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write([]byte(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Events API Documentation</title>
  <link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5/swagger-ui.css">
</head>
<body>
  <div id="swagger-ui"></div>
  <script src="https://unpkg.com/swagger-ui-dist@5/swagger-ui-bundle.js"></script>
  <script>
    SwaggerUIBundle({
      url: '/docs/swagger.yaml',
      dom_id: '#swagger-ui',
      presets: [SwaggerUIBundle.presets.apis],
      deepLinking: true
    });
  </script>
</body>
</html>`))
		})

		// Serve swagger.yaml
		r.Get("/docs/swagger.yaml", func(w http.ResponseWriter, req *http.Request) {
			http.ServeFile(w, req, "docs/swagger.yaml")
		})

		// EVENT ROUTES (Global Management)
		r.Route("/api/events", func(r chi.Router) {
			// Use OptionalAdminAuth so GetEvents can detect admin vs public
			r.With(middleware.OptionalAdminAuth).Get("/", eventHandler.GetEvents)
			r.With(middleware.OptionalAdminAuth).Get("/{id}", eventHandler.GetEventByID)
			r.With(middleware.AdminAuth).Post("/", eventHandler.CreateEventHandler)
			r.With(middleware.AdminAuth).Put("/{id}", eventHandler.UpdateEventHandler)
			r.With(middleware.AdminAuth).Delete("/{id}", eventHandler.DeleteEventHandler)

			// Copy event routes
			r.With(middleware.AdminAuth).Post("/{id}/copy", eventHandler.CopyEventHandler)
			r.With(middleware.AdminAuth).Post("/{id}/copy-with-teams", eventHandler.CopyEventWithTeamsHandler)
			r.With(middleware.AdminAuth).Post("/{sourceId}/copy-teams-to/{targetId}", eventHandler.CopyTeamsToEventHandler)
		})

		// EVENT-SCOPED ROUTES
		r.Route("/api/{eventSlug}", func(r chi.Router) {
			r.Use(middleware.EventSlugMiddleware)

			r.Get("/", eventHandler.GetEventBySlugHandler)

			// Issues
			r.Route("/issues", func(r chi.Router) {
				r.Use(middleware.FlexibleAuth)

				// GET routes - Accessible by Admin OR Qualified Team
				r.Group(func(r chi.Router) {
					r.Use(middleware.RequireAdminOrQualifiedTeam(3))
					r.Get("/", issueHandler.GetIssues)
					r.Get("/{id}", issueHandler.GetIssue)
				})

				// Admin-only actions
				r.Group(func(r chi.Router) {
					r.Use(middleware.AdminAuth)
					r.Post("/", issueHandler.CreateIssue)
					r.Put("/{id}", issueHandler.UpdateIssue)
					r.Delete("/{id}", issueHandler.DeleteIssue)
					r.Post("/bulk", issueHandler.BulkCreateIssues)
					r.Post("/{id}/review", issueHandler.ReviewIssuePR)
					r.Post("/{id}/admin-submit-pr", issueHandler.AdminSubmitPR)
					r.Post("/{id}/eliminate", issueHandler.EliminateTeamFromIssue)
					r.Post("/{id}/assign", issueHandler.AdminAssignTeam)
				})

				// Participant actions (POST/withdraw/submit) - Team Auth + Qualification
				r.Group(func(r chi.Router) {
					r.Use(middleware.TeamAuth)
					r.Use(middleware.RequireRoundQualification(3))
					r.Post("/{id}/request", issueHandler.RequestIssue)
					r.Post("/{id}/withdraw", issueHandler.WithdrawFromIssue)
					r.Post("/{id}/submit-pr", issueHandler.SubmitIssuePR)
				})
			})

			// Round 2 Leaderboard & Points
			r.Get("/leaderboard", issueHandler.GetRound2Leaderboard)
			r.With(middleware.AdminAuth).Put("/leaderboard/publish", issueHandler.ToggleLeaderboardPublish)
			r.With(middleware.AdminAuth).Post("/adjust-points", issueHandler.AdjustTeamPoints)

			r.With(middleware.TeamAuth).Get("/team-dashboard", teamHandler.GetTeamDashboard)
			r.With(middleware.TeamAuth).Put("/team-dashboard", teamHandler.UpdateMyTeam)

			// Analytics (Event-scoped)
			r.With(middleware.AdminAuth).Get("/analytics/quiz/{id}", handlers.GetQuizAnalytics)

			// Teams
			r.Route("/teams", func(r chi.Router) {
				r.Post("/login", teamHandler.LoginTeam)
				r.Post("/register", teamHandler.CreateTeam)
				r.With(middleware.AdminAuth).Get("/", teamHandler.GetTeams)
				r.With(middleware.AdminAuth).Put("/{id}", handlers.UpdateTeam)
				r.With(middleware.AdminAuth).Delete("/{id}", handlers.DeleteTeam)
				r.With(middleware.AdminAuth).Post("/{id}/reset-password", handlers.ResetTeamPassword)
			})

			// Rounds (new round management system)
			r.Route("/rounds", func(r chi.Router) {
				r.With(middleware.AdminAuth).Get("/", roundHandler.GetRounds)
				r.With(middleware.AdminAuth).Put("/current", roundHandler.SetCurrentRound)
				r.With(middleware.AdminAuth).Get("/{roundNum}/teams", roundHandler.GetTeamsByRound)
				r.With(middleware.AdminAuth).Post("/{roundNum}/close", roundHandler.CloseRound)
				r.With(middleware.AdminAuth).Post("/{roundNum}/teams/{teamId}/promote", roundHandler.PromoteTeam)
				r.With(middleware.AdminAuth).Post("/{roundNum}/teams/{teamId}/eliminate", roundHandler.EliminateTeam)
				r.With(middleware.AdminAuth).Put("/{roundNum}/quiz", roundHandler.LinkQuizToRound)
			})

			// Quizzes
			r.Route("/quiz", func(r chi.Router) {
				r.With(middleware.OptionalAdminAuth).Get("/", quizHandler.GetQuizList)
				r.Get("/{id}", quizHandler.GetQuiz)
				r.Get("/join/{code}", quizHandler.GetQuizByCode)
				r.Get("/{id}/leaderboard", quizHandler.GetPublicQuizLeaderboard)

				// Participant actions
				r.With(middleware.TeamAuth).Post("/{id}/submit", quizHandler.SubmitQuiz)

				// Admin actions
				r.Group(func(r chi.Router) {
					r.Use(middleware.AdminAuth)
					r.Post("/", quizHandler.CreateQuiz)
					r.Put("/{id}", quizHandler.UpdateQuiz)
					r.Delete("/{id}", quizHandler.DeleteQuiz)
					r.Get("/{id}/results", quizHandler.GetQuizResults)
					r.Delete("/{id}/results", handlers.ClearQuizResults)
					r.Get("/{id}/team/{teamId}/answers", quizHandler.GetTeamAnswers)
					r.Delete("/{id}/team/{teamId}", handlers.DeleteTeamResult)
					r.Put("/{id}/publish", quizHandler.ToggleQuizResultsPublish)
					r.Put("/{id}/team/{teamId}/score", quizHandler.UpdateQuizResultScore)
					r.Post("/{id}/qualify", issueHandler.QualifyTeamsFromQuiz)
				})
			})

			// Submissions (Round 3)
			r.Route("/submissions", func(r chi.Router) {
				r.Get("/rankings", submissionHandler.GetFinalRankings)

				// Participant actions
				r.Group(func(r chi.Router) {
					r.Use(middleware.TeamAuth)
					r.Use(middleware.RequireRoundQualification(3))
					r.Post("/", submissionHandler.CreateSubmission)
					r.Get("/{id}", submissionHandler.GetSubmissionByID)
					r.Get("/team", submissionHandler.GetTeamSubmission)
					r.Put("/{id}", submissionHandler.UpdateSubmissionHandler)
					r.Post("/{id}/submit", submissionHandler.SubmitForReviewHandler)
				})

				// Admin actions
				r.Group(func(r chi.Router) {
					r.Use(middleware.AdminAuth)
					r.Post("/{id}/review", submissionHandler.ReviewSubmissionHandler)
					r.Get("/", submissionHandler.GetAllSubmissions)
					r.Get("/pending", submissionHandler.GetPendingSubmissions)
					r.Put("/rankings/publish", submissionHandler.ToggleRankingsPublish)
				})
			})
		})
	})

	// Keep-alive setup
	if cfg.ServiceURL != "" && cfg.ServiceURL != "http://localhost:5000" {
		go func() {
			ticker := time.NewTicker(10 * time.Minute)
			for range ticker.C {
				resp, err := http.Get(cfg.ServiceURL + "/api/health")
				if err == nil {
					resp.Body.Close()
					slog.Info("Keep-alive ping successful")
				}
			}
		}()
	}

	srv := &http.Server{
		Addr:    ":" + cfg.Port,
		Handler: r,
	}

	// Server run goroutine
	go func() {
		slog.Info("Server starting", "port", cfg.Port)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("ListenAndServe failed", "error", err)
			os.Exit(1)
		}
	}()

	// Graceful shutdown handling
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)

	<-stop

	slog.Info("Shutting down gracefully...")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := srv.Shutdown(shutdownCtx); err != nil {
		slog.Error("Server forced to shutdown", "error", err)
	}

	wsv2Server.Stop()
	slog.Info("Server stopped")
}
