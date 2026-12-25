
package middleware

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/vknow360/Rwoc_Backend/models"
	"go.mongodb.org/mongo-driver/bson/primitive"
)

// Context keys kept as strings for compatibility with existing handlers.
const (
	AdminClaimsKey = "adminClaims"
	TeamClaimsKey  = "teamClaims"
)

// OptionalAdminAuth extracts admin claims when a valid token is present.
func OptionalAdminAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")

		if strings.HasPrefix(authHeader, "Bearer ") {
			tokenString := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))

			if tokenString != "" {
				claims, err := models.ValidateAdminToken(tokenString)
				if err == nil && claims != nil {
					ctx := context.WithValue(r.Context(), AdminClaimsKey, claims)
					r = r.WithContext(ctx)
				}
			}
		}

		next.ServeHTTP(w, r)
	})
}

// AdminAuth requires a valid admin JWT.
func AdminAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")

		if !strings.HasPrefix(authHeader, "Bearer ") {
			respondUnauthorized(w, "Not authorized as admin")
			return
		}

		tokenString := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
		if tokenString == "" {
			respondUnauthorized(w, "Invalid or expired token")
			return
		}

		claims, err := models.ValidateAdminToken(tokenString)
		if err != nil || claims == nil {
			respondUnauthorized(w, "Invalid or expired token")
			return
		}

		ctx := context.WithValue(r.Context(), AdminClaimsKey, claims)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// RequireSuperAdmin ensures that only super admins can access the route.
func RequireSuperAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := r.Context().Value(AdminClaimsKey).(*models.AdminClaims)

		if !ok || claims == nil {
			respondUnauthorized(w, "Admin authentication required")
			return
		}

		if claims.Role != models.RoleSuperAdmin {
			respondForbidden(w, "Super admin access required")
			return
		}

		next.ServeHTTP(w, r)
	})
}

// TeamAuth requires a valid team JWT.
func TeamAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")

		if !strings.HasPrefix(authHeader, "Bearer ") {
			respondUnauthorized(w, "Not authorized as team")
			return
		}

		tokenString := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
		if tokenString == "" {
			respondUnauthorized(w, "Invalid or expired team token")
			return
		}

		claims, err := models.ValidateTeamToken(tokenString)
		if err != nil || claims == nil || claims.TeamID.IsZero() {
			respondUnauthorized(w, "Invalid or expired team token")
			return
		}

		ctx := context.WithValue(r.Context(), TeamClaimsKey, claims)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// GetAdminFromContext extracts admin claims.
func GetAdminFromContext(r *http.Request) *models.AdminClaims {
	claims, ok := r.Context().Value(AdminClaimsKey).(*models.AdminClaims)
	if !ok || claims == nil {
		return nil
	}
	return claims
}

// GetTeamFromContext extracts team claims.
func GetTeamFromContext(r *http.Request) *models.TeamClaims {
	claims, ok := r.Context().Value(TeamClaimsKey).(*models.TeamClaims)
	if !ok || claims == nil {
		return nil
	}
	return claims
}

// GetTeamIDFromContext extracts the team ID.
func GetTeamIDFromContext(ctx context.Context) (primitive.ObjectID, bool) {
	claims, ok := ctx.Value(TeamClaimsKey).(*models.TeamClaims)

	if !ok || claims == nil || claims.TeamID.IsZero() {
		return primitive.NilObjectID, false
	}

	return claims.TeamID, true
}

// FlexibleAuth attempts admin or team authentication.
// Authentication remains optional for routes using this middleware alone.
func FlexibleAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")

		if strings.HasPrefix(authHeader, "Bearer ") {
			tokenString := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))

			if tokenString != "" {
				adminClaims, err := models.ValidateAdminToken(tokenString)

				if err == nil && adminClaims != nil {
					ctx := context.WithValue(r.Context(), AdminClaimsKey, adminClaims)
					next.ServeHTTP(w, r.WithContext(ctx))
					return
				}

				teamClaims, err := models.ValidateTeamToken(tokenString)

				if err == nil && teamClaims != nil && !teamClaims.TeamID.IsZero() {
					ctx := context.WithValue(r.Context(), TeamClaimsKey, teamClaims)
					next.ServeHTTP(w, r.WithContext(ctx))
					return
				}
			}
		}

		next.ServeHTTP(w, r)
	})
}

// RequireAdminOrQualifiedTeam allows an admin or a qualified team.
func RequireAdminOrQualifiedTeam(roundNumber int) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {

			// Verify admin claims.
			adminClaims, isAdmin := r.Context().Value(AdminClaimsKey).(*models.AdminClaims)

			if isAdmin && adminClaims != nil {
				next.ServeHTTP(w, r)
				return
			}

			// Verify team claims.
			teamID, hasTeam := GetTeamIDFromContext(r.Context())

			if !hasTeam || teamID.IsZero() {
				respondUnauthorized(w, "Authentication required (Admin or Team)")
				return
			}

			eventID, ok := GetEventIDFromContext(r.Context())

			if !ok {
				respondUnauthorized(w, "Event context not found")
				return
			}

			// Check team qualification.
			if !models.IsTeamQualifiedForRound(r.Context(), eventID, teamID, roundNumber) {
				respondForbidden(w, fmt.Sprintf(
					"Team is not qualified for Round %d. You must pass previous rounds to access this content.",
					roundNumber,
				))
				return
			}

			// Check team elimination.
			if models.IsTeamEliminatedFromRound(r.Context(), eventID, teamID, roundNumber) {
				respondForbidden(w, fmt.Sprintf(
					"Team has been eliminated from Round %d and cannot participate.",
					roundNumber,
				))
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// Standard JSON unauthorized response.
func respondUnauthorized(w http.ResponseWriter, message string) {
	writeErrorResponse(w, http.StatusUnauthorized, message)
}

// Standard JSON forbidden response.
func respondForbidden(w http.ResponseWriter, message string) {
	writeErrorResponse(w, http.StatusForbidden, message)
}

func writeErrorResponse(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)

	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"success": false,
		"error":   message,
	})
}
