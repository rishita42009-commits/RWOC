package middleware

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/vknow360/Rwoc_Backend/models"
	"go.mongodb.org/mongo-driver/bson/primitive"
)

// Context keys as plain strings to match handler usage
const (
	AdminClaimsKey = "adminClaims"
	TeamClaimsKey  = "teamClaims"
)

// OptionalAdminAuth middleware extracts admin claims if present but doesn't require auth
// Use this for endpoints that behave differently for admins vs public users
func OptionalAdminAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		if authHeader != "" && strings.HasPrefix(authHeader, "Bearer ") {
			tokenString := strings.TrimPrefix(authHeader, "Bearer ")
			claims, err := models.ValidateAdminToken(tokenString)
			if err == nil {
				// Valid JWT - store claims in context
				ctx := context.WithValue(r.Context(), "adminClaims", claims)
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}
			// Invalid token - continue without admin claims (don't reject)
		}
		// No token or invalid - continue without admin claims
		next.ServeHTTP(w, r)
	})
}

// AdminAuth middleware validates admin authentication via JWT or legacy password
func AdminAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Try JWT auth first (Authorization: Bearer <token>)
		authHeader := r.Header.Get("Authorization")
		if authHeader != "" && strings.HasPrefix(authHeader, "Bearer ") {
			tokenString := strings.TrimPrefix(authHeader, "Bearer ")
			// Debug: Log token validation attempt
			if len(tokenString) > 20 {
				
			}
			claims, err := models.ValidateAdminToken(tokenString)
			if err == nil {
				
				// Valid JWT - store claims in context using plain string key
				ctx := context.WithValue(r.Context(), "adminClaims", claims)
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}
			// Invalid JWT token
			
			respondUnauthorized(w, "Invalid or expired token")
			return
		}

		
		respondUnauthorized(w, "Not authorized as admin")
	})
}

// RequireSuperAdmin middleware ensures the admin has super_admin role
func RequireSuperAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := r.Context().Value("adminClaims").(*models.AdminClaims)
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

// TeamAuth middleware validates team authentication via JWT
func TeamAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		if authHeader != "" && strings.HasPrefix(authHeader, "Bearer ") {
			tokenString := strings.TrimPrefix(authHeader, "Bearer ")
			claims, err := models.ValidateTeamToken(tokenString)
			if err == nil {
				// Valid JWT - store claims in context using plain string key
				ctx := context.WithValue(r.Context(), "teamClaims", claims)
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}
			// Invalid JWT token
			respondUnauthorized(w, "Invalid or expired team token")
			return
		}

		respondUnauthorized(w, "Not authorized as team")
	})
}

// GetAdminFromContext extracts admin claims from request context
func GetAdminFromContext(r *http.Request) *models.AdminClaims {
	claims, ok := r.Context().Value("adminClaims").(*models.AdminClaims)
	if !ok {
		return nil
	}
	return claims
}

// GetTeamFromContext extracts team claims from request context
func GetTeamFromContext(r *http.Request) *models.TeamClaims {
	claims, ok := r.Context().Value("teamClaims").(*models.TeamClaims)
	if !ok {
		return nil
	}
	return claims
}

// GetTeamIDFromContext extracts team ID from request context
func GetTeamIDFromContext(ctx context.Context) (primitive.ObjectID, bool) {
	claims, ok := ctx.Value(TeamClaimsKey).(*models.TeamClaims)
	if !ok {
		return primitive.NilObjectID, false
	}
	return claims.TeamID, true
}

// FlexibleAuth middleware tries both admin and team authentication
// It doesn't reject if both fail; it just populates whatever it can find.
func FlexibleAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		if authHeader != "" && strings.HasPrefix(authHeader, "Bearer ") {
			tokenString := strings.TrimPrefix(authHeader, "Bearer ")

			// Try Admin JWT
			adminClaims, err := models.ValidateAdminToken(tokenString)
			if err == nil {
				ctx := context.WithValue(r.Context(), AdminClaimsKey, adminClaims)
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}

			// Try Team JWT
			teamClaims, err := models.ValidateTeamToken(tokenString)
			if err == nil {
				// Safety: Ensure it's a real team token (not an admin token that partially parsed)
				// Admin tokens have adminId, Team tokens have id (TeamID in struct)
				if !teamClaims.TeamID.IsZero() {
					ctx := context.WithValue(r.Context(), TeamClaimsKey, teamClaims)
					next.ServeHTTP(w, r.WithContext(ctx))
					return
				}
			}
		}

		// Continue without claims if none found/valid
		next.ServeHTTP(w, r)
	})
}

// RequireAdminOrQualifiedTeam allows access if requester is an admin
// OR if requester is a qualified, non-eliminated team for the specified round.
func RequireAdminOrQualifiedTeam(roundNumber int) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// 1. Check for Admin
			if r.Context().Value(AdminClaimsKey) != nil {
				next.ServeHTTP(w, r)
				return
			}

			// 2. Check for Team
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

			// 3. Check Team Qualification
			if !models.IsTeamQualifiedForRound(r.Context(), eventID, teamID, roundNumber) {
				respondForbidden(w, fmt.Sprintf("Team is not qualified for Round %d. You must pass previous rounds to access this content.", roundNumber))
				return
			}

			// 4. Check Team Elimination
			if models.IsTeamEliminatedFromRound(r.Context(), eventID, teamID, roundNumber) {
				respondForbidden(w, fmt.Sprintf("Team has been eliminated from Round %d and cannot participate.", roundNumber))
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

func respondUnauthorized(w http.ResponseWriter, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(401)
	w.Write([]byte(`{"success":false,"error":"` + message + `"}`))
}

func respondForbidden(w http.ResponseWriter, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(403)
	w.Write([]byte(`{"success":false,"error":"` + message + `"}`))
}
