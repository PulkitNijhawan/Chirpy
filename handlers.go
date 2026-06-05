package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sort"
	"time"

	"github.com/PulkitNijhawan/chirpy/internal/auth"
	"github.com/PulkitNijhawan/chirpy/internal/database"
	"github.com/google/uuid"
)

type EventType string

const (
	EventUserUpgraded EventType = "user.upgraded"
)

// Tokens -
func (cfg *apiConfig) handleRefreshToken(w http.ResponseWriter, req *http.Request) {
	token, err := auth.GetBearerToken(req.Header)
	if err != nil {
		log.Printf("No auth token: %s", err)
		respondWithError(w, http.StatusBadRequest, "No token")
		return
	}

	// Fetch Refresh Token
	refreshToken, err := cfg.db.GetRefreshToken(req.Context(), token)
	if err != nil {
		log.Printf("Refresh token not found: %s", err)
		respondWithError(w, http.StatusUnauthorized, "No token")
		return
	}
	if time.Now().After(refreshToken.ExpiresAt) || refreshToken.RevokedAt.Valid {
		log.Printf("Refresh token expired/revoked: %s", err)
		respondWithError(w, http.StatusUnauthorized, "No token")
		return
	}

	// Create JWT
	JWTToken, err := auth.MakeJWT(refreshToken.UserID, cfg.jwt_secret)
	if err != nil {
		log.Printf("Error creating JWT for user: %s", err)
		respondWithError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	respondWithJSON(w, http.StatusOK, RefreshTokenResponse{
		Token: JWTToken,
	})
}

func (cfg *apiConfig) handleRevokeRefreshToken(w http.ResponseWriter, req *http.Request) {
	token, err := auth.GetBearerToken(req.Header)
	if err != nil {
		log.Printf("No auth token: %s", err)
		respondWithError(w, http.StatusBadRequest, "No token")
		return
	}
	err = cfg.db.RevokeRefreshToken(req.Context(), token)
	if err != nil {
		log.Printf("Error revoking refresh token: %s", err)
		respondWithError(w, http.StatusBadRequest, "No token")
		return
	}
	respondWithJSON(w, http.StatusNoContent, nil)
}

// Users -
func (cfg *apiConfig) handleCreateUser(w http.ResponseWriter, req *http.Request) {
	decoder := json.NewDecoder(req.Body)
	var createUserParams database.CreateUserParams
	err := decoder.Decode(&createUserParams)
	if err != nil {
		log.Printf("Error unmarshalling req: %s", err)
		respondWithError(w, http.StatusInternalServerError, "Something went wrong")
		return
	}

	createUserParams.HashedPassword, err = auth.HashPassword(createUserParams.HashedPassword)
	if err != nil {
		log.Printf("Error creating user: %s", err)
		respondWithError(w, http.StatusInternalServerError, "Something went wrong")
		return
	}
	user, err := cfg.db.CreateUser(req.Context(), createUserParams)
	if err != nil {
		log.Printf("Error creating user: %s", err)
		respondWithError(w, http.StatusInternalServerError, "Something went wrong")
		return
	}

	userResponse := UserResponse{
		ID:        user.ID,
		CreatedAt: user.CreatedAt,
		UpdatedAt: user.UpdatedAt,
		Email:     user.Email,
	}
	respondWithJSON(w, http.StatusCreated, userResponse)
}

func (cfg *apiConfig) handleLoginUser(w http.ResponseWriter, req *http.Request) {
	type ReqUserParams struct {
		database.CreateUserParams
		ExpiresInSeconds int
	}
	decoder := json.NewDecoder(req.Body)
	var createUserParams ReqUserParams
	err := decoder.Decode(&createUserParams)
	if err != nil {
		log.Printf("Error unmarshalling req: %s", err)
		respondWithError(w, http.StatusInternalServerError, "Something went wrong")
		return
	}
	createUserParams.ExpiresInSeconds = 3600

	user, err := cfg.db.GetUserByEmail(req.Context(), createUserParams.Email)
	if err != nil {
		log.Printf("Error getting user: %s", err)
		respondWithError(w, http.StatusInternalServerError, "Something went wrong")
		return
	}
	succ, err := auth.CheckPasswordHash(createUserParams.HashedPassword, user.HashedPassword)
	if err != nil {
		log.Printf("Error authenticating user: %s", err)
		respondWithError(w, http.StatusInternalServerError, "Something went wrong")
		return
	}
	if succ == false {
		respondWithError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	// Create JWT
	token, err := auth.MakeJWT(user.ID, cfg.jwt_secret)
	if err != nil {
		log.Printf("Error creating JWT for user: %s", err)
		respondWithError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	// Create Refresh Token
	refreshTokenString := auth.MakeRefreshToken()
	_, err = cfg.db.CreateRefreshToken(req.Context(), database.CreateRefreshTokenParams{
		Token:  refreshTokenString,
		UserID: user.ID,
	})
	if err != nil {
		log.Printf("Error creating refresh token for user: %s", err)
		respondWithError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	userResponse := UserResponse{
		ID:           user.ID,
		CreatedAt:    user.CreatedAt,
		UpdatedAt:    user.UpdatedAt,
		Email:        user.Email,
		Token:        token,
		RefreshToken: refreshTokenString,
		IsChirpyRed:  user.IsChirpyRed,
	}
	respondWithJSON(w, http.StatusOK, userResponse)
}

// UPDATES -
func (cfg *apiConfig) handleUpdateUser(w http.ResponseWriter, req *http.Request) {
	decoder := json.NewDecoder(req.Body)
	var createUserParams database.CreateUserParams
	err := decoder.Decode(&createUserParams)
	if err != nil {
		log.Printf("Error unmarshalling req: %s", err)
		respondWithError(w, http.StatusInternalServerError, "Something went wrong")
		return
	}
	authToken, err := auth.GetBearerToken(req.Header)
	if err != nil {
		log.Printf("No auth token: %s", err)
		respondWithError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	userUUID, err := auth.ValidateJWT(authToken, cfg.jwt_secret)
	if err != nil {
		log.Printf("Error validating user: %s", err)
		respondWithError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	createUserParams.HashedPassword, err = auth.HashPassword(createUserParams.HashedPassword)
	if err != nil {
		log.Printf("Error creating user: %s", err)
		respondWithError(w, http.StatusInternalServerError, "Something went wrong")
		return
	}
	user, err := cfg.db.UpdateUserById(req.Context(), database.UpdateUserByIdParams{
		ID:             userUUID,
		Email:          createUserParams.Email,
		HashedPassword: createUserParams.HashedPassword,
	})
	if err != nil {
		log.Printf("Error getting user: %s", err)
		respondWithError(w, http.StatusInternalServerError, "Something went wrong")
		return
	}
	userResponse := UserResponse{
		ID:        user.ID,
		CreatedAt: user.CreatedAt,
		UpdatedAt: user.UpdatedAt,
		Email:     user.Email,
	}
	respondWithJSON(w, http.StatusOK, userResponse)
}

func (cfg *apiConfig) handleUpdateUserRed(w http.ResponseWriter, req *http.Request) {
	type polkaHookReq struct {
		Event string `json:"event"`
		Data  struct {
			UserID string `json:"user_id"`
		} `json:"data"`
	}
	polkaKey, err := auth.GetAPIKey(req.Header)
	if err != nil {
		log.Printf("No api key: %s", err)
		respondWithError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	if polkaKey != cfg.polkaKey {
		respondWithError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	decoder := json.NewDecoder(req.Body)
	var polkaRedReq polkaHookReq
	err = decoder.Decode(&polkaRedReq)
	if err != nil {
		log.Printf("Error unmarshalling req: %s", err)
		respondWithError(w, http.StatusInternalServerError, "Something went wrong")
		return
	}
	if polkaRedReq.Event != string(EventUserUpgraded) {
		log.Printf("Uknown even found: %s", polkaRedReq.Event)
		respondWithJSON(w, http.StatusNoContent, nil)
		return
	}
	id, err := uuid.Parse(polkaRedReq.Data.UserID)
	if err != nil {
		respondWithError(w, http.StatusBadRequest, "Invalid user ID format")
		return
	}
	_, err = cfg.db.UpdateToRedById(req.Context(), database.UpdateToRedByIdParams{
		ID:          id,
		IsChirpyRed: true,
	})
	if err != nil {
		log.Printf("Error getting user: %s", err)
		respondWithError(w, http.StatusNotFound, "User not found")
		return
	}
	respondWithJSON(w, http.StatusNoContent, nil)

}

// Chirps -
func (cfg *apiConfig) handleCreateChirp(w http.ResponseWriter, req *http.Request) {
	decoder := json.NewDecoder(req.Body)
	var chirpReq database.CreateChirpParams
	err := decoder.Decode(&chirpReq)
	if err != nil {
		log.Printf("Error unmarshalling req: %s", err)
		respondWithError(w, http.StatusInternalServerError, "Something went wrong")
		return
	}
	token, err := auth.GetBearerToken(req.Header)
	if err != nil {
		log.Printf("No auth token: %s", err)
		respondWithError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	userUUID, err := auth.ValidateJWT(token, cfg.jwt_secret)
	if err != nil {
		log.Printf("Error validating user: %s", err)
		respondWithError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	chirpReq.UserID = userUUID

	if len(chirpReq.Body) > 140 {
		respondWithError(w, http.StatusBadRequest, "Chirp is too long")
		return
	}
	chirp, err := cfg.db.CreateChirp(req.Context(), chirpReq)

	if err != nil {
		log.Printf("Error creating chirp: %s", err)
		respondWithError(w, http.StatusInternalServerError, "Something went wrong")
		return
	}

	respondWithJSON(w, http.StatusCreated, &chirp)
}

func (cfg *apiConfig) handleGetChirps(w http.ResponseWriter, req *http.Request) {
	authorID := req.URL.Query().Get("author_id")
	sortOrder := req.URL.Query().Get("sort")

	var chirps []database.Chirp
	var err error

	if authorID != "" {
		id, parseErr := uuid.Parse(authorID)
		if parseErr != nil {
			respondWithError(w, http.StatusBadRequest, "Invalid author_id format")
			return
		}
		chirps, err = cfg.db.GetChirpsByAuthorID(req.Context(), id)
	} else {
		chirps, err = cfg.db.GetChirps(req.Context())
	}

	if err != nil {
		log.Printf("Error fetching chirps: %s", err)
		respondWithError(w, http.StatusInternalServerError, "Something went wrong")
		return
	}
	if sortOrder == "desc" {
		sort.Slice(chirps, func(i, j int) bool { return chirps[i].CreatedAt.After(chirps[j].CreatedAt) })
	} else {
		sort.Slice(chirps, func(i, j int) bool { return chirps[i].CreatedAt.Before(chirps[j].CreatedAt) })
	}

	respondWithJSON(w, http.StatusOK, chirps)
}

func (cfg *apiConfig) handleGetChirp(w http.ResponseWriter, req *http.Request) {
	idString := req.PathValue("chirpID")
	id, err := uuid.Parse(idString)
	if err != nil {
		respondWithError(w, http.StatusBadRequest, "Invalid chirp ID format")
		return
	}

	chirp, err := cfg.db.GetChirp(req.Context(), id)
	if err != nil {
		log.Printf("Error finding chirp: %s", err)
		respondWithError(w, http.StatusNotFound, err.Error())
		return
	}

	respondWithJSON(w, http.StatusOK, &chirp)
}

func (cfg *apiConfig) handleDeleteChirp(w http.ResponseWriter, req *http.Request) {
	idString := req.PathValue("chirpID")
	id, err := uuid.Parse(idString)
	if err != nil {
		respondWithError(w, http.StatusBadRequest, "Invalid chirp ID format")
		return
	}
	authToken, err := auth.GetBearerToken(req.Header)
	if err != nil {
		log.Printf("No auth token: %s", err)
		respondWithError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	userUUID, err := auth.ValidateJWT(authToken, cfg.jwt_secret)
	if err != nil {
		log.Printf("Error validating user: %s", err)
		respondWithError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	chirp, err := cfg.db.GetChirp(req.Context(), id)
	if err != nil {
		log.Printf("Error finding chirp: %s", err)
		respondWithError(w, http.StatusNotFound, err.Error())
		return
	}
	// Authorise
	if chirp.UserID != userUUID {
		respondWithError(w, http.StatusForbidden, "User not allowed to perform this action")
		return
	}
	_, err = cfg.db.DeleteChirpByID(req.Context(), id)
	if err != nil {
		log.Printf("Error deleting chirp: %s", err)
		respondWithError(w, http.StatusInternalServerError, "Try again later")
		return
	}
	respondWithJSON(w, http.StatusNoContent, nil)
}

// Admin -
func (cfg *apiConfig) hanleReset(w http.ResponseWriter, req *http.Request) {
	if cfg.platform != "dev" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	cfg.fileserverHits.Store(0)
	cfg.db.DeleteUsers(req.Context())
	w.WriteHeader(http.StatusOK)
}

func handleHealthz(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	w.Write([]byte("OK"))
}

func (cfg *apiConfig) handleMetrics(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, `<html>
								<body>
									<h1>Welcome, Chirpy Admin</h1>
									<p>Chirpy has been visited %d times!</p>
								</body>
								</html>`, cfg.fileserverHits.Load())
}
