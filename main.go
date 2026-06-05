package main

import (
	"database/sql"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"sync/atomic"

	"github.com/PulkitNijhawan/chirpy/internal/database"
	"github.com/joho/godotenv"
	_ "github.com/lib/pq"
)

type apiConfig struct {
	fileserverHits atomic.Int32
	db             *database.Queries
	platform       string
	jwt_secret     string
	polkaKey       string
}

func (cfg *apiConfig) middlewareMetricsInc(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Printf("%s %s\n", r.Method, r.URL.Path)
		cfg.fileserverHits.Add(1)
		next.ServeHTTP(w, r)
	})
}

func respondWithError(w http.ResponseWriter, code int, msg string) {
	type errorRes struct {
		Error string `json:"error"`
	}
	w.WriteHeader(code)
	errBody := errorRes{
		Error: msg,
	}
	dat, err := json.Marshal(&errBody)
	if err != nil {
		log.Printf("Error marshalling err-body: %s", err)
		w.WriteHeader(500)
		return
	}
	w.Write(dat)
}

func respondWithJSON(w http.ResponseWriter, code int, payload interface{}) {
	w.WriteHeader(code)
	dat, err := json.Marshal(&payload)
	if err != nil {
		log.Printf("Error marshalling err-body: %s", err)
		w.WriteHeader(500)
		return
	}
	w.Write([]byte(dat))
}

func main() {
	godotenv.Load()
	dbURL := os.Getenv("DB_URL")
	db, err := sql.Open("postgres", dbURL)
	if err != nil {
		log.Fatal(err)
	}
	apiCfg := &apiConfig{
		db:         database.New(db),
		platform:   os.Getenv("PLATFORM"),
		jwt_secret: os.Getenv("SERVER_JWT_SECRET"),
		polkaKey:   os.Getenv("POLKA_KEY"),
	}

	mux := http.NewServeMux()
	fileServer := apiCfg.middlewareMetricsInc(http.FileServer(http.Dir(".")))

	mux.Handle("/app/", http.StripPrefix("/app", fileServer))
	mux.HandleFunc("GET /api/healthz", handleHealthz)
	mux.HandleFunc("POST /api/chirps", apiCfg.handleCreateChirp)
	mux.HandleFunc("GET /api/chirps", apiCfg.handleGetChirps)
	mux.HandleFunc("GET /api/chirps/{chirpID}", apiCfg.handleGetChirp)
	mux.HandleFunc("DELETE /api/chirps/{chirpID}", apiCfg.handleDeleteChirp)
	mux.HandleFunc("POST /api/users", apiCfg.handleCreateUser)
	mux.HandleFunc("PUT /api/users", apiCfg.handleUpdateUser)
	mux.HandleFunc("POST /api/login", apiCfg.handleLoginUser)
	mux.HandleFunc("POST /api/polka/webhooks", apiCfg.handleUpdateUserRed)
	mux.HandleFunc("POST /api/refresh", apiCfg.handleRefreshToken)
	mux.HandleFunc("POST /api/revoke", apiCfg.handleRevokeRefreshToken)
	mux.HandleFunc("POST /admin/reset", apiCfg.hanleReset)
	mux.HandleFunc("GET /admin/metrics", apiCfg.handleMetrics)

	server := &http.Server{
		Addr:    ":8080",
		Handler: mux,
	}
	log.Println("Server started!")
	log.Fatal(server.ListenAndServe())
}
