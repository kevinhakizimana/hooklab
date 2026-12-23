package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/argon2"
)

const maxBodyBytes = 2 << 20

type Server struct {
	db         *pgxpool.Pool
	jwtKey     []byte
	publicBase string
}
type principal struct {
	UserID      string
	WorkspaceID string
	Scopes      []string
	APIKey      bool
}
type claims struct {
	UserID string `json:"sub"`
	jwt.RegisteredClaims
}
type event struct {
	ID             int64               `json:"id"`
	EndpointID     string              `json:"endpointId"`
	Method         string              `json:"method"`
	URL            string              `json:"url"`
	Headers        map[string][]string `json:"headers"`
	Query          map[string][]string `json:"query"`
	Body           []byte              `json:"body"`
	ContentType    string              `json:"contentType"`
	SourceIP       string              `json:"sourceIp"`
	ReceivedAt     time.Time           `json:"receivedAt"`
	Size           int                 `json:"size"`
	ResponseStatus int                 `json:"responseStatus"`
	ProcessingMS   int64               `json:"processingMs"`
}
type endpoint struct {
	ID                  string            `json:"id"`
	ProjectID           string            `json:"projectId"`
	Name                string            `json:"name"`
	Description         string            `json:"description"`
	PublicURL           string            `json:"publicUrl"`
	Active              bool              `json:"active"`
	ExpiresAt           *time.Time        `json:"expiresAt"`
	RetentionDays       int               `json:"retentionDays"`
	AllowedMethods      []string          `json:"allowedMethods"`
	ResponseStatus      int               `json:"responseStatus"`
	ResponseBody        string            `json:"responseBody"`
	ResponseHeaders     map[string]string `json:"responseHeaders"`
	ResponseDelayMS     int               `json:"responseDelayMs"`
	ResponseContentType string            `json:"responseContentType"`
	CreatedAt           time.Time         `json:"createdAt"`
}

func main() {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		log.Fatal("DATABASE_URL is required")
	}
	key := os.Getenv("JWT_SECRET")
	if len(key) < 32 {
		log.Fatal("JWT_SECRET must contain at least 32 characters")
	}
	pool, err := pgxpool.New(context.Background(), dbURL)
	if err != nil {
		log.Fatal(err)
	}
	defer pool.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := pool.Ping(ctx); err != nil {
		log.Fatal(err)
	}
	if err := migrate(ctx, pool); err != nil {
		log.Fatal(err)
	}
	server := &Server{db: pool, jwtKey: []byte(key), publicBase: strings.TrimRight(os.Getenv("PUBLIC_BASE_URL"), "/")}
	if server.publicBase == "" {
		server.publicBase = "http://localhost:8080"
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, map[string]string{"status": "ok"}) })
	mux.Handle("POST /api/v1/auth/register", rateLimit(5, time.Minute, http.HandlerFunc(server.register)))
	mux.Handle("POST /api/v1/auth/login", rateLimit(10, time.Minute, http.HandlerFunc(server.login)))
	mux.Handle("/ingest/{endpoint}/{token}", rateLimit(600, time.Minute, http.HandlerFunc(server.ingest)))
	mux.Handle("GET /api/v1/workspaces", server.auth(http.HandlerFunc(server.workspaces)))
	mux.Handle("POST /api/v1/workspaces", server.auth(http.HandlerFunc(server.createWorkspace)))
	mux.Handle("POST /api/v1/workspaces/{workspace}/projects", server.auth(http.HandlerFunc(server.createProject)))
	mux.Handle("GET /api/v1/workspaces/{workspace}/projects", server.auth(http.HandlerFunc(server.listProjects)))
	mux.Handle("GET /api/v1/workspaces/{workspace}/api-keys", server.auth(http.HandlerFunc(server.listAPIKeys)))
	mux.Handle("POST /api/v1/workspaces/{workspace}/api-keys", server.auth(http.HandlerFunc(server.createAPIKey)))
	mux.Handle("DELETE /api/v1/workspaces/{workspace}/api-keys/{key}", server.auth(http.HandlerFunc(server.revokeAPIKey)))
	mux.Handle("POST /api/v1/projects/{project}/endpoints", server.auth(http.HandlerFunc(server.createEndpoint)))
	mux.Handle("GET /api/v1/projects/{project}/endpoints", server.auth(http.HandlerFunc(server.listEndpoints)))
	mux.Handle("GET /api/v1/endpoints/{endpoint}", server.auth(http.HandlerFunc(server.getEndpoint)))
	mux.Handle("PATCH /api/v1/endpoints/{endpoint}", server.auth(http.HandlerFunc(server.updateEndpoint)))
	mux.Handle("DELETE /api/v1/endpoints/{endpoint}", server.auth(http.HandlerFunc(server.deleteEndpoint)))
	mux.Handle("POST /api/v1/endpoints/{endpoint}/token", server.auth(http.HandlerFunc(server.regenerateEndpointToken)))
	mux.Handle("GET /api/v1/endpoints/{endpoint}/events", server.auth(http.HandlerFunc(server.listEvents)))
	mux.Handle("GET /api/v1/endpoints/{endpoint}/events/stream", server.auth(http.HandlerFunc(server.streamEvents)))
	mux.Handle("DELETE /api/v1/endpoints/{endpoint}/events", server.auth(http.HandlerFunc(server.deleteEvents)))
	mux.Handle("POST /api/v1/events/{event}/replay", server.auth(http.HandlerFunc(server.replay)))
	mux.Handle("POST /api/v1/request/send", server.auth(http.HandlerFunc(server.sendRequest)))
	mux.Handle("POST /api/v1/signatures/generate", server.auth(http.HandlerFunc(server.signatureGenerate)))
	mux.Handle("POST /api/v1/signatures/verify", server.auth(http.HandlerFunc(server.signatureVerify)))
	addr := ":" + env("PORT", "8080")
	go server.pruneEvents()
	log.Printf("HookLab listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, rateLimitByPath(secureHeaders(cors(env("WEB_ORIGIN", "http://localhost:5173"), mux)))))
}

func migrate(ctx context.Context, db *pgxpool.Pool) error {
	_, err := db.Exec(ctx, `CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE TABLE IF NOT EXISTS users(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),name text NOT NULL,email text NOT NULL UNIQUE,password_hash text NOT NULL,created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS workspaces(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),name text NOT NULL,created_by uuid NOT NULL REFERENCES users(id),created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS memberships(workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,role text NOT NULL CHECK(role IN ('owner','administrator','developer','viewer')),PRIMARY KEY(workspace_id,user_id));
CREATE TABLE IF NOT EXISTS projects(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,name text NOT NULL,created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS endpoints(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,name text NOT NULL,description text NOT NULL DEFAULT '',token_hash bytea NOT NULL,active boolean NOT NULL DEFAULT true,expires_at timestamptz,retention_days integer NOT NULL DEFAULT 7 CHECK(retention_days BETWEEN 1 AND 365),allowed_methods text[] NOT NULL DEFAULT ARRAY['POST']::text[],response_status integer NOT NULL DEFAULT 200 CHECK(response_status BETWEEN 100 AND 599),response_body text NOT NULL DEFAULT '',response_headers jsonb NOT NULL DEFAULT '{}',response_delay_ms integer NOT NULL DEFAULT 0 CHECK(response_delay_ms BETWEEN 0 AND 30000),response_content_type text NOT NULL DEFAULT 'application/json',created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS events(id bigserial PRIMARY KEY,endpoint_id uuid NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,method text NOT NULL,request_url text NOT NULL,headers jsonb NOT NULL,query_params jsonb NOT NULL,body bytea NOT NULL,content_type text NOT NULL,source_ip inet,received_at timestamptz NOT NULL DEFAULT now(),size_bytes integer NOT NULL,response_status integer NOT NULL,processing_ms bigint NOT NULL);
CREATE INDEX IF NOT EXISTS events_endpoint_time_idx ON events(endpoint_id,received_at DESC);
CREATE TABLE IF NOT EXISTS activity(id bigserial PRIMARY KEY,workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,user_id uuid REFERENCES users(id),action text NOT NULL,details jsonb NOT NULL DEFAULT '{}',created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS api_keys(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,created_by uuid NOT NULL REFERENCES users(id),name text NOT NULL DEFAULT 'API key',prefix text NOT NULL,secret_hash bytea NOT NULL,scopes text[] NOT NULL,expires_at timestamptz,revoked_at timestamptz,created_at timestamptz NOT NULL DEFAULT now());`)
	return err
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	var in struct{ Name, Email, Password, Workspace string }
	if !decodeJSON(w, r, &in) {
		return
	}
	in.Email = strings.ToLower(strings.TrimSpace(in.Email))
	if len(in.Name) < 2 || len(in.Email) < 3 || len(in.Password) < 12 || len(in.Password) > 128 || len(in.Workspace) < 2 {
		fail(w, 400, "name, email, 12-128 character password and workspace are required")
		return
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		fail(w, 500, "secure random source failed")
		return
	}
	hash := append(salt, argon2.IDKey([]byte(in.Password), salt, 2, 64*1024, 2, 32)...)
	tx, err := s.db.Begin(r.Context())
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	defer tx.Rollback(r.Context())
	var userID, workspaceID string
	err = tx.QueryRow(r.Context(), `INSERT INTO users(name,email,password_hash) VALUES($1,$2,$3) RETURNING id`, in.Name, in.Email, hex.EncodeToString(hash)).Scan(&userID)
	if err == nil {
		err = tx.QueryRow(r.Context(), `INSERT INTO workspaces(name,created_by) VALUES($1,$2) RETURNING id`, in.Workspace, userID).Scan(&workspaceID)
	}
	if err == nil {
		_, err = tx.Exec(r.Context(), `INSERT INTO memberships(workspace_id,user_id,role) VALUES($1,$2,'owner')`, workspaceID, userID)
	}
	if err != nil {
		fail(w, 409, "account could not be created")
		return
	}
	if err = tx.Commit(r.Context()); err != nil {
		fail(w, 500, "account could not be created")
		return
	}
	token, err := s.issue(userID)
	if err != nil {
		fail(w, 500, "sign-in token could not be issued")
		return
	}
	writeJSON(w, 201, map[string]any{"accessToken": token, "user": map[string]any{"id": userID, "name": in.Name, "email": in.Email}, "workspaceId": workspaceID})
}
func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var in struct{ Email, Password string }
	if !decodeJSON(w, r, &in) {
		return
	}
	var id, name, email, encoded string
	err := s.db.QueryRow(r.Context(), `SELECT id,name,email,password_hash FROM users WHERE email=$1`, strings.ToLower(strings.TrimSpace(in.Email))).Scan(&id, &name, &email, &encoded)
	if err != nil || !verifyPassword(in.Password, encoded) {
		fail(w, 401, "invalid email or password")
		return
	}
	token, err := s.issue(id)
	if err != nil {
		fail(w, 500, "sign-in token could not be issued")
		return
	}
	writeJSON(w, 200, map[string]any{"accessToken": token, "user": map[string]string{"id": id, "name": name, "email": email}})
}
func (s *Server) issue(user string) (string, error) {
	now := time.Now()
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims{user, jwt.RegisteredClaims{Issuer: "hooklab", Subject: user, IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(15 * time.Minute))}}).SignedString(s.jwtKey)
}
func (s *Server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.SplitN(strings.TrimSpace(r.Header.Get("Authorization")), " ", 2)
		if len(parts) != 2 || parts[0] != "Bearer" {
			fail(w, 401, "bearer token required")
			return
		}
		if strings.HasPrefix(parts[1], "hl_") {
			s.authenticateAPIKey(w, r, parts[1], next)
			return
		}
		token, err := jwt.ParseWithClaims(parts[1], &claims{}, func(t *jwt.Token) (any, error) {
			if t.Method != jwt.SigningMethodHS256 {
				return nil, errors.New("unexpected JWT signing method")
			}
			return s.jwtKey, nil
		}, jwt.WithIssuer("hooklab"))
		if err != nil || !token.Valid {
			fail(w, 401, "invalid or expired session")
			return
		}
		user, ok := token.Claims.(*claims)
		if !ok {
			fail(w, 401, "invalid session")
			return
		}
		ctx := context.WithValue(r.Context(), userContextKey{}, principal{UserID: user.UserID})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

type userContextKey struct{}

func userID(r *http.Request) string {
	v, _ := r.Context().Value(userContextKey{}).(principal)
	return v.UserID
}
func (s *Server) authenticateAPIKey(w http.ResponseWriter, r *http.Request, secret string, next http.Handler) {
	prefix := secret
	if len(prefix) > 11 {
		prefix = prefix[:11]
	}
	var workspace, user string
	var hash []byte
	var scopes []string
	var expiry *time.Time
	err := s.db.QueryRow(r.Context(), `SELECT workspace_id,created_by,secret_hash,scopes,expires_at FROM api_keys WHERE prefix=$1 AND revoked_at IS NULL`, prefix).Scan(&workspace, &user, &hash, &scopes, &expiry)
	sum := sha256.Sum256([]byte(secret))
	if err != nil || len(hash) != len(sum) || subtle.ConstantTimeCompare(hash, sum[:]) != 1 || expiry != nil && expiry.Before(time.Now()) {
		fail(w, 401, "API key is invalid, expired, or revoked")
		return
	}
	scope := requiredAPIScope(r.Method, r.URL.Path)
	if scope == "" || !contains(scopes, scope) {
		fail(w, 403, "API key is missing the required scope")
		return
	}
	ctx := context.WithValue(r.Context(), userContextKey{}, principal{UserID: user, WorkspaceID: workspace, Scopes: scopes, APIKey: true})
	next.ServeHTTP(w, r.WithContext(ctx))
}
func requiredAPIScope(method, path string) string {
	if strings.Contains(path, "/endpoints/") && strings.Contains(path, "/events") {
		if method == "GET" {
			return "events:read"
		}
		return "events:write"
	}
	if strings.Contains(path, "/events/") && strings.HasSuffix(path, "/replay") {
		return "replay:write"
	}
	if strings.Contains(path, "/endpoints/") || strings.Contains(path, "/projects/") && strings.HasSuffix(path, "/endpoints") {
		if method == "GET" {
			return "endpoints:read"
		}
		return "endpoints:write"
	}
	if strings.Contains(path, "/signatures/") {
		return "signatures:write"
	}
	if strings.HasSuffix(path, "/request/send") {
		return "replay:write"
	}
	return ""
}
func (s *Server) workspaces(w http.ResponseWriter, r *http.Request) {
	rows, err := s.db.Query(r.Context(), `SELECT w.id,w.name,m.role,w.created_at FROM workspaces w JOIN memberships m ON m.workspace_id=w.id WHERE m.user_id=$1 ORDER BY w.created_at`, userID(r))
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, name, role string
		var created time.Time
		if rows.Scan(&id, &name, &role, &created) == nil {
			items = append(items, map[string]any{"id": id, "name": name, "role": role, "createdAt": created})
		}
	}
	writeJSON(w, 200, items)
}
func (s *Server) createWorkspace(w http.ResponseWriter, r *http.Request) {
	var in struct{ Name string }
	if !decodeJSON(w, r, &in) {
		return
	}
	if len(strings.TrimSpace(in.Name)) < 2 {
		fail(w, 400, "workspace name is too short")
		return
	}
	tx, err := s.db.Begin(r.Context())
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	defer tx.Rollback(r.Context())
	var id string
	err = tx.QueryRow(r.Context(), `INSERT INTO workspaces(name,created_by) VALUES($1,$2) RETURNING id`, strings.TrimSpace(in.Name), userID(r)).Scan(&id)
	if err == nil {
		_, err = tx.Exec(r.Context(), `INSERT INTO memberships(workspace_id,user_id,role) VALUES($1,$2,'owner')`, id, userID(r))
	}
	if err != nil {
		fail(w, 500, "workspace could not be created")
		return
	}
	_ = tx.Commit(r.Context())
	writeJSON(w, 201, map[string]string{"id": id, "name": in.Name})
}
func (s *Server) createProject(w http.ResponseWriter, r *http.Request) {
	workspace := r.PathValue("workspace")
	var in struct{ Name string }
	if !decodeJSON(w, r, &in) {
		return
	}
	if !s.member(r, workspace, "owner", "administrator") {
		fail(w, 403, "workspace access denied")
		return
	}
	var id string
	err := s.db.QueryRow(r.Context(), `INSERT INTO projects(workspace_id,name) VALUES($1,$2) RETURNING id`, workspace, strings.TrimSpace(in.Name)).Scan(&id)
	if err != nil {
		fail(w, 400, "project could not be created")
		return
	}
	writeJSON(w, 201, map[string]string{"id": id, "workspaceId": workspace, "name": in.Name})
}

func (s *Server) listProjects(w http.ResponseWriter, r *http.Request) {
	workspace := r.PathValue("workspace")
	if !s.member(r, workspace, "owner", "administrator", "developer", "viewer") {
		fail(w, 403, "workspace access denied")
		return
	}
	rows, err := s.db.Query(r.Context(), `SELECT p.id,p.workspace_id,p.name,p.created_at FROM projects p JOIN memberships m ON m.workspace_id=p.workspace_id WHERE p.workspace_id=$1 AND m.user_id=$2 ORDER BY p.created_at`, workspace, userID(r))
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, workspaceID, name string
		var created time.Time
		if rows.Scan(&id, &workspaceID, &name, &created) == nil {
			items = append(items, map[string]any{"id": id, "workspaceId": workspaceID, "name": name, "createdAt": created})
		}
	}
	writeJSON(w, 200, items)
}

func (s *Server) listAPIKeys(w http.ResponseWriter, r *http.Request) {
	workspace := r.PathValue("workspace")
	if !s.member(r, workspace, "owner", "administrator", "developer", "viewer") {
		fail(w, 403, "workspace access denied")
		return
	}
	rows, err := s.db.Query(r.Context(), `SELECT id,name,prefix,scopes,expires_at,revoked_at,created_at FROM api_keys WHERE workspace_id=$1 ORDER BY created_at DESC`, workspace)
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, name, prefix string
		var scopes []string
		var expiry, revoked *time.Time
		var created time.Time
		if rows.Scan(&id, &name, &prefix, &scopes, &expiry, &revoked, &created) == nil {
			items = append(items, map[string]any{"id": id, "name": name, "prefix": prefix, "scopes": scopes, "expiresAt": expiry, "revokedAt": revoked, "createdAt": created})
		}
	}
	writeJSON(w, 200, items)
}

func (s *Server) createAPIKey(w http.ResponseWriter, r *http.Request) {
	workspace := r.PathValue("workspace")
	if !s.member(r, workspace, "owner", "administrator") {
		fail(w, 403, "workspace administrator access required")
		return
	}
	var in struct {
		Name      string     `json:"name"`
		Scopes    []string   `json:"scopes"`
		ExpiresAt *time.Time `json:"expiresAt"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	allowed := map[string]bool{"endpoints:read": true, "endpoints:write": true, "events:read": true, "events:write": true, "replay:write": true, "signatures:write": true}
	if strings.TrimSpace(in.Name) == "" || len(in.Scopes) == 0 || len(in.Scopes) > 12 {
		fail(w, 400, "API key name and one to twelve scopes are required")
		return
	}
	seen := map[string]bool{}
	for _, scope := range in.Scopes {
		if !allowed[scope] || seen[scope] {
			fail(w, 400, "API key scope is invalid or duplicated")
			return
		}
		seen[scope] = true
	}
	if in.ExpiresAt != nil && !in.ExpiresAt.After(time.Now()) {
		fail(w, 400, "API key expiration must be in the future")
		return
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		fail(w, 500, "secure random source failed")
		return
	}
	secret := "hl_" + base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(secret))
	var id string
	err := s.db.QueryRow(r.Context(), `INSERT INTO api_keys(workspace_id,created_by,name,prefix,secret_hash,scopes,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id`, workspace, userID(r), strings.TrimSpace(in.Name), secret[:11], sum[:], in.Scopes, in.ExpiresAt).Scan(&id)
	if err != nil {
		fail(w, 500, "API key could not be created")
		return
	}
	writeJSON(w, 201, map[string]any{"id": id, "name": strings.TrimSpace(in.Name), "prefix": secret[:11], "scopes": in.Scopes, "expiresAt": in.ExpiresAt, "secret": secret})
}

func (s *Server) revokeAPIKey(w http.ResponseWriter, r *http.Request) {
	workspace, key := r.PathValue("workspace"), r.PathValue("key")
	if !s.member(r, workspace, "owner", "administrator") {
		fail(w, 403, "workspace administrator access required")
		return
	}
	result, err := s.db.Exec(r.Context(), `UPDATE api_keys SET revoked_at=COALESCE(revoked_at,now()) WHERE workspace_id=$1 AND id=$2`, workspace, key)
	if err != nil {
		fail(w, 500, "API key could not be revoked")
		return
	}
	if result.RowsAffected() == 0 {
		http.NotFound(w, r)
		return
	}
	w.WriteHeader(204)
}

func (s *Server) createEndpoint(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	if !s.projectAccess(r, project, "owner", "administrator", "developer") {
		fail(w, 403, "project access denied")
		return
	}
	var in struct {
		Name           string     `json:"name"`
		Description    string     `json:"description"`
		RetentionDays  int        `json:"retentionDays"`
		AllowedMethods []string   `json:"allowedMethods"`
		ExpiresAt      *time.Time `json:"expiresAt"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	if len(strings.TrimSpace(in.Name)) < 2 {
		fail(w, 400, "endpoint name is required")
		return
	}
	if in.RetentionDays == 0 {
		in.RetentionDays = 7
	}
	if in.RetentionDays < 1 || in.RetentionDays > 365 {
		fail(w, 400, "retentionDays must be 1-365")
		return
	}
	if len(in.AllowedMethods) == 0 {
		in.AllowedMethods = []string{"POST"}
	}
	for _, m := range in.AllowedMethods {
		if !allowedMethod(m) {
			fail(w, 400, "unsupported HTTP method")
			return
		}
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		fail(w, 500, "secure random source failed")
		return
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	var item endpoint
	var created time.Time
	err := s.db.QueryRow(r.Context(), `INSERT INTO endpoints(project_id,name,description,token_hash,retention_days,allowed_methods,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id,project_id,name,description,active,expires_at,retention_days,allowed_methods,response_status,response_body,response_headers,response_delay_ms,response_content_type,created_at`, project, strings.TrimSpace(in.Name), in.Description, sum[:], in.RetentionDays, in.AllowedMethods, in.ExpiresAt).Scan(&item.ID, &item.ProjectID, &item.Name, &item.Description, &item.Active, &item.ExpiresAt, &item.RetentionDays, &item.AllowedMethods, &item.ResponseStatus, &item.ResponseBody, &item.ResponseHeaders, &item.ResponseDelayMS, &item.ResponseContentType, &created)
	if err != nil {
		fail(w, 500, "endpoint could not be created")
		return
	}
	item.CreatedAt = created
	item.PublicURL = s.publicBase + "/ingest/" + item.ID + "/" + token
	writeJSON(w, 201, map[string]any{"endpoint": item, "secret": token})
}
func (s *Server) listEndpoints(w http.ResponseWriter, r *http.Request) {
	project := r.PathValue("project")
	if !s.projectAccess(r, project, "owner", "administrator", "developer", "viewer") {
		fail(w, 403, "project access denied")
		return
	}
	rows, err := s.db.Query(r.Context(), `SELECT id,project_id,name,description,active,expires_at,retention_days,allowed_methods,response_status,response_body,response_headers,response_delay_ms,response_content_type,created_at FROM endpoints WHERE project_id=$1 ORDER BY created_at DESC`, project)
	if err != nil {
		fail(w, 500, "database error")
		return
	}
	defer rows.Close()
	items := []endpoint{}
	for rows.Next() {
		var e endpoint
		if rows.Scan(&e.ID, &e.ProjectID, &e.Name, &e.Description, &e.Active, &e.ExpiresAt, &e.RetentionDays, &e.AllowedMethods, &e.ResponseStatus, &e.ResponseBody, &e.ResponseHeaders, &e.ResponseDelayMS, &e.ResponseContentType, &e.CreatedAt) == nil {
			e.PublicURL = s.publicBase + "/ingest/" + e.ID + "/{token}"
			items = append(items, e)
		}
	}
	writeJSON(w, 200, items)
}
func (s *Server) getEndpoint(w http.ResponseWriter, r *http.Request) {
	e, ok := s.loadEndpointForUser(w, r)
	if ok {
		writeJSON(w, 200, e)
	}
}
func (s *Server) updateEndpoint(w http.ResponseWriter, r *http.Request) {
	e, ok := s.loadEndpointForUser(w, r)
	if !ok {
		return
	}
	var in struct {
		Name                *string           `json:"name"`
		Description         *string           `json:"description"`
		Active              *bool             `json:"active"`
		RetentionDays       *int              `json:"retentionDays"`
		AllowedMethods      []string          `json:"allowedMethods"`
		ResponseStatus      *int              `json:"responseStatus"`
		ResponseBody        *string           `json:"responseBody"`
		ResponseHeaders     map[string]string `json:"responseHeaders"`
		ResponseDelayMS     *int              `json:"responseDelayMs"`
		ResponseContentType *string           `json:"responseContentType"`
		ExpiresAt           *time.Time        `json:"expiresAt"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	if in.RetentionDays != nil && (*in.RetentionDays < 1 || *in.RetentionDays > 365) || in.ResponseStatus != nil && (*in.ResponseStatus < 100 || *in.ResponseStatus > 599) || in.ResponseDelayMS != nil && (*in.ResponseDelayMS < 0 || *in.ResponseDelayMS > 30000) {
		fail(w, 400, "endpoint settings are out of range")
		return
	}
	if in.Name != nil {
		e.Name = strings.TrimSpace(*in.Name)
	}
	if in.Description != nil {
		e.Description = *in.Description
	}
	if in.Active != nil {
		e.Active = *in.Active
	}
	if in.RetentionDays != nil {
		e.RetentionDays = *in.RetentionDays
	}
	if len(in.AllowedMethods) > 0 {
		e.AllowedMethods = in.AllowedMethods
	}
	if in.ResponseStatus != nil {
		e.ResponseStatus = *in.ResponseStatus
	}
	if in.ResponseBody != nil {
		e.ResponseBody = *in.ResponseBody
	}
	if in.ResponseHeaders != nil {
		e.ResponseHeaders = in.ResponseHeaders
	}
	if in.ResponseDelayMS != nil {
		e.ResponseDelayMS = *in.ResponseDelayMS
	}
	if in.ResponseContentType != nil {
		e.ResponseContentType = *in.ResponseContentType
	}
	if in.ExpiresAt != nil {
		e.ExpiresAt = in.ExpiresAt
	}
	_, err := s.db.Exec(r.Context(), `UPDATE endpoints SET name=$2,description=$3,active=$4,retention_days=$5,allowed_methods=$6,response_status=$7,response_body=$8,response_headers=$9,response_delay_ms=$10,response_content_type=$11,expires_at=$12 WHERE id=$1`, e.ID, e.Name, e.Description, e.Active, e.RetentionDays, e.AllowedMethods, e.ResponseStatus, e.ResponseBody, e.ResponseHeaders, e.ResponseDelayMS, e.ResponseContentType, e.ExpiresAt)
	if err != nil {
		fail(w, 500, "endpoint could not be updated")
		return
	}
	writeJSON(w, 200, e)
}
func (s *Server) deleteEndpoint(w http.ResponseWriter, r *http.Request) {
	e, ok := s.loadEndpointForUser(w, r)
	if !ok {
		return
	}
	_, err := s.db.Exec(r.Context(), `DELETE FROM endpoints WHERE id=$1`, e.ID)
	if err != nil {
		fail(w, 500, "endpoint could not be deleted")
		return
	}
	w.WriteHeader(204)
}

func (s *Server) regenerateEndpointToken(w http.ResponseWriter, r *http.Request) {
	e, ok := s.loadEndpointForUser(w, r)
	if !ok {
		return
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		fail(w, 500, "secure random source failed")
		return
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	if _, err := s.db.Exec(r.Context(), `UPDATE endpoints SET token_hash=$2 WHERE id=$1`, e.ID, sum[:]); err != nil {
		fail(w, 500, "endpoint secret could not be regenerated")
		return
	}
	writeJSON(w, 200, map[string]string{"publicUrl": s.publicBase + "/ingest/" + e.ID + "/" + token, "secret": token})
}

func (s *Server) pruneEvents() {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for range ticker.C {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		_, err := s.db.Exec(ctx, `DELETE FROM events v USING endpoints e WHERE v.endpoint_id=e.id AND v.received_at < now() - make_interval(days => e.retention_days)`)
		cancel()
		if err != nil {
			log.Printf("retention cleanup failed: %v", err)
		}
	}
}

func (s *Server) ingest(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	id, token := r.PathValue("endpoint"), r.PathValue("token")
	sum := sha256.Sum256([]byte(token))
	var e endpoint
	err := s.db.QueryRow(r.Context(), `SELECT id,project_id,name,description,active,expires_at,retention_days,allowed_methods,response_status,response_body,response_headers,response_delay_ms,response_content_type,created_at FROM endpoints WHERE id=$1 AND token_hash=$2`, id, sum[:]).Scan(&e.ID, &e.ProjectID, &e.Name, &e.Description, &e.Active, &e.ExpiresAt, &e.RetentionDays, &e.AllowedMethods, &e.ResponseStatus, &e.ResponseBody, &e.ResponseHeaders, &e.ResponseDelayMS, &e.ResponseContentType, &e.CreatedAt)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if !e.Active || e.ExpiresAt != nil && e.ExpiresAt.Before(time.Now()) {
		fail(w, 410, "endpoint is inactive or expired")
		return
	}
	if !contains(e.AllowedMethods, r.Method) {
		fail(w, 405, "method is not allowed for this endpoint")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	body, err := ioReadAll(r.Body)
	if err != nil {
		fail(w, 413, "request body exceeds the 2 MiB limit")
		return
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	hdr, _ := json.Marshal(r.Header)
	query, _ := json.Marshal(r.URL.Query())
	status := e.ResponseStatus
	if status == 0 {
		status = 200
	}
	if e.ResponseDelayMS > 0 {
		timer := time.NewTimer(time.Duration(e.ResponseDelayMS) * time.Millisecond)
		select {
		case <-timer.C:
		case <-r.Context().Done():
			timer.Stop()
			return
		}
	}
	processing := time.Since(started).Milliseconds()
	_, err = s.db.Exec(r.Context(), `INSERT INTO events(endpoint_id,method,request_url,headers,query_params,body,content_type,source_ip,size_bytes,response_status,processing_ms) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, e.ID, r.Method, s.publicBase+r.URL.RequestURI(), hdr, query, body, r.Header.Get("Content-Type"), ip, len(body), status, processing)
	if err != nil {
		fail(w, 500, "event could not be saved")
		return
	}
	for k, v := range e.ResponseHeaders {
		w.Header().Set(k, v)
	}
	w.Header().Set("Content-Type", e.ResponseContentType)
	w.WriteHeader(status)
	if status != 204 && status != 304 {
		_, _ = w.Write([]byte(e.ResponseBody))
	}
}

func (s *Server) listEvents(w http.ResponseWriter, r *http.Request) {
	e, ok := s.loadEndpointForUser(w, r)
	if !ok {
		return
	}
	limit := 100
	if n, _ := strconv.Atoi(r.URL.Query().Get("limit")); n > 0 && n <= 200 {
		limit = n
	}
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	if offset < 0 {
		offset = 0
	}
	where := []string{"endpoint_id=$1"}
	args := []any{e.ID}
	if method := r.URL.Query().Get("method"); method != "" {
		args = append(args, strings.ToUpper(method))
		where = append(where, fmt.Sprintf("method=$%d", len(args)))
	}
	if q := strings.TrimSpace(r.URL.Query().Get("search")); q != "" {
		args = append(args, "%"+q+"%")
		where = append(where, fmt.Sprintf("encode(body,'escape') ILIKE $%d", len(args)))
	}
	args = append(args, limit, offset)
	rows, err := s.db.Query(r.Context(), `SELECT id,endpoint_id,method,request_url,headers,query_params,body,content_type,COALESCE(host(source_ip),''),received_at,size_bytes,response_status,processing_ms FROM events WHERE `+strings.Join(where, " AND ")+fmt.Sprintf(` ORDER BY received_at DESC LIMIT $%d OFFSET $%d`, len(args)-1, len(args)), args...)
	if err != nil {
		fail(w, 500, "event query failed")
		return
	}
	defer rows.Close()
	out := []event{}
	for rows.Next() {
		var x event
		var headers, query []byte
		if rows.Scan(&x.ID, &x.EndpointID, &x.Method, &x.URL, &headers, &query, &x.Body, &x.ContentType, &x.SourceIP, &x.ReceivedAt, &x.Size, &x.ResponseStatus, &x.ProcessingMS) == nil {
			_ = json.Unmarshal(headers, &x.Headers)
			_ = json.Unmarshal(query, &x.Query)
			out = append(out, x)
		}
	}
	writeJSON(w, 200, map[string]any{"data": out, "limit": limit, "offset": offset})
}
func (s *Server) deleteEvents(w http.ResponseWriter, r *http.Request) {
	e, ok := s.loadEndpointForUser(w, r)
	if !ok {
		return
	}
	var in struct {
		IDs []int64 `json:"ids"`
	}
	if r.ContentLength != 0 && !decodeJSON(w, r, &in) {
		return
	}
	if len(in.IDs) == 0 {
		_, _ = s.db.Exec(r.Context(), `DELETE FROM events WHERE endpoint_id=$1`, e.ID)
	} else if len(in.IDs) <= 500 {
		_, _ = s.db.Exec(r.Context(), `DELETE FROM events WHERE endpoint_id=$1 AND id=ANY($2)`, e.ID, in.IDs)
	} else {
		fail(w, 400, "at most 500 event ids can be deleted at once")
		return
	}
	w.WriteHeader(204)
}
func (s *Server) streamEvents(w http.ResponseWriter, r *http.Request) {
	e, ok := s.loadEndpointForUser(w, r)
	if !ok {
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		fail(w, 500, "streaming unavailable")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	last := int64(0)
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			rows, err := s.db.Query(r.Context(), `SELECT id,endpoint_id,method,request_url,headers,query_params,body,content_type,COALESCE(host(source_ip),''),received_at,size_bytes,response_status,processing_ms FROM events WHERE endpoint_id=$1 AND id>$2 ORDER BY id LIMIT 50`, e.ID, last)
			if err != nil {
				return
			}
			for rows.Next() {
				var x event
				var headers, query []byte
				if rows.Scan(&x.ID, &x.EndpointID, &x.Method, &x.URL, &headers, &query, &x.Body, &x.ContentType, &x.SourceIP, &x.ReceivedAt, &x.Size, &x.ResponseStatus, &x.ProcessingMS) == nil {
					_ = json.Unmarshal(headers, &x.Headers)
					_ = json.Unmarshal(query, &x.Query)
					payload, _ := json.Marshal(x)
					fmt.Fprintf(w, "id: %d\nevent: webhook\ndata: %s\n\n", x.ID, payload)
					last = x.ID
				}
			}
			rows.Close()
			flusher.Flush()
		}
	}
}

func (s *Server) replay(w http.ResponseWriter, r *http.Request) {
	var id int64
	if _, err := fmt.Sscan(r.PathValue("event"), &id); err != nil {
		fail(w, 400, "invalid event id")
		return
	}
	var project string
	var targetURL, method, body string
	var headersJSON []byte
	err := s.db.QueryRow(r.Context(), `SELECT e.project_id,v.request_url,v.method,v.body,v.headers FROM events v JOIN endpoints e ON e.id=v.endpoint_id WHERE v.id=$1`, id).Scan(&project, &targetURL, &method, &body, &headersJSON)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if !s.projectAccess(r, project, "owner", "administrator", "developer") {
		fail(w, 403, "project access denied")
		return
	}
	var in struct {
		URL       *string           `json:"url"`
		Method    *string           `json:"method"`
		Body      *string           `json:"body"`
		Headers   map[string]string `json:"headers"`
		TimeoutMS int               `json:"timeoutMs"`
	}
	if r.ContentLength != 0 && !decodeJSON(w, r, &in) {
		return
	}
	if in.URL == nil || strings.TrimSpace(*in.URL) == "" {
		fail(w, 400, "set a replay destination URL before sending this captured payload")
		return
	}
	targetURL = *in.URL
	if in.Method != nil {
		method = *in.Method
	}
	if in.Body != nil {
		body = *in.Body
	}
	headers := map[string]string{}
	_ = json.Unmarshal(headersJSON, &headers)
	for k, v := range in.Headers {
		headers[k] = v
	}
	timeout := 5 * time.Second
	if in.TimeoutMS > 0 && in.TimeoutMS <= 30000 {
		timeout = time.Duration(in.TimeoutMS) * time.Millisecond
	}
	result, err := safeReplay(r.Context(), method, targetURL, body, headers, timeout)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, result)
}

func (s *Server) sendRequest(w http.ResponseWriter, r *http.Request) {
	var in struct {
		URL       string            `json:"url"`
		Method    string            `json:"method"`
		Body      string            `json:"body"`
		Headers   map[string]string `json:"headers"`
		TimeoutMS int               `json:"timeoutMs"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	timeout := 5 * time.Second
	if in.TimeoutMS > 0 && in.TimeoutMS <= 30000 {
		timeout = time.Duration(in.TimeoutMS) * time.Millisecond
	}
	result, err := safeReplay(r.Context(), in.Method, in.URL, in.Body, in.Headers, timeout)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, result)
}

func (s *Server) signatureGenerate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Secret    string `json:"secret"`
		Body      string `json:"body"`
		Algorithm string `json:"algorithm"`
		Timestamp int64  `json:"timestamp"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	sig, err := signature(in.Secret, in.Body, in.Algorithm, in.Timestamp)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"signature": sig, "timestamp": in.Timestamp})
}
func (s *Server) signatureVerify(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Secret    string `json:"secret"`
		Body      string `json:"body"`
		Signature string `json:"signature"`
		Algorithm string `json:"algorithm"`
		Timestamp int64  `json:"timestamp"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	valid, err := verifySignature(in.Secret, in.Body, in.Signature, in.Algorithm, in.Timestamp)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"valid": valid})
}

func (s *Server) loadEndpointForUser(w http.ResponseWriter, r *http.Request) (endpoint, bool) {
	var e endpoint
	id := r.PathValue("endpoint")
	keyWorkspace := ""
	if p, ok := r.Context().Value(userContextKey{}).(principal); ok && p.APIKey {
		keyWorkspace = p.WorkspaceID
	}
	err := s.db.QueryRow(r.Context(), `SELECT e.id,e.project_id,e.name,e.description,e.active,e.expires_at,e.retention_days,e.allowed_methods,e.response_status,e.response_body,e.response_headers,e.response_delay_ms,e.response_content_type,e.created_at FROM endpoints e JOIN projects p ON p.id=e.project_id JOIN memberships m ON m.workspace_id=p.workspace_id WHERE e.id=$1 AND m.user_id=$2 AND ($3='' OR p.workspace_id=$3)`, id, userID(r), keyWorkspace).Scan(&e.ID, &e.ProjectID, &e.Name, &e.Description, &e.Active, &e.ExpiresAt, &e.RetentionDays, &e.AllowedMethods, &e.ResponseStatus, &e.ResponseBody, &e.ResponseHeaders, &e.ResponseDelayMS, &e.ResponseContentType, &e.CreatedAt)
	if err != nil {
		http.NotFound(w, r)
		return e, false
	}
	e.PublicURL = s.publicBase + "/ingest/" + e.ID + "/{token}"
	return e, true
}
func (s *Server) member(r *http.Request, workspace string, roles ...string) bool {
	if p, ok := r.Context().Value(userContextKey{}).(principal); ok && p.APIKey && p.WorkspaceID != workspace {
		return false
	}
	var role string
	if s.db.QueryRow(r.Context(), `SELECT role FROM memberships WHERE workspace_id=$1 AND user_id=$2`, workspace, userID(r)).Scan(&role) != nil {
		return false
	}
	for _, x := range roles {
		if role == x {
			return true
		}
	}
	return false
}
func (s *Server) projectAccess(r *http.Request, project string, roles ...string) bool {
	var workspace string
	if s.db.QueryRow(r.Context(), `SELECT workspace_id FROM projects WHERE id=$1`, project).Scan(&workspace) != nil {
		return false
	}
	return s.member(r, workspace, roles...)
}
func verifyPassword(password, encoded string) bool {
	data, err := hex.DecodeString(encoded)
	if err != nil || len(data) < 48 {
		return false
	}
	salt, expected := data[:16], data[16:]
	actual := argon2.IDKey([]byte(password), salt, 2, 64*1024, 2, uint32(len(expected)))
	return subtle.ConstantTimeCompare(actual, expected) == 1
}
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		fail(w, 400, "invalid JSON request")
		return false
	}
	return true
}
func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func fail(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
func env(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}
func contains(list []string, value string) bool {
	for _, x := range list {
		if x == value {
			return true
		}
	}
	return false
}
func allowedMethod(method string) bool {
	switch method {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD":
		return true
	}
	return false
}
func secureHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		next.ServeHTTP(w, r)
	})
}
