package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
)

// Config holds the token-fetcher configuration from environment variables.
type Config struct {
	// TokenEndpoint is the URL to POST to for a new JWT.
	TokenEndpoint string
	// TokenRequestBody is the JSON body to send to the token endpoint.
	TokenRequestBody string
	// TokenResponseField is the JSON field in the response that contains the token.
	TokenResponseField string
	// InjectHeaderName is the header name to inject into the upstream request.
	InjectHeaderName string
	// ListenAddr is the gRPC listen address.
	ListenAddr string
}

func configFromEnv() Config {
	cfg := Config{
		TokenEndpoint:      os.Getenv("TOKEN_ENDPOINT"),
		TokenRequestBody:   os.Getenv("TOKEN_REQUEST_BODY"),
		TokenResponseField: os.Getenv("TOKEN_RESPONSE_FIELD"),
		InjectHeaderName:   os.Getenv("INJECT_HEADER_NAME"),
		ListenAddr:         os.Getenv("LISTEN_ADDR"),
	}
	if cfg.TokenResponseField == "" {
		cfg.TokenResponseField = "issued_token"
	}
	if cfg.InjectHeaderName == "" {
		cfg.InjectHeaderName = "X-Corp-Trust-Token"
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = ":9000"
	}
	return cfg
}

type server struct {
	authv3.UnimplementedAuthorizationServer
	cfg    Config
	client *http.Client
}

// fetchToken calls the enterprise token endpoint and returns a fresh JWT.
func (s *server) fetchToken(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", s.cfg.TokenEndpoint,
		strings.NewReader(s.cfg.TokenRequestBody))
	if err != nil {
		return "", fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("call token endpoint: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("read response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("token endpoint returned %d: %s", resp.StatusCode, string(body))
	}

	var result map[string]interface{}
	if err := json.Unmarshal(body, &result); err != nil {
		return "", fmt.Errorf("parse response: %w", err)
	}

	token, ok := result[s.cfg.TokenResponseField].(string)
	if !ok {
		return "", fmt.Errorf("field %q not found or not a string in response", s.cfg.TokenResponseField)
	}

	return token, nil
}

// Check implements the ext-authz gRPC Check method.
// On success, it injects the fresh JWT as a header into the upstream request.
func (s *server) Check(ctx context.Context, req *authv3.CheckRequest) (*authv3.CheckResponse, error) {
	token, err := s.fetchToken(ctx)
	if err != nil {
		log.Printf("ERROR: failed to fetch token: %v", err)
		return &authv3.CheckResponse{
			Status: &status.Status{Code: 13}, // INTERNAL
			HttpResponse: &authv3.CheckResponse_DeniedResponse{
				DeniedResponse: &authv3.DeniedHttpResponse{
					Status: &typev3.HttpStatus{Code: typev3.StatusCode_Forbidden},
				},
			},
		}, nil
	}

	log.Printf("INFO: fetched fresh token, injecting as %s", s.cfg.InjectHeaderName)

	return &authv3.CheckResponse{
		Status: &status.Status{Code: 0}, // OK
		HttpResponse: &authv3.CheckResponse_OkResponse{
			OkResponse: &authv3.OkHttpResponse{
				Headers: []*corev3.HeaderValueOption{
					{
						Header: &corev3.HeaderValue{
							Key:   s.cfg.InjectHeaderName,
							Value: token,
						},
						AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
					},
				},
			},
		},
	}, nil
}

func main() {
	cfg := configFromEnv()

	if cfg.TokenEndpoint == "" {
		log.Fatal("TOKEN_ENDPOINT environment variable is required")
	}

	log.Printf("Starting token-fetcher ext-auth server")
	log.Printf("  Token endpoint: %s", cfg.TokenEndpoint)
	log.Printf("  Response field: %s", cfg.TokenResponseField)
	log.Printf("  Inject header:  %s", cfg.InjectHeaderName)
	log.Printf("  Listen address: %s", cfg.ListenAddr)

	lis, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		log.Fatalf("failed to listen: %v", err)
	}

	s := grpc.NewServer()
	authv3.RegisterAuthorizationServer(s, &server{
		cfg: cfg,
		client: &http.Client{
			Timeout: 10 * time.Second,
		},
	})

	log.Printf("Listening on %s", cfg.ListenAddr)
	if err := s.Serve(lis); err != nil {
		log.Fatalf("failed to serve: %v", err)
	}
}
