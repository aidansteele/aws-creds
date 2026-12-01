// Command idp is a tiny OIDC identity provider that runs as a Lambda Web Function.
//
// For each request it mints a short-lived OIDC token that says *who* is asking
// (the engineer and Mac named in their mTLS client certificate) and *how* they
// are asking (directly, or through an AI agent acting for them), then exchanges
// that token with STS for role credentials. IAM trusted identity propagation
// (TIP) copies the token's claims onto the role session, so they show up in
// CloudTrail and can be used in IAM policy conditions.
package main

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/google/uuid"
)

type server struct {
	kms    *kms.Client
	sts    *sts.Client
	keyID  string // multi-Region RSA-2048 KMS key that signs our tokens
	issuer string // https://issuer.DOMAIN, where STS fetches our keys
	jwks   []byte
}

func main() {
	ctx := context.Background()
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		log.Fatal(err)
	}
	s := &server{kms: kms.NewFromConfig(cfg), sts: sts.NewFromConfig(cfg), keyID: os.Getenv("KEY_ID"), issuer: os.Getenv("ISSUER")}
	if s.jwks, err = s.publicJWKS(ctx); err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", s.discovery)
	mux.HandleFunc("GET /.well-known/jwks.json", func(w http.ResponseWriter, r *http.Request) { w.Write(s.jwks) })
	mux.HandleFunc("POST /credentials", s.credentials)
	serve(mux)
}

// credentials is what the agent-creds CLI calls, via CloudFront, to get role credentials.
func (s *server) credentials(w http.ResponseWriter, r *http.Request) {
	// Lambda sets this header (and strips any copy sent by the client). Only the
	// IAM-authenticated "api" endpoint is reachable, via CloudFront's OAC, so
	// requests that arrive here have passed CloudFront's mTLS check.
	if r.Header.Get("lambda-web-endpoint-name") != "api" {
		http.NotFound(w, r)
		return
	}

	// CloudFront has already checked the client certificate against our trust
	// store (mTLS "required" mode). It forwards the certificate to us so we
	// know which engineer and which Mac it was issued to at enrolment.
	certPEM, _ := url.PathUnescape(r.Header.Get("CloudFront-Viewer-Cert-Pem"))
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		http.Error(w, "missing client certificate", http.StatusUnauthorized)
		return
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}

	// The CLI reports what it observed about the process that asked for credentials.
	var req struct {
		RoleArn      string `json:"roleArn"`
		Agent        string `json:"agent,omitempty"`        // e.g. "claude-code"; empty when no agent was detected
		AgentSession string `json:"agentSession,omitempty"` // the agent's thread or session ID, if it exposes one
		// How the CLI knew: "env" (agent env vars), "process-path" (an ancestor's
		// executable) or "process-name" (an ancestor's name; the weakest).
		AgentEvidence string `json:"agentEvidence,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || !validClaim(req.Agent) || !validClaim(req.AgentSession) || !validClaim(req.AgentEvidence) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	// Every claim below except iss/aud/iat/exp/jti is mapped by the IAM OIDC
	// provider's TIP configuration (see deploy.sh) into the role session:
	//   sub            -> aws:OriginIdentity/Subject
	//   agent          -> aws:TransactionContext/IdentityProvider/agent  (and so on)
	// TIP leaves absent claims out of the session, so we only send agent and
	// agent_session when the CLI detected them, and policies test for their absence.
	now := time.Now()
	claims := map[string]any{
		"iss":           s.issuer,
		"aud":           "sts.amazonaws.com",
		"sub":           cert.Subject.CommonName,
		"iat":           now.Unix(),
		"exp":           now.Add(5 * time.Minute).Unix(),
		"jti":           uuid.Must(uuid.NewV7()).String(),
		"device_serial": cert.Subject.SerialNumber,
	}
	if req.Agent != "" {
		claims["agent"] = req.Agent
	}
	if req.AgentSession != "" {
		claims["agent_session"] = req.AgentSession
	}
	if req.AgentEvidence != "" {
		claims["agent_evidence"] = req.AgentEvidence
	}
	token, err := s.sign(r.Context(), claims)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	// e.g. "aidan" for the engineer, "aidan@claude-code" for their agent. This
	// is visible in the assumed-role ARN, which makes CloudTrail easy to skim.
	sessionName := cert.Subject.CommonName
	if req.Agent != "" {
		sessionName += "@" + req.Agent
	}
	out, err := s.sts.AssumeRoleWithWebIdentity(r.Context(), &sts.AssumeRoleWithWebIdentityInput{
		RoleArn:          &req.RoleArn,
		RoleSessionName:  &sessionName,
		WebIdentityToken: &token,
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	log.Printf("issued %s to %s (agent=%q session=%q evidence=%q device=%s)", req.RoleArn, cert.Subject.CommonName, req.Agent, req.AgentSession, req.AgentEvidence, cert.Subject.SerialNumber)

	// The exact shape the AWS CLI and SDKs expect from a credential_process.
	json.NewEncoder(w).Encode(map[string]any{
		"Version":         1,
		"AccessKeyId":     out.Credentials.AccessKeyId,
		"SecretAccessKey": out.Credentials.SecretAccessKey,
		"SessionToken":    out.Credentials.SessionToken,
		"Expiration":      out.Credentials.Expiration.Format(time.RFC3339),
	})
}

// validClaim reports whether STS will accept s as a TIP claim value (empty means "omit").
func validClaim(s string) bool {
	return s == "" || regexp.MustCompile(`^[A-Za-z0-9 _.:/=+@-]{1,128}$`).MatchString(s)
}

// sign produces an RS256 JWT, signed by KMS so the private key never leaves it.
func (s *server) sign(ctx context.Context, claims map[string]any) (string, error) {
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": s.keyID})
	payload, _ := json.Marshal(claims)
	signingInput := b64(header) + "." + b64(payload)
	digest := sha256.Sum256([]byte(signingInput))
	out, err := s.kms.Sign(ctx, &kms.SignInput{
		KeyId:            &s.keyID,
		Message:          digest[:],
		MessageType:      types.MessageTypeDigest,
		SigningAlgorithm: types.SigningAlgorithmSpecRsassaPkcs1V15Sha256,
	})
	if err != nil {
		return "", err
	}
	return signingInput + "." + b64(out.Signature), nil
}

func (s *server) discovery(w http.ResponseWriter, r *http.Request) {
	json.NewEncoder(w).Encode(map[string]any{
		"issuer":                                s.issuer,
		"jwks_uri":                              s.issuer + "/.well-known/jwks.json",
		"response_types_supported":              []string{"id_token"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
	})
}

// publicJWKS fetches the KMS key's public half and formats it as a JSON Web Key Set.
func (s *server) publicJWKS(ctx context.Context) ([]byte, error) {
	out, err := s.kms.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: &s.keyID})
	if err != nil {
		return nil, err
	}
	pub, err := x509.ParsePKIXPublicKey(out.PublicKey)
	if err != nil {
		return nil, err
	}
	k := pub.(*rsa.PublicKey)
	return json.Marshal(map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "alg": "RS256", "use": "sig", "kid": s.keyID,
		"n": b64(k.N.Bytes()), "e": b64(big.NewInt(int64(k.E)).Bytes()),
	}}})
}

// serve runs the HTTP server the way a Lambda Web Function expects. Lambda
// starts index.js, which execve()s this binary (see index.js), so we must tell
// the runtime API we're ready ourselves.
func serve(h http.Handler) {
	ln, err := net.Listen("tcp", os.Getenv("AWS_LAMBDA_HTTP_ENDPOINT"))
	if err != nil {
		log.Fatal(err)
	}
	if api := os.Getenv("AWS_LAMBDA_RUNTIME_API"); api != "" {
		resp, err := http.Post("http://"+api+"/2025-09-01/ready", "application/json", strings.NewReader("{}"))
		if err != nil {
			log.Fatal(err)
		}
		resp.Body.Close()
	}
	log.Fatal(http.Serve(ln, h))
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
