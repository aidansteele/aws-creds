package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Environment variables that AI coding agents set in the commands they run.
// Markers only say that an agent is present; session variables also say which
// agent conversation (thread, session) is responsible. The first match wins.
var knownAgents = []struct {
	name              string
	markers, sessions []string
}{
	{"amp", nil, []string{"AMP_CURRENT_THREAD_ID", "AMP_THREAD_ID", "AMP_SESSION_ID"}},
	{"claude-code", []string{"CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT"}, []string{"CLAUDE_CODE_SESSION_ID", "CLAUDE_CODE_REMOTE_SESSION_ID", "CLAUDE_CODE_BRIDGE_SESSION_ID"}},
	{"codex", []string{"CODEX_SANDBOX"}, []string{"CODEX_THREAD_ID"}},
	{"goose", nil, []string{"GOOSE_SESSION_ID"}},
}

// requestContext is what we tell the IdP about a credential request. Its JSON
// encoding is also the cache key and the AEAD associated data, so credentials
// minted for one agent session are never handed to another, nor to the
// engineer working directly.
type requestContext struct {
	Agent        string `json:"agent,omitempty"` // empty when no agent was detected
	AgentSession string `json:"agentSession,omitempty"`
	RoleArn      string `json:"roleArn"`
}

func detect(roleArn string) requestContext {
	c := requestContext{RoleArn: roleArn}
	for _, agent := range knownAgents {
		for _, name := range agent.sessions {
			if session := os.Getenv(name); session != "" {
				c.Agent, c.AgentSession = agent.name, session
				return c
			}
		}
		for _, name := range agent.markers {
			if os.Getenv(name) != "" {
				c.Agent = agent.name
				return c
			}
		}
	}
	return c
}

func credentialProcess(idp, roleArn string) {
	context := must(json.Marshal(detect(roleArn)))
	hash := sha256.Sum256(context)
	cacheFile := filepath.Join(home, "cache", hex.EncodeToString(hash[:]))
	cacheKeyFile := filepath.Join(home, "cache.key")
	var cacheKey *enclaveKey
	if _, err := os.Stat(cacheKeyFile); err == nil {
		cacheKey = loadEnclaveKey(cacheKeyFile)
	} else {
		cacheKey = createEnclaveKey(cacheKeyFile)
	}

	if sealed, err := os.ReadFile(cacheFile); err == nil {
		if credentials := cacheKey.open(sealed, context); credentials != nil && !expiringSoon(credentials) {
			must(os.Stdout.Write(credentials))
			return
		}
	}
	credentials := fetch(idp, context)
	writeFile(cacheFile, cacheKey.seal(context, credentials))
	must(os.Stdout.Write(credentials))
}

// fetch asks the IdP for credentials, authenticating with the enrolment
// certificate and the Secure Enclave key that it certifies.
func fetch(idp string, context []byte) []byte {
	certPEM, err := os.ReadFile(tlsCertFile)
	if err != nil {
		panic(fmt.Errorf("not enrolled: %w", err))
	}
	block, _ := pem.Decode(certPEM)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{block.Bytes}, PrivateKey: loadEnclaveKey(tlsKeyFile)}},
	}}}

	resp := must(client.Post(strings.TrimSuffix(idp, "/")+"/credentials", "application/json", bytes.NewReader(context)))
	defer resp.Body.Close()
	body := must(io.ReadAll(resp.Body))
	if resp.StatusCode != http.StatusOK {
		panic(fmt.Errorf("IdP said %s: %s", resp.Status, body))
	}
	return body
}

// expiringSoon reports whether credentials expire within five minutes.
func expiringSoon(credentials []byte) bool {
	var c struct{ Expiration time.Time }
	return json.Unmarshal(credentials, &c) != nil || time.Until(c.Expiration) < 5*time.Minute
}
