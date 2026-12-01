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
