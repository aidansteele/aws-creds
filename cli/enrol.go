package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/ebitengine/purego/objc"
)

var (
	tlsKeyFile  = filepath.Join(home, "tls.key")
	tlsCertFile = filepath.Join(home, "tls.crt")
)

// The enrolment request, which plays the part of a CSR. admin/main.go, which
// checks it, has the same types and explains what each field proves.
type enrolmentRequest struct {
	Info        []byte `json:"info"` // JSON-encoded enrolmentInfo: the exact bytes that are signed and attested
	Signature   []byte `json:"signature"`
	KeyID       []byte `json:"keyId"`
	Attestation []byte `json:"attestation"`
}

type enrolmentInfo struct {
	User      string `json:"user"`
	Serial    string `json:"serial"`
	PublicKey []byte `json:"publicKey"` // SPKI DER of the Secure Enclave TLS key
}

func enrol(user string) {
	key := createEnclaveKey(tlsKeyFile)
	info := must(json.Marshal(enrolmentInfo{User: user, Serial: serialNumber(), PublicKey: must(x509.MarshalPKIXPublicKey(key.Public()))}))
	digest := sha256.Sum256(info)
	keyID, attestation := appAttest(info)
	check(json.NewEncoder(os.Stdout).Encode(enrolmentRequest{info, must(key.Sign(nil, digest[:], nil)), keyID, attestation}))
}

// appAttest asks Apple to attest that a genuine, signed copy of this app
// produced clientData. It returns the App Attest key ID and the attestation.
func appAttest(clientData []byte) ([]byte, []byte) {
	service := objc.ID(objc.GetClass("DCAppAttestService")).Send(sel("sharedService"))
	if !objc.Send[bool](service, sel("isSupported")) {
		panic(errors.New("App Attest is unavailable (is agent-creds.app signed, and registered with LaunchServices?)"))
	}
	keyID := await(func(done objc.Block) { service.Send(sel("generateKeyWithCompletionHandler:"), done) })
	hash := sha256.Sum256(clientData)
	attestation := await(func(done objc.Block) {
		service.Send(sel("attestKey:clientDataHash:completionHandler:"), keyID, nsData(hash[:]), done)
	})
	return must(base64.StdEncoding.DecodeString(goString(keyID))), goBytes(attestation)
}

func completeEnrolment(certPath string) {
	certPEM := must(os.ReadFile(certPath))
	block, _ := pem.Decode(certPEM)
	if block == nil {
		panic(errors.New("no certificate in " + certPath))
	}
	cert := must(x509.ParseCertificate(block.Bytes))
	if !loadEnclaveKey(tlsKeyFile).pub.Equal(cert.PublicKey) {
		panic(errors.New("that certificate is not for this Mac's enrolment key"))
	}
	writeFile(tlsCertFile, certPEM)
	fmt.Printf("enrolled as %s\n", cert.Subject)
}
