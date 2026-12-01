// Command admin is what an administrator uses to enrol engineers' Macs.
//
//	admin init                         create the CA that CloudFront's mTLS trust store trusts
//	admin approve request.json         check an enrolment request and print a client certificate
//
// The CA's private key is an ECC P-256 KMS key, so it never leaves KMS. ./ca
// holds only public things: the CA certificate and the key's ARN.
package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		log.Fatal("usage: admin init | admin approve [-app-id ID] request.json")
	}
	switch os.Args[1] {
	case "init":
		initCA()
	case "approve":
		approve(os.Args[2:])
	default:
		log.Fatalf("unknown command %q", os.Args[1])
	}
}

func initCA() {
	ctx := context.Background()
	cfg, err := config.LoadDefaultConfig(ctx)
	check(err)
	out, err := kms.NewFromConfig(cfg).CreateKey(ctx, &kms.CreateKeyInput{
		Description: aws.String("agent-creds enrolment CA"),
		KeySpec:     types.KeySpecEccNistP256,
		KeyUsage:    types.KeyUsageTypeSignVerify,
	})
	check(err)
	keyArn := *out.KeyMetadata.Arn
	key := kmsSigner(keyArn)
	tmpl := &x509.Certificate{
		SerialNumber:          randomSerial(),
		Subject:               pkix.Name{CommonName: "agent-creds enrolment CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(5, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	check(err)
	check(os.MkdirAll("ca", 0o700))
	check(os.WriteFile("ca/ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644))
	check(os.WriteFile("ca/kms-key-arn", []byte(keyArn), 0o644))
	fmt.Printf("wrote ca/ca.pem, signed by %s\n", keyArn)
}

// An enrolment request, as printed by `agent-creds enrol`. It plays the role
// of a CSR: Info names the engineer, their Mac and their Secure Enclave public
// key; Signature proves the Mac holds that key; and Attestation is Apple's
// statement that a genuine copy of the agent-creds app produced Info.
type request struct {
	Info        []byte `json:"info"`        // JSON-encoded requestInfo, signed as-is
	Signature   []byte `json:"signature"`   // ECDSA P-256 SHA-256 over Info, by the Secure Enclave key
	KeyID       []byte `json:"keyId"`       // App Attest key ID
	Attestation []byte `json:"attestation"` // App Attest attestation object; its client data is Info
}

type requestInfo struct {
	User      string `json:"user"`      // becomes the certificate's CN and so the OIDC "sub"
	Serial    string `json:"serial"`    // the Mac's hardware serial number
	PublicKey []byte `json:"publicKey"` // SPKI DER of the Secure Enclave key used for mTLS
}

func approve(args []string) {
	fs := flag.NewFlagSet("approve", flag.ExitOnError)
	appID := fs.String("app-id", "CZ9S427J86.com.awscyy.agentcreds", "team ID and bundle ID of the agent-creds app")
	fs.Parse(args)

	var req request
	var info requestInfo
	body, err := os.ReadFile(fs.Arg(0))
	check(err)
	check(json.Unmarshal(body, &req))
	check(json.Unmarshal(req.Info, &info))
	pub, err := x509.ParsePKIXPublicKey(info.PublicKey)
	check(err)

	// Proof of possession, as with a CSR.
	digest := sha256.Sum256(req.Info)
	if !ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), digest[:], req.Signature) {
		log.Fatal("signature does not match the public key")
	}

	check(verifyAttestation(req.Attestation, req.KeyID, req.Info, *appID))
	log.Printf("App Attest: request came from a genuine %s", *appID)

	log.Printf("issuing certificate for user %q on Mac %q", info.User, info.Serial)
	caCert, caKey := loadCA()
	tmpl := &x509.Certificate{
		SerialNumber: randomSerial(),
		Subject:      pkix.Name{CommonName: info.User, SerialNumber: info.Serial},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().AddDate(0, 0, 30),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, pub, caKey)
	check(err)
	pem.Encode(os.Stdout, &pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func loadCA() (*x509.Certificate, crypto.Signer) {
	certPEM, err := os.ReadFile("ca/ca.pem")
	check(err)
	keyArn, err := os.ReadFile("ca/kms-key-arn")
	check(err)
	block, _ := pem.Decode(certPEM)
	cert, err := x509.ParseCertificate(block.Bytes)
	check(err)
	return cert, kmsSigner(strings.TrimSpace(string(keyArn)))
}

// kmsKey is a crypto.Signer whose private key stays in KMS, so x509 can sign
// certificates with it.
type kmsKey struct {
	client *kms.Client
	arn    string
	public crypto.PublicKey
}

func kmsSigner(keyArn string) *kmsKey {
	ctx := context.Background()
	parsed, err := arn.Parse(keyArn)
	check(err)
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(parsed.Region))
	check(err)
	k := &kmsKey{client: kms.NewFromConfig(cfg), arn: keyArn}
	out, err := k.client.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: &keyArn})
	check(err)
	k.public, err = x509.ParsePKIXPublicKey(out.PublicKey)
	check(err)
	return k
}

func (k *kmsKey) Public() crypto.PublicKey { return k.public }

// Sign returns an ASN.1 DER ECDSA signature of a SHA-256 digest, which is
// what KMS returns.
func (k *kmsKey) Sign(_ io.Reader, digest []byte, _ crypto.SignerOpts) ([]byte, error) {
	out, err := k.client.Sign(context.Background(), &kms.SignInput{
		KeyId:            &k.arn,
		Message:          digest,
		MessageType:      types.MessageTypeDigest,
		SigningAlgorithm: types.SigningAlgorithmSpecEcdsaSha256,
	})
	if err != nil {
		return nil, err
	}
	return out.Signature, nil
}

func randomSerial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	return n
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
