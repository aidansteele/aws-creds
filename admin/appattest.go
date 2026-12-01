package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/asn1"
	"errors"

	"github.com/fxamacker/cbor/v2"
)

//go:embed apple-app-attest-root.pem
var appleRootPEM []byte

// verifyAttestation follows Apple's steps for checking an App Attest
// attestation: https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server
// A pass means Apple vouches that clientData was produced by the app appID on
// genuine Apple hardware, using the key identified by keyID.
func verifyAttestation(attestation, keyID, clientData []byte, appID string) error {
	var att struct {
		Fmt     string `cbor:"fmt"`
		AttStmt struct {
			X5c [][]byte `cbor:"x5c"`
		} `cbor:"attStmt"`
		AuthData []byte `cbor:"authData"`
	}
	if cbor.Unmarshal(attestation, &att) != nil || att.Fmt != "apple-appattest" || len(att.AttStmt.X5c) < 2 || len(att.AuthData) < 55 {
		return errors.New("not an App Attest attestation")
	}

	// 1. The certificate chain leads to Apple's App Attestation root CA.
	var certs []*x509.Certificate
	intermediates := x509.NewCertPool()
	for _, der := range att.AttStmt.X5c {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return err
		}
		certs = append(certs, c)
		intermediates.AddCert(c)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(appleRootPEM)
	leaf := certs[0]
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return err
	}

	// 2-4. The leaf certificate commits to our client data via a nonce.
	clientDataHash := sha256.Sum256(clientData)
	nonce := sha256.Sum256(append(bytes.Clone(att.AuthData), clientDataHash[:]...))
	var found bool
	for _, ext := range leaf.Extensions {
		var v struct {
			Nonce []byte `asn1:"tag:1,explicit"`
		}
		if ext.Id.Equal(asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 2}) {
			_, err := asn1.Unmarshal(ext.Value, &v)
			found = err == nil && bytes.Equal(v.Nonce, nonce[:])
		}
	}
	if !found {
		return errors.New("attestation nonce does not match the request")
	}

	// 5. The key ID is the hash of the attested public key.
	pub, err := leaf.PublicKey.(*ecdsa.PublicKey).Bytes()
	if err != nil {
		return err
	}
	if h := sha256.Sum256(pub); !bytes.Equal(h[:], keyID) {
		return errors.New("key ID does not match the attested key")
	}

	// 6-9. The authenticator data names our app, is the key's first use, comes
	// from App Attest (development or production), and names the same key.
	auth := att.AuthData
	rpID := sha256.Sum256([]byte(appID))
	credLen := int(auth[53])<<8 | int(auth[54])
	switch {
	case !bytes.Equal(auth[:32], rpID[:]):
		return errors.New("attestation is for a different app")
	case !bytes.Equal(auth[33:37], []byte{0, 0, 0, 0}):
		return errors.New("attestation counter is not zero")
	case string(auth[37:53]) != "appattestdevelop" && string(auth[37:53]) != "appattest\x00\x00\x00\x00\x00\x00\x00":
		return errors.New("attestation is not from App Attest")
	case len(auth) < 55+credLen || !bytes.Equal(auth[55:55+credLen], keyID):
		return errors.New("attestation credential ID does not match the key ID")
	}
	return nil
}
