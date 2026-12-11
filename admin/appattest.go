package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"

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

	// 2-4. The leaf certificate commits to our client data via a nonce. On
	// macOS it also names the key's access policy (aclBlob), which Apple says
	// to trust only when it is this exact value: SIP and full security on.
	clientDataHash := sha256.Sum256(clientData)
	nonce := sha256.Sum256(append(bytes.Clone(att.AuthData), clientDataHash[:]...))
	var found, secure bool
	for _, ext := range leaf.Extensions {
		var v struct {
			Nonce []byte `asn1:"tag:1,explicit,optional"`
			ACL   []byte `asn1:"tag:3,explicit,optional"`
		}
		switch {
		case ext.Id.Equal(asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 2}):
			_, err := asn1.Unmarshal(ext.Value, &v)
			found = err == nil && bytes.Equal(v.Nonce, nonce[:])
		case ext.Id.Equal(asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 6}):
			_, err := asn1.Unmarshal(ext.Value, &v)
			secure = err == nil && base64.StdEncoding.EncodeToString(v.ACL) == "MEAMAjExMDowCQwCb2uhAwEB/zAJDAJvYaEDAQH/MAsMBG9kZWyhAwEB/zAVDARvc2duoAYMBHJzZWMwBaYDAgEB"
		}
	}
	if !found {
		return errors.New("attestation nonce does not match the request")
	}
	if !secure {
		return errors.New("attested key's access policy is not SIP and full security mode")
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

	// 10. The app was signed by a developer identity, not ad hoc. App Attest
	// attests any app registered with LaunchServices, so an ad hoc signed copy
	// with our signing identifier gets a valid attestation for our app ID. The
	// launch validation category tells them apart: 3 is development signed,
	// 4 App Store, 6 Developer ID. It's in the extensions map after the public
	// key, as 4 little-endian bytes. Don't rely on the extensions flag: Apple's
	// own sample leaves it clear. macOS omits the extensions for apps built
	// with an SDK older than macOS 27's, which is why cli/build.sh sets -macsdk.
	var ext struct {
		Category []byte `cbor:"apple_validation_category_01"`
	}
	dec := cbor.NewDecoder(bytes.NewReader(auth[55+credLen:]))
	if dec.Decode(new(cbor.RawMessage)) != nil || dec.Decode(&ext) != nil || len(ext.Category) != 4 {
		return errors.New("attestation has no validation category (needs macOS 27, and an app built by cli/build.sh)")
	}
	if c := binary.LittleEndian.Uint32(ext.Category); c != 3 && c != 4 && c != 6 {
		return fmt.Errorf("attested app is not signed by a developer identity (validation category %d)", c)
	}
	return nil
}
