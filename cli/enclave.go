package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/ebitengine/purego/objc"
)

// enclaveKey is a P-256 key in the Secure Enclave. Its private half never
// leaves the Secure Enclave: the file on disk holds an opaque handle that only
// this Mac's Secure Enclave can use. It's a crypto.Signer, so crypto/tls can
// use it for the mTLS handshake directly.
type enclaveKey struct {
	ref objc.ID // SecKeyRef
	pub *ecdsa.PublicKey
}

func createEnclaveKey(path string) *enclaveKey {
	var e objc.ID
	ref := secCall(secKeyCreateRandomKey(nsDictionary(
		secConst("kSecAttrKeyType"), secConst("kSecAttrKeyTypeECSECPrimeRandom"),
		secConst("kSecAttrKeySizeInBits"), nsNumber(256),
		secConst("kSecAttrTokenID"), secConst("kSecAttrTokenIDSecureEnclave"),
		// Not in the keychain: we keep the handle ourselves.
		secConst("kSecPrivateKeyAttrs"), nsDictionary(secConst("kSecAttrIsPermanent"), objc.ID(objc.GetClass("NSNumber")).Send(sel("numberWithBool:"), false)),
	), &e), e)
	writeFile(path, goBytes(secKeyCopyAttributes(ref).Send(sel("objectForKey:"), nsString("toid"))))
	return wrapKey(ref)
}

func loadEnclaveKey(path string) *enclaveKey {
	var e objc.ID
	ref := secCall(secKeyCreateWithData(nsData(nil), nsDictionary(
		secConst("kSecAttrKeyType"), secConst("kSecAttrKeyTypeECSECPrimeRandom"),
		secConst("kSecAttrKeyClass"), secConst("kSecAttrKeyClassPrivate"),
		secConst("kSecAttrTokenID"), secConst("kSecAttrTokenIDSecureEnclave"),
		nsString("toid"), nsData(must(os.ReadFile(path))),
	), &e), e)
	return wrapKey(ref)
}

func wrapKey(ref objc.ID) *enclaveKey {
	var e objc.ID
	raw := secCall(secKeyCopyExternalRepresentation(secKeyCopyPublicKey(ref), &e), e)
	return &enclaveKey{ref, must(ecdsa.ParseUncompressedPublicKey(elliptic.P256(), goBytes(raw)))}
}

func (k *enclaveKey) Public() crypto.PublicKey { return k.pub }

// Sign returns an ASN.1 DER ECDSA signature of digest, as crypto.Signer requires.
func (k *enclaveKey) Sign(_ io.Reader, digest []byte, _ crypto.SignerOpts) ([]byte, error) {
	var e objc.ID
	sig := secKeyCreateSignature(k.ref, secConst("kSecKeyAlgorithmECDSASignatureDigestX962"), nsData(digest), &e)
	if sig == 0 {
		return nil, nsError(e) // not a panic: crypto/tls calls this on another goroutine
	}
	return goBytes(sig), nil
}

// Apple's ECIES: an ephemeral ECDH key agreement with our key, then AES-GCM.
var ecies = secConst("kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM")

// seal encrypts context followed by plaintext so that only this Secure
// Enclave key can decrypt it.
func (k *enclaveKey) seal(context, plaintext []byte) []byte {
	var e objc.ID
	return goBytes(secCall(secKeyCreateEncryptedData(secKeyCopyPublicKey(k.ref), ecies, nsData(append(slices.Clone(context), plaintext...)), &e), e))
}

// open decrypts sealed and returns the plaintext, or nil if it doesn't decrypt
// or was sealed for a different context. AES-GCM authenticates the context
// along with the plaintext, which binds them as AEAD associated data would.
// (context is a complete JSON object, so one can't be a prefix of another.)
func (k *enclaveKey) open(sealed, context []byte) []byte {
	decrypted := secKeyCreateDecryptedData(k.ref, ecies, nsData(sealed), nil)
	if decrypted == 0 {
		return nil
	}
	plaintext, ok := bytes.CutPrefix(goBytes(decrypted), context)
	if !ok {
		return nil
	}
	return plaintext
}

func writeFile(path string, data []byte) {
	check(os.MkdirAll(filepath.Dir(path), 0o700))
	check(os.WriteFile(path, data, 0o600))
}
