package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/ebitengine/purego/objc"
)

const (
	errSecSuccess      int32 = 0
	errSecItemNotFound int32 = -25300

	kSecAccessControlPrivateKeyUsage uintptr = 1 << 30
)

// enclaveKey is a P-256 key in the Secure Enclave stored in the macOS Data
// Protection Keychain. Its private half never leaves the Secure Enclave, and
// macOS restricts keychain access to binaries signed with this app's
// application-identifier entitlement. It's a crypto.Signer, so crypto/tls can
// use it for the mTLS handshake directly.
type enclaveKey struct {
	ref objc.ID // SecKeyRef
	pub *ecdsa.PublicKey
}

func keychainQuery(tag string) objc.ID {
	return nsDictionary(
		secConst("kSecClass"), secConst("kSecClassKey"),
		secConst("kSecAttrKeyType"), secConst("kSecAttrKeyTypeECSECPrimeRandom"),
		secConst("kSecAttrKeyClass"), secConst("kSecAttrKeyClassPrivate"),
		secConst("kSecAttrTokenID"), secConst("kSecAttrTokenIDSecureEnclave"),
		secConst("kSecAttrApplicationTag"), nsData([]byte(tag)),
		secConst("kSecUseDataProtectionKeychain"), nsBool(true),
	)
}

func deleteEnclaveKey(tag string) {
	if status := secItemDelete(keychainQuery(tag)); status != errSecSuccess && status != errSecItemNotFound {
		panic(secStatusError(status))
	}
}

func createEnclaveKey(tag string) *enclaveKey {
	deleteEnclaveKey(tag)
	var e objc.ID
	access := secCall(secAccessControlCreateWithFlags(
		0,
		secConst("kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly"),
		kSecAccessControlPrivateKeyUsage,
		&e,
	), e)
	ref := secCall(secKeyCreateRandomKey(nsDictionary(
		secConst("kSecAttrKeyType"), secConst("kSecAttrKeyTypeECSECPrimeRandom"),
		secConst("kSecAttrKeySizeInBits"), nsNumber(256),
		secConst("kSecAttrTokenID"), secConst("kSecAttrTokenIDSecureEnclave"),
		secConst("kSecUseDataProtectionKeychain"), nsBool(true),
		secConst("kSecPrivateKeyAttrs"), nsDictionary(
			secConst("kSecAttrIsPermanent"), nsBool(true),
			secConst("kSecAttrApplicationTag"), nsData([]byte(tag)),
			secConst("kSecAttrAccessControl"), access,
		),
	), &e), e)
	return wrapKey(ref)
}

func findEnclaveKey(tag string) *enclaveKey {
	q := keychainQuery(tag)
	q.Send(sel("setObject:forKey:"), nsBool(true), secConst("kSecReturnRef"))
	var ref objc.ID
	switch status := secItemCopyMatching(q, &ref); status {
	case errSecSuccess:
		return wrapKey(ref)
	case errSecItemNotFound:
		return nil
	default:
		panic(secStatusError(status))
	}
}

func loadEnclaveKey(tag string) *enclaveKey {
	if k := findEnclaveKey(tag); k != nil {
		return k
	}
	panic(fmt.Errorf("key %q not found in keychain (run agent-creds enrol first)", tag))
}

func loadOrCreateEnclaveKey(tag string) *enclaveKey {
	if k := findEnclaveKey(tag); k != nil {
		return k
	}
	return createEnclaveKey(tag)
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
