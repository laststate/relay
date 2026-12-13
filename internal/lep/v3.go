// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Last State contributors

package lep

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
)

const v3SignatureContext = "laststate/lep/v3"

const (
	V3NonceSize          = 24
	V3KeyIDSize          = 4
	V3X25519PublicSize   = 32
	V3X25519PrivateSize  = 32
	V3KEMCiphertextSize  = mlkem.CiphertextSize768
	V3KEMPublicSize      = mlkem.EncapsulationKeySize768
	V3KEMSeedSize        = mlkem.SeedSize
	V3EdSignatureSize    = ed25519.SignatureSize
	V3MLDSASignatureSize = mldsa.MLDSA65SignatureSize

	V3MetaPrefixSize = V3NonceSize + V3KeyIDSize + V3X25519PublicSize + V3KEMCiphertextSize
	V3MetaSize       = V3MetaPrefixSize + V3EdSignatureSize + V3MLDSASignatureSize
)

var (
	hybridKEMInfo   = []byte("laststate/latch/hybrid/v3/kem")
	hybridEdInfo    = []byte("laststate/latch/hybrid/v3/ed25519")
	hybridMLDSAInfo = []byte("laststate/latch/hybrid/v3/mldsa65")
)

// V3Keys holds the material for one provisioning profile. Sealing uses the
// recipient public halves and the sender signing keys; opening uses the
// recipient private halves and the sender verification keys.
type V3Keys struct {
	KeyID        uint32
	X25519Public [V3X25519PublicSize]byte
	X25519Secret *ecdh.PrivateKey
	KEMDecapsule *mlkem.DecapsulationKey768
	KEMEncapsule *mlkem.EncapsulationKey768
	EdPublic     ed25519.PublicKey
	EdPrivate    ed25519.PrivateKey
	MLDSAPublic  *mldsa.PublicKey
	MLDSAPrivate *mldsa.PrivateKey
}

// NewV3Keys generates a full profile.
func NewV3Keys() (*V3Keys, error) {
	xSecret, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	kem, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	mlPriv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, err
	}
	return assembleV3Keys(xSecret, kem, edPub, edPriv, mlPriv), nil
}

// V3KeysFromSeeds builds a reproducible profile for test vectors. The seeds
// are public test constants and are not suitable for production provisioning.
func V3KeysFromSeeds(xSecret, kemSeed, edSeed, mldsaSeed []byte) (*V3Keys, error) {
	if len(xSecret) != V3X25519PrivateSize {
		return nil, fmt.Errorf("x25519 seed must be %d bytes", V3X25519PrivateSize)
	}
	if len(kemSeed) != V3KEMSeedSize {
		return nil, fmt.Errorf("kem seed must be %d bytes", V3KEMSeedSize)
	}
	if len(edSeed) != ed25519.SeedSize {
		return nil, fmt.Errorf("ed25519 seed must be %d bytes", ed25519.SeedSize)
	}
	if len(mldsaSeed) != mldsa.PrivateKeySize {
		return nil, fmt.Errorf("mldsa seed must be %d bytes", mldsa.PrivateKeySize)
	}

	xSecretKey, err := ecdh.X25519().NewPrivateKey(xSecret)
	if err != nil {
		return nil, err
	}
	kem, err := mlkem.NewDecapsulationKey768(kemSeed)
	if err != nil {
		return nil, err
	}
	edPriv := ed25519.NewKeyFromSeed(edSeed)
	mlPriv, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), mldsaSeed)
	if err != nil {
		return nil, err
	}
	return assembleV3Keys(xSecretKey, kem, edPriv.Public().(ed25519.PublicKey), edPriv, mlPriv), nil
}

func assembleV3Keys(xSecret *ecdh.PrivateKey, kem *mlkem.DecapsulationKey768, edPub ed25519.PublicKey, edPriv ed25519.PrivateKey, mlPriv *mldsa.PrivateKey) *V3Keys {
	encapsulation, err := mlkem.NewEncapsulationKey768(kem.EncapsulationKey().Bytes())
	if err != nil {
		panic(err)
	}
	var xPub [V3X25519PublicSize]byte
	copy(xPub[:], xSecret.PublicKey().Bytes())
	return &V3Keys{
		X25519Public: xPub,
		X25519Secret: xSecret,
		KEMDecapsule: kem,
		KEMEncapsule: encapsulation,
		EdPublic:     edPub,
		EdPrivate:    edPriv,
		MLDSAPublic:  mlPriv.PublicKey(),
		MLDSAPrivate: mlPriv,
	}
}

// SealV3 seals a plain v3 envelope with the hybrid suite. A nil nonce draws a
// fresh one; callers reproducing a vector pass a fixed 24-byte nonce.
func SealV3(plain []byte, keys *V3Keys, nonce []byte) ([]byte, error) {
	env, err := Validate(plain)
	if err != nil {
		return nil, err
	}
	if env.Version != Version3 || env.Flags != 0 {
		return nil, errors.New("seal input must be a plain v3 envelope")
	}
	if keys == nil || keys.X25519Secret == nil || keys.KEMEncapsule == nil || keys.EdPrivate == nil || keys.MLDSAPrivate == nil {
		return nil, errors.New("incomplete v3 seal profile")
	}
	if nonce == nil {
		nonce = make([]byte, V3NonceSize)
		if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
			return nil, err
		}
	}
	if len(nonce) != V3NonceSize {
		return nil, fmt.Errorf("nonce must be %d bytes", V3NonceSize)
	}

	recipientX, err := ecdh.X25519().NewPublicKey(keys.X25519Public[:])
	if err != nil {
		return nil, err
	}
	ephemeral, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	xShared, err := ephemeral.ECDH(recipientX)
	if err != nil {
		return nil, err
	}
	kemShared, kemCiphertext := keys.KEMEncapsule.Encapsulate()

	header := make([]byte, HeaderSize)
	copy(header[:20], plain[:20])
	header[4] = Version3
	header[7] = FlagAuthenticated | FlagEncrypted | FlagAEAD | FlagHybrid
	binary.LittleEndian.PutUint32(header[16:20], uint32(env.PayloadLength))
	binary.LittleEndian.PutUint32(header[20:24], crc32.ChecksumIEEE(header[:20]))

	prefix := make([]byte, V3MetaPrefixSize)
	copy(prefix[:V3NonceSize], nonce)
	binary.LittleEndian.PutUint32(prefix[V3NonceSize:V3NonceSize+V3KeyIDSize], keys.KeyID)
	copy(prefix[V3NonceSize+V3KeyIDSize:], ephemeral.PublicKey().Bytes())
	copy(prefix[V3NonceSize+V3KeyIDSize+V3X25519PublicSize:], kemCiphertext)

	salt := make([]byte, 0, 20+V3NonceSize+V3KeyIDSize)
	salt = append(salt, header[:20]...)
	salt = append(salt, prefix[:V3NonceSize+V3KeyIDSize]...)
	ikm := make([]byte, 0, len(xShared)+len(kemShared))
	ikm = append(ikm, xShared...)
	ikm = append(ikm, kemShared...)
	derived, err := hkdfSHA256(salt, ikm, hybridKEMInfo, chacha20poly1305.KeySize)
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(derived)
	if err != nil {
		return nil, err
	}
	payload := plain[HeaderSize : HeaderSize+int(env.PayloadLength)]
	aad := make([]byte, 0, HeaderSize+V3MetaPrefixSize)
	aad = append(aad, header...)
	aad = append(aad, prefix...)
	sealed := aead.Seal(nil, nonce, payload, aad)
	ciphertext, tag := sealed[:len(sealed)-AEADTagSize], sealed[len(sealed)-AEADTagSize:]

	signed := make([]byte, 0, len(aad)+len(ciphertext))
	signed = append(signed, aad...)
	signed = append(signed, ciphertext...)
	edSig := ed25519.Sign(keys.EdPrivate, signWithLabel(hybridEdInfo, signed))
	mlSig, err := keys.MLDSAPrivate.SignDeterministic(signWithLabel(hybridMLDSAInfo, signed), &mldsa.Options{Context: v3SignatureContext})
	if err != nil {
		return nil, err
	}

	meta := make([]byte, V3MetaSize)
	copy(meta, prefix)
	copy(meta[V3MetaPrefixSize:], edSig)
	copy(meta[V3MetaPrefixSize+V3EdSignatureSize:], mlSig)

	out := make([]byte, HeaderSize+V3MetaSize+len(ciphertext)+4+AEADTagSize)
	copy(out, header)
	copy(out[HeaderSize:], meta)
	copy(out[HeaderSize+V3MetaSize:], ciphertext)
	crcRegion := out[HeaderSize : HeaderSize+V3MetaSize+len(ciphertext)]
	binary.LittleEndian.PutUint32(out[HeaderSize+V3MetaSize+len(ciphertext):], crc32.ChecksumIEEE(crcRegion))
	copy(out[len(out)-AEADTagSize:], tag)
	return out, nil
}

// OpenV3 verifies both signatures, decapsulates, then decrypts.
func OpenV3(raw []byte, keys *V3Keys) ([]byte, error) {
	env, err := Validate(raw)
	if err != nil {
		return nil, err
	}
	if env.Version != Version3 || env.Flags != (FlagAuthenticated|FlagEncrypted|FlagAEAD|FlagHybrid) {
		return nil, &ValidationError{Kind: ErrorCorrupt, Field: "flags", Reason: "not a hybrid v3 envelope"}
	}
	if keys == nil || keys.X25519Secret == nil || keys.KEMDecapsule == nil || keys.EdPublic == nil || keys.MLDSAPublic == nil {
		return nil, errors.New("incomplete v3 open profile")
	}
	if len(keys.EdPublic) != ed25519.PublicKeySize {
		return nil, errors.New("invalid ed25519 public key")
	}
	ctLen := int(env.PayloadLength)
	metaStart := HeaderSize
	ctStart := HeaderSize + V3MetaSize
	if ctStart+ctLen+4+AEADTagSize != len(raw) {
		return nil, &ValidationError{Kind: ErrorCorrupt, Field: "aead", Reason: "length mismatch"}
	}

	header := raw[:HeaderSize]
	prefix := raw[metaStart : metaStart+V3MetaPrefixSize]
	edSig := raw[metaStart+V3MetaPrefixSize : metaStart+V3MetaPrefixSize+V3EdSignatureSize]
	mlSig := raw[metaStart+V3MetaPrefixSize+V3EdSignatureSize : ctStart]
	ciphertext := raw[ctStart : ctStart+ctLen]
	tag := raw[len(raw)-AEADTagSize:]

	signed := make([]byte, 0, len(header)+len(prefix)+len(ciphertext))
	signed = append(signed, header...)
	signed = append(signed, prefix...)
	signed = append(signed, ciphertext...)
	if !ed25519.Verify(keys.EdPublic, signWithLabel(hybridEdInfo, signed), edSig) {
		return nil, &ValidationError{Kind: ErrorCorrupt, Field: "ed25519", Reason: "signature verification failed"}
	}
	if err := mldsa.Verify(keys.MLDSAPublic, signWithLabel(hybridMLDSAInfo, signed), mlSig, &mldsa.Options{Context: v3SignatureContext}); err != nil {
		return nil, &ValidationError{Kind: ErrorCorrupt, Field: "mldsa65", Reason: "signature verification failed"}
	}

	ephemeral, err := ecdh.X25519().NewPublicKey(prefix[V3NonceSize+V3KeyIDSize : V3NonceSize+V3KeyIDSize+V3X25519PublicSize])
	if err != nil {
		return nil, err
	}
	xShared, err := keys.X25519Secret.ECDH(ephemeral)
	if err != nil {
		return nil, err
	}
	kemShared, err := keys.KEMDecapsule.Decapsulate(prefix[V3MetaPrefixSize-V3KEMCiphertextSize:])
	if err != nil {
		return nil, err
	}

	salt := make([]byte, 0, 20+V3NonceSize+V3KeyIDSize)
	salt = append(salt, header[:20]...)
	salt = append(salt, prefix[:V3NonceSize+V3KeyIDSize]...)
	ikm := make([]byte, 0, len(xShared)+len(kemShared))
	ikm = append(ikm, xShared...)
	ikm = append(ikm, kemShared...)
	derived, err := hkdfSHA256(salt, ikm, hybridKEMInfo, chacha20poly1305.KeySize)
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(derived)
	if err != nil {
		return nil, err
	}
	aad := make([]byte, 0, len(header)+len(prefix))
	aad = append(aad, header...)
	aad = append(aad, prefix...)
	sealed := append(append([]byte(nil), ciphertext...), tag...)
	payload, err := aead.Open(nil, prefix[:V3NonceSize], sealed, aad)
	if err != nil {
		return nil, &ValidationError{Kind: ErrorCorrupt, Field: "aead", Reason: "authentication failed"}
	}
	return rebuildPlain(raw, payload)
}

func signWithLabel(label, message []byte) []byte {
	out := make([]byte, 0, len(label)+1+len(message))
	out = append(out, label...)
	out = append(out, 0)
	out = append(out, message...)
	return out
}

// Policy controls which wire versions a receiver accepts.
type Policy struct {
	MinVersion uint8
}

// StrictV3 rejects v1 and v2 so a gateway cannot downgrade a v3 session.
var StrictV3 = Policy{MinVersion: Version3}

// Negotiate checks a peer's wire version against the local policy.
func Negotiate(peer uint8, policy Policy) error {
	if peer == 0 || peer > Version3 {
		return &ValidationError{Kind: ErrorUnsupported, Field: "version", Reason: fmt.Sprintf("unsupported LEP version %d", peer)}
	}
	if peer < policy.MinVersion {
		return &ValidationError{Kind: ErrorUnsupported, Field: "version", Reason: fmt.Sprintf("version %d below policy minimum %d", peer, policy.MinVersion)}
	}
	return nil
}

// OpenWithPolicy validates, negotiates, then opens with the matching codec.
// Legacy keys are only consulted for v1/v2.
func OpenWithPolicy(raw []byte, legacy Keyring, v3 *V3Keys, policy Policy) ([]byte, error) {
	env, err := Validate(raw)
	if err != nil {
		return nil, err
	}
	if err := Negotiate(env.Version, policy); err != nil {
		return nil, err
	}
	if env.Version == Version3 {
		return OpenV3(raw, v3)
	}
	return Open(raw, legacy)
}
