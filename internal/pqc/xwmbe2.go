package pqc

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const (
	// Magic identifies the hybrid post-quantum backup envelope format.
	Magic = "XWMBE2"
	// Version is the XWMBE2 wire format version.
	Version = 2
	// KEMAlgorithm identifies the ML-KEM-1024 + X25519 hybrid KEM.
	KEMAlgorithm = "ml-kem-1024+x25519"
	// KDFAlgorithm identifies HKDF-SHA-512.
	KDFAlgorithm = "hkdf-sha-512"
	// AEADAlgorithm identifies chunked AES-256-GCM.
	AEADAlgorithm = "aes-256-gcm"
	// SigAlgorithm identifies the ML-DSA-65 + Ed25519 hybrid signature.
	SigAlgorithm = "ml-dsa-65+ed25519"
	// DefaultChunkSizeBytes is the default 4 MiB chunk size.
	DefaultChunkSizeBytes = 4 * 1024 * 1024
	// RecoveryKDFAlgorithm identifies PBKDF2-SHA-512 for optional recovery slot.
	RecoveryKDFAlgorithm = "pbkdf2-sha-512"
	// DefaultRecoveryIterations is the OWASP-aligned PBKDF2-SHA-512 iteration count.
	DefaultRecoveryIterations = 210000

	dekSizeBytes     = 32
	saltSizeBytes    = 32
	gcmIVSizeBytes   = 12
	gcmTagSizeBytes  = 16
	mlkemSeedSize    = 64
	mlkemPubSize     = 1568
	mlkemCTSize      = 1568
	x25519KeySize    = 32
	mldsa65SeedSize  = mldsa65.SeedSize
	mldsa65PubSize   = mldsa65.PublicKeySize
	mldsa65SigSize   = mldsa65.SignatureSize
	ed25519SeedSize  = ed25519.SeedSize
	ed25519PubSize   = ed25519.PublicKeySize
	ed25519SigSize   = ed25519.SignatureSize
	sha512DigestSize = sha512.Size
)

var (
	errInvalidEnvelope = errors.New("invalid XWMBE2 envelope")
	errSignatureFailed = errors.New("XWMBE2 hybrid signature verification failed")
	errIntegrityFailed = errors.New("XWMBE2 integrity check failed")
	errDecryptFailed   = errors.New("XWMBE2 decryption failed")
	errContextMismatch = errors.New("XWMBE2 tenant/account/archive context mismatch")
)

// PublicKeyBundle holds raw public key bytes (safe to store in metadata / Vault).
//
// Encoding (interoperable with Node 24 OpenSSL 3.5):
//   - MLKEM1024Pub: 1568-byte FIPS 203 encapsulation key (raw)
//   - X25519Pub:    32-byte RFC 7748 public key (raw)
//   - MLDSA65Pub:   1952-byte FIPS 204 public key (raw)
//   - Ed25519Pub:   32-byte RFC 8032 public key (raw)
type PublicKeyBundle struct {
	MLKEM1024Pub []byte
	X25519Pub    []byte
	MLDSA65Pub   []byte
	Ed25519Pub   []byte
}

// PrivateKeyBundle holds raw private seeds/keys strictly in memory (NEVER persist plaintext).
//
// Encoding (interoperable with Node 24 OpenSSL 3.5 seed-only PKCS8):
//   - MLKEM1024Seed: 64-byte FIPS 203 decapsulation seed
//   - X25519Priv:    32-byte RFC 7748 scalar
//   - MLDSA65Seed:   32-byte FIPS 204 signing seed
//   - Ed25519Seed:   32-byte RFC 8032 signing seed
type PrivateKeyBundle struct {
	MLKEM1024Seed []byte
	X25519Priv    []byte
	MLDSA65Seed   []byte
	Ed25519Seed   []byte
}

// KeyPair bundles public + private keys for tests and in-memory operations.
type KeyPair struct {
	Public  PublicKeyBundle
	Private PrivateKeyBundle
}

// GenerateKeyPair creates a fresh hybrid ML-KEM-1024 + X25519 + ML-DSA-65 + Ed25519 key pair.
func GenerateKeyPair() (*KeyPair, error) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, fmt.Errorf("generate ML-KEM-1024 key: %w", err)
	}
	mlkemSeed := dk.Bytes()
	mlkemPub := dk.EncapsulationKey().Bytes()

	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate X25519 key: %w", err)
	}

	var mldsaSeed [mldsa65SeedSize]byte
	if _, err := io.ReadFull(rand.Reader, mldsaSeed[:]); err != nil {
		return nil, fmt.Errorf("generate ML-DSA-65 seed: %w", err)
	}
	mldsaPub, _ := mldsa65.NewKeyFromSeed(&mldsaSeed)
	mldsaPubBytes, err := mldsaPub.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("marshal ML-DSA-65 public key: %w", err)
	}

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate Ed25519 key: %w", err)
	}

	return &KeyPair{
		Public: PublicKeyBundle{
			MLKEM1024Pub: mlkemPub,
			X25519Pub:    xPriv.PublicKey().Bytes(),
			MLDSA65Pub:   mldsaPubBytes,
			Ed25519Pub:   append([]byte(nil), edPub...),
		},
		Private: PrivateKeyBundle{
			MLKEM1024Seed: mlkemSeed,
			X25519Priv:    xPriv.Bytes(),
			MLDSA65Seed:   append([]byte(nil), mldsaSeed[:]...),
			Ed25519Seed:   append([]byte(nil), edPriv.Seed()...),
		},
	}, nil
}

// EnvelopeChunk holds a single encrypted AES-256-GCM chunk.
type EnvelopeChunk struct {
	Index            int    `json:"index"`
	IsFinal          bool   `json:"isFinal"`
	IVBase64         string `json:"ivBase64"`
	AuthTagBase64    string `json:"authTagBase64"`
	CiphertextBase64 string `json:"ciphertextBase64"`
	CiphertextSHA512 string `json:"ciphertextSha512"`
}

// RecoverySlot holds an optional passphrase-wrapped copy of the DEK.
// It NEVER embeds the recovery passphrase or private keys.
type RecoverySlot struct {
	KDF              string `json:"kdf"`
	Iterations       int    `json:"iterations"`
	SaltBase64       string `json:"saltBase64"`
	IVBase64         string `json:"ivBase64"`
	AuthTagBase64    string `json:"authTagBase64"`
	WrappedDEKBase64 string `json:"wrappedDekBase64"`
}

// Envelope is the canonical XWMBE2 JSON document.
type Envelope struct {
	Magic                    string          `json:"magic"`
	Version                  int             `json:"version"`
	KEM                      string          `json:"kem"`
	KDF                      string          `json:"kdf"`
	AEAD                     string          `json:"aead"`
	ChunkSizeBytes           int             `json:"chunkSizeBytes"`
	Sig                      string          `json:"sig"`
	KeyVersion               string          `json:"keyVersion"`
	TenantID                 string          `json:"tenantId"`
	AccountID                string          `json:"accountId"`
	ArchiveID                string          `json:"archiveId"`
	SaltBase64               string          `json:"saltBase64"`
	KEMCiphertextBase64      string          `json:"kemCiphertextBase64"`
	X25519EphemeralPubBase64 string          `json:"x25519EphemeralPubBase64"`
	Chunks                   []EnvelopeChunk `json:"chunks"`
	ChunkMerkleRootSHA512    string          `json:"chunkMerkleRootSha512"`
	PlaintextSHA512          string          `json:"plaintextSha512"`
	ManifestSHA512           string          `json:"manifestSha512"`
	MLDSA65SigBase64         string          `json:"mlDsa65SigBase64"`
	Ed25519SigBase64         string          `json:"ed25519SigBase64"`
	RecoverySlot             *RecoverySlot   `json:"recoverySlot,omitempty"`
}

// Context scopes encryption/decryption to an explicit tenant, account, archive, and key version.
type Context struct {
	TenantID       string
	AccountID      string
	ArchiveID      string
	KeyVersion     string
	ChunkSizeBytes int
}

// EncryptOptions configures optional envelope parameters.
type EncryptOptions struct {
	RecoveryPassphrase string
	RecoveryIterations int
}

// canonicalManifest is serialized with alphabetically ordered JSON fields
// (Go struct field declaration order matches alphabetical order) and
// SetEscapeHTML(false) so Node 24 produces byte-identical JSON.
type canonicalManifest struct {
	AccountID                string `json:"accountId"`
	AEAD                     string `json:"aead"`
	ArchiveID                string `json:"archiveId"`
	ChunkCount               int    `json:"chunkCount"`
	ChunkMerkleRootSHA512    string `json:"chunkMerkleRootSha512"`
	ChunkSizeBytes           int    `json:"chunkSizeBytes"`
	KDF                      string `json:"kdf"`
	KEM                      string `json:"kem"`
	KEMCiphertextSHA512      string `json:"kemCiphertextSha512"`
	KeyVersion               string `json:"keyVersion"`
	Magic                    string `json:"magic"`
	PlaintextSHA512          string `json:"plaintextSha512"`
	SaltBase64               string `json:"saltBase64"`
	Sig                      string `json:"sig"`
	TenantID                 string `json:"tenantId"`
	Version                  int    `json:"version"`
	X25519EphemeralPubBase64 string `json:"x25519EphemeralPubBase64"`
}

func buildCanonicalManifestBytes(env *Envelope, kemCT []byte) ([]byte, error) {
	m := canonicalManifest{
		AccountID:                env.AccountID,
		AEAD:                     env.AEAD,
		ArchiveID:                env.ArchiveID,
		ChunkCount:               len(env.Chunks),
		ChunkMerkleRootSHA512:    env.ChunkMerkleRootSHA512,
		ChunkSizeBytes:           env.ChunkSizeBytes,
		KDF:                      env.KDF,
		KEM:                      env.KEM,
		KEMCiphertextSHA512:      sha512Hex(kemCT),
		KeyVersion:               env.KeyVersion,
		Magic:                    env.Magic,
		PlaintextSHA512:          env.PlaintextSHA512,
		SaltBase64:               env.SaltBase64,
		Sig:                      env.Sig,
		TenantID:                 env.TenantID,
		Version:                  env.Version,
		X25519EphemeralPubBase64: env.X25519EphemeralPubBase64,
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(m); err != nil {
		return nil, err
	}
	out := buf.Bytes()
	if len(out) > 0 && out[len(out)-1] == '\n' {
		out = out[:len(out)-1]
	}
	return out, nil
}

func kemInfoString(tenantID, accountID, archiveID, keyVersion string) string {
	return "XWMBE2|" + tenantID + "|" + accountID + "|" + archiveID + "|" + keyVersion
}

func chunkAADBytes(archiveID string, index int, isFinal bool, tenantID, accountID string) []byte {
	return []byte("XWMBE2|" + archiveID + "|" + strconv.Itoa(index) + "|" + strconv.FormatBool(isFinal) + "|" + tenantID + "|" + accountID)
}

func recoveryAADBytes(tenantID, accountID, archiveID, keyVersion string) []byte {
	return []byte("XWMBE2-RECOVERY|" + tenantID + "|" + accountID + "|" + archiveID + "|" + keyVersion)
}

func sha512Bytes(data []byte) []byte {
	sum := sha512.Sum512(data)
	return sum[:]
}

func sha512Hex(data []byte) string {
	return hex.EncodeToString(sha512Bytes(data))
}

func computeChunkMerkleRoot(leafDigests [][]byte) []byte {
	if len(leafDigests) == 0 {
		return sha512Bytes(nil)
	}
	level := make([][]byte, len(leafDigests))
	for i, d := range leafDigests {
		level[i] = append([]byte(nil), d...)
	}
	for len(level) > 1 {
		next := make([][]byte, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			left := level[i]
			right := left
			if i+1 < len(level) {
				right = level[i+1]
			}
			combined := make([]byte, len(left)+len(right))
			copy(combined, left)
			copy(combined[len(left):], right)
			next = append(next, sha512Bytes(combined))
		}
		level = next
	}
	return level[0]
}

func deriveHybridDEK(mlkemSS, x25519SS, salt []byte, ctx Context) ([]byte, error) {
	ikm := make([]byte, len(mlkemSS)+len(x25519SS))
	copy(ikm, mlkemSS)
	copy(ikm[len(mlkemSS):], x25519SS)
	info := kemInfoString(ctx.TenantID, ctx.AccountID, ctx.ArchiveID, ctx.KeyVersion)
	return hkdf.Key(sha512.New, ikm, salt, info, dekSizeBytes)
}

func sealAESGCM(key, iv, aad, plaintext []byte) (ciphertext, authTag []byte, err error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	sealed := aead.Seal(nil, iv, plaintext, aad)
	if len(sealed) < gcmTagSizeBytes {
		return nil, nil, errors.New("unexpected GCM output length")
	}
	split := len(sealed) - gcmTagSizeBytes
	return sealed[:split], sealed[split:], nil
}

func openAESGCM(key, iv, aad, ciphertext, authTag []byte) ([]byte, error) {
	if len(iv) != gcmIVSizeBytes || len(authTag) != gcmTagSizeBytes {
		return nil, errDecryptFailed
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errDecryptFailed
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errDecryptFailed
	}
	combined := make([]byte, len(ciphertext)+len(authTag))
	copy(combined, ciphertext)
	copy(combined[len(ciphertext):], authTag)
	pt, err := aead.Open(nil, iv, combined, aad)
	if err != nil {
		return nil, errDecryptFailed
	}
	return pt, nil
}

func validateContext(ctx Context) (Context, error) {
	ctx.TenantID = strings.TrimSpace(ctx.TenantID)
	ctx.AccountID = strings.TrimSpace(ctx.AccountID)
	ctx.ArchiveID = strings.TrimSpace(ctx.ArchiveID)
	ctx.KeyVersion = strings.TrimSpace(ctx.KeyVersion)
	if ctx.TenantID == "" || ctx.AccountID == "" || ctx.ArchiveID == "" || ctx.KeyVersion == "" {
		return ctx, fmt.Errorf("%w: tenantId, accountId, archiveId, and keyVersion are required", errInvalidEnvelope)
	}
	if ctx.ChunkSizeBytes <= 0 {
		ctx.ChunkSizeBytes = DefaultChunkSizeBytes
	}
	return ctx, nil
}

// SealRecoverySlot wraps the 32-byte DEK using PBKDF2-SHA-512 + AES-256-GCM.
func SealRecoverySlot(dek []byte, passphrase string, iterations int, ctx Context) (*RecoverySlot, error) {
	if len(dek) != dekSizeBytes || passphrase == "" {
		return nil, fmt.Errorf("%w: invalid DEK or empty recovery passphrase", errInvalidEnvelope)
	}
	if iterations <= 0 {
		iterations = DefaultRecoveryIterations
	}
	salt := make([]byte, saltSizeBytes)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	iv := make([]byte, gcmIVSizeBytes)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return nil, err
	}
	kek, err := pbkdf2.Key(sha512.New, passphrase, salt, iterations, dekSizeBytes)
	if err != nil {
		return nil, err
	}
	aad := recoveryAADBytes(ctx.TenantID, ctx.AccountID, ctx.ArchiveID, ctx.KeyVersion)
	ct, tag, err := sealAESGCM(kek, iv, aad, dek)
	if err != nil {
		return nil, err
	}
	return &RecoverySlot{
		KDF:              RecoveryKDFAlgorithm,
		Iterations:       iterations,
		SaltBase64:       base64.StdEncoding.EncodeToString(salt),
		IVBase64:         base64.StdEncoding.EncodeToString(iv),
		AuthTagBase64:    base64.StdEncoding.EncodeToString(tag),
		WrappedDEKBase64: base64.StdEncoding.EncodeToString(ct),
	}, nil
}

// OpenRecoverySlot unwraps the 32-byte DEK from a RecoverySlot.
func OpenRecoverySlot(slot *RecoverySlot, passphrase string, ctx Context) ([]byte, error) {
	if slot == nil || passphrase == "" {
		return nil, errDecryptFailed
	}
	if slot.KDF != RecoveryKDFAlgorithm || slot.Iterations < 10000 {
		return nil, fmt.Errorf("%w: unsupported recovery KDF parameters", errInvalidEnvelope)
	}
	salt, err := base64.StdEncoding.DecodeString(slot.SaltBase64)
	if err != nil {
		return nil, errDecryptFailed
	}
	iv, err := base64.StdEncoding.DecodeString(slot.IVBase64)
	if err != nil {
		return nil, errDecryptFailed
	}
	tag, err := base64.StdEncoding.DecodeString(slot.AuthTagBase64)
	if err != nil {
		return nil, errDecryptFailed
	}
	wrapped, err := base64.StdEncoding.DecodeString(slot.WrappedDEKBase64)
	if err != nil {
		return nil, errDecryptFailed
	}
	kek, err := pbkdf2.Key(sha512.New, passphrase, salt, slot.Iterations, dekSizeBytes)
	if err != nil {
		return nil, errDecryptFailed
	}
	aad := recoveryAADBytes(ctx.TenantID, ctx.AccountID, ctx.ArchiveID, ctx.KeyVersion)
	dek, err := openAESGCM(kek, iv, aad, wrapped, tag)
	if err != nil || len(dek) != dekSizeBytes {
		return nil, errDecryptFailed
	}
	return dek, nil
}

// Encrypt seals plaintext into a signed XWMBE2 hybrid post-quantum envelope.
func Encrypt(plaintext []byte, ctx Context, recipientPub PublicKeyBundle, signerPriv PrivateKeyBundle, opts *EncryptOptions) (*Envelope, error) {
	var err error
	ctx, err = validateContext(ctx)
	if err != nil {
		return nil, err
	}
	if len(recipientPub.MLKEM1024Pub) != mlkemPubSize {
		return nil, fmt.Errorf("%w: invalid ML-KEM-1024 public key length", errInvalidEnvelope)
	}
	if len(recipientPub.X25519Pub) != x25519KeySize {
		return nil, fmt.Errorf("%w: invalid X25519 public key length", errInvalidEnvelope)
	}
	if len(signerPriv.MLDSA65Seed) != mldsa65SeedSize {
		return nil, fmt.Errorf("%w: invalid ML-DSA-65 seed length", errInvalidEnvelope)
	}
	if len(signerPriv.Ed25519Seed) != ed25519SeedSize {
		return nil, fmt.Errorf("%w: invalid Ed25519 seed length", errInvalidEnvelope)
	}

	// 1. Hybrid KEM (ML-KEM-1024 + X25519).
	ek, err := mlkem.NewEncapsulationKey1024(recipientPub.MLKEM1024Pub)
	if err != nil {
		return nil, fmt.Errorf("%w: parse ML-KEM-1024 public key: %v", errInvalidEnvelope, err)
	}
	mlkemSS, kemCT := ek.Encapsulate()

	xRecipient, err := ecdh.X25519().NewPublicKey(recipientPub.X25519Pub)
	if err != nil {
		return nil, fmt.Errorf("%w: parse X25519 public key: %v", errInvalidEnvelope, err)
	}
	xEphPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	x25519SS, err := xEphPriv.ECDH(xRecipient)
	if err != nil {
		return nil, err
	}

	salt := make([]byte, saltSizeBytes)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	dek, err := deriveHybridDEK(mlkemSS, x25519SS, salt, ctx)
	if err != nil {
		return nil, err
	}
	defer func() {
		clear(dek)
		clear(mlkemSS)
		clear(x25519SS)
	}()

	// 2. Chunked AES-256-GCM encryption.
	chunkCount := 1
	if len(plaintext) > 0 {
		chunkCount = (len(plaintext) + ctx.ChunkSizeBytes - 1) / ctx.ChunkSizeBytes
	}
	chunks := make([]EnvelopeChunk, 0, chunkCount)
	leafDigests := make([][]byte, 0, chunkCount)

	for i := 0; i < chunkCount; i++ {
		start := i * ctx.ChunkSizeBytes
		end := start + ctx.ChunkSizeBytes
		if end > len(plaintext) {
			end = len(plaintext)
		}
		var chunkPT []byte
		if len(plaintext) > 0 {
			chunkPT = plaintext[start:end]
		}
		isFinal := i == chunkCount-1
		iv := make([]byte, gcmIVSizeBytes)
		if _, err := io.ReadFull(rand.Reader, iv); err != nil {
			return nil, err
		}
		aad := chunkAADBytes(ctx.ArchiveID, i, isFinal, ctx.TenantID, ctx.AccountID)
		ct, tag, err := sealAESGCM(dek, iv, aad, chunkPT)
		if err != nil {
			return nil, err
		}
		ctAndTag := make([]byte, len(ct)+len(tag))
		copy(ctAndTag, ct)
		copy(ctAndTag[len(ct):], tag)
		digest := sha512Bytes(ctAndTag)
		leafDigests = append(leafDigests, digest)

		chunks = append(chunks, EnvelopeChunk{
			Index:            i,
			IsFinal:          isFinal,
			IVBase64:         base64.StdEncoding.EncodeToString(iv),
			AuthTagBase64:    base64.StdEncoding.EncodeToString(tag),
			CiphertextBase64: base64.StdEncoding.EncodeToString(ct),
			CiphertextSHA512: hex.EncodeToString(digest),
		})
	}

	env := &Envelope{
		Magic:                    Magic,
		Version:                  Version,
		KEM:                      KEMAlgorithm,
		KDF:                      KDFAlgorithm,
		AEAD:                     AEADAlgorithm,
		ChunkSizeBytes:           ctx.ChunkSizeBytes,
		Sig:                      SigAlgorithm,
		KeyVersion:               ctx.KeyVersion,
		TenantID:                 ctx.TenantID,
		AccountID:                ctx.AccountID,
		ArchiveID:                ctx.ArchiveID,
		SaltBase64:               base64.StdEncoding.EncodeToString(salt),
		KEMCiphertextBase64:      base64.StdEncoding.EncodeToString(kemCT),
		X25519EphemeralPubBase64: base64.StdEncoding.EncodeToString(xEphPriv.PublicKey().Bytes()),
		Chunks:                   chunks,
		ChunkMerkleRootSHA512:    hex.EncodeToString(computeChunkMerkleRoot(leafDigests)),
		PlaintextSHA512:          sha512Hex(plaintext),
	}

	// 3. Canonical manifest + hybrid signatures (ML-DSA-65 + Ed25519).
	manifestBytes, err := buildCanonicalManifestBytes(env, kemCT)
	if err != nil {
		return nil, err
	}
	env.ManifestSHA512 = sha512Hex(manifestBytes)

	var mldsaSeed [mldsa65SeedSize]byte
	copy(mldsaSeed[:], signerPriv.MLDSA65Seed)
	_, mldsaSK := mldsa65.NewKeyFromSeed(&mldsaSeed)
	mldsaSig := make([]byte, mldsa65SigSize)
	if err := mldsa65.SignTo(mldsaSK, manifestBytes, nil, false, mldsaSig); err != nil {
		return nil, fmt.Errorf("ML-DSA-65 sign: %w", err)
	}
	env.MLDSA65SigBase64 = base64.StdEncoding.EncodeToString(mldsaSig)

	edPriv := ed25519.NewKeyFromSeed(signerPriv.Ed25519Seed)
	edSig := ed25519.Sign(edPriv, manifestBytes)
	env.Ed25519SigBase64 = base64.StdEncoding.EncodeToString(edSig)

	// 4. Optional recovery passphrase dual-unseal slot.
	if opts != nil && opts.RecoveryPassphrase != "" {
		slot, err := SealRecoverySlot(dek, opts.RecoveryPassphrase, opts.RecoveryIterations, ctx)
		if err != nil {
			return nil, err
		}
		env.RecoverySlot = slot
	}
	return env, nil
}

// VerifyEnvelope checks envelope header, context binding, chunk SHA-512 Merkle root,
// manifest SHA-512, and BOTH ML-DSA-65 + Ed25519 signatures.
func VerifyEnvelope(env *Envelope, expectedCtx Context, signerPub PublicKeyBundle) ([]byte, error) {
	if env == nil {
		return nil, fmt.Errorf("%w: nil envelope", errInvalidEnvelope)
	}
	if env.Magic != Magic || env.Version != Version || env.KEM != KEMAlgorithm || env.KDF != KDFAlgorithm || env.AEAD != AEADAlgorithm || env.Sig != SigAlgorithm {
		return nil, fmt.Errorf("%w: unsupported envelope algorithm header", errInvalidEnvelope)
	}
	if env.TenantID != expectedCtx.TenantID || env.AccountID != expectedCtx.AccountID || env.ArchiveID != expectedCtx.ArchiveID || env.KeyVersion != expectedCtx.KeyVersion {
		return nil, errContextMismatch
	}
	if len(env.Chunks) == 0 {
		return nil, fmt.Errorf("%w: missing chunks", errInvalidEnvelope)
	}
	if len(signerPub.MLDSA65Pub) != mldsa65PubSize || len(signerPub.Ed25519Pub) != ed25519PubSize {
		return nil, fmt.Errorf("%w: invalid signer public key lengths", errInvalidEnvelope)
	}

	kemCT, err := base64.StdEncoding.DecodeString(env.KEMCiphertextBase64)
	if err != nil || len(kemCT) != mlkemCTSize {
		return nil, fmt.Errorf("%w: invalid kemCiphertextBase64", errInvalidEnvelope)
	}

	// Verify chunk ordering, finality, and SHA-512 Merkle root.
	leafDigests := make([][]byte, 0, len(env.Chunks))
	for i, ch := range env.Chunks {
		if ch.Index != i {
			return nil, fmt.Errorf("%w: chunk index out of order (%d != %d)", errIntegrityFailed, ch.Index, i)
		}
		wantFinal := i == len(env.Chunks)-1
		if ch.IsFinal != wantFinal {
			return nil, fmt.Errorf("%w: chunk isFinal flag invalid at index %d", errIntegrityFailed, i)
		}
		ct, err := base64.StdEncoding.DecodeString(ch.CiphertextBase64)
		if err != nil {
			return nil, fmt.Errorf("%w: bad chunk ciphertext base64", errInvalidEnvelope)
		}
		tag, err := base64.StdEncoding.DecodeString(ch.AuthTagBase64)
		if err != nil || len(tag) != gcmTagSizeBytes {
			return nil, fmt.Errorf("%w: bad chunk authTag", errInvalidEnvelope)
		}
		ctAndTag := make([]byte, len(ct)+len(tag))
		copy(ctAndTag, ct)
		copy(ctAndTag[len(ct):], tag)
		digest := sha512Bytes(ctAndTag)
		if !strings.EqualFold(hex.EncodeToString(digest), ch.CiphertextSHA512) {
			return nil, fmt.Errorf("%w: chunk %d ciphertextSha512 mismatch", errIntegrityFailed, i)
		}
		leafDigests = append(leafDigests, digest)
	}
	rootHex := hex.EncodeToString(computeChunkMerkleRoot(leafDigests))
	if !strings.EqualFold(rootHex, env.ChunkMerkleRootSHA512) {
		return nil, fmt.Errorf("%w: chunkMerkleRootSha512 mismatch", errIntegrityFailed)
	}

	manifestBytes, err := buildCanonicalManifestBytes(env, kemCT)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(sha512Hex(manifestBytes), env.ManifestSHA512) {
		return nil, fmt.Errorf("%w: manifestSha512 mismatch", errIntegrityFailed)
	}

	// Verify BOTH ML-DSA-65 and Ed25519 signatures.
	mldsaSig, err := base64.StdEncoding.DecodeString(env.MLDSA65SigBase64)
	if err != nil || len(mldsaSig) != mldsa65SigSize {
		return nil, errSignatureFailed
	}
	var mldsaPK mldsa65.PublicKey
	if err := mldsaPK.UnmarshalBinary(signerPub.MLDSA65Pub); err != nil {
		return nil, errSignatureFailed
	}
	if !mldsa65.Verify(&mldsaPK, manifestBytes, nil, mldsaSig) {
		return nil, errSignatureFailed
	}

	edSig, err := base64.StdEncoding.DecodeString(env.Ed25519SigBase64)
	if err != nil || len(edSig) != ed25519SigSize {
		return nil, errSignatureFailed
	}
	if !ed25519.Verify(ed25519.PublicKey(signerPub.Ed25519Pub), manifestBytes, edSig) {
		return nil, errSignatureFailed
	}
	return kemCT, nil
}

func decryptChunksWithDEK(env *Envelope, dek []byte) ([]byte, error) {
	var out bytes.Buffer
	for _, ch := range env.Chunks {
		iv, err := base64.StdEncoding.DecodeString(ch.IVBase64)
		if err != nil {
			return nil, errDecryptFailed
		}
		tag, err := base64.StdEncoding.DecodeString(ch.AuthTagBase64)
		if err != nil {
			return nil, errDecryptFailed
		}
		ct, err := base64.StdEncoding.DecodeString(ch.CiphertextBase64)
		if err != nil {
			return nil, errDecryptFailed
		}
		aad := chunkAADBytes(env.ArchiveID, ch.Index, ch.IsFinal, env.TenantID, env.AccountID)
		pt, err := openAESGCM(dek, iv, aad, ct, tag)
		if err != nil {
			return nil, err
		}
		out.Write(pt)
	}
	plaintext := out.Bytes()
	if !strings.EqualFold(sha512Hex(plaintext), env.PlaintextSHA512) {
		return nil, fmt.Errorf("%w: plaintextSha512 mismatch", errIntegrityFailed)
	}
	return plaintext, nil
}

// Decrypt verifies hybrid signatures & integrity, decapsulates the hybrid KEM DEK,
// and decrypts all chunks.
func Decrypt(env *Envelope, expectedCtx Context, recipientPriv PrivateKeyBundle, signerPub PublicKeyBundle) ([]byte, error) {
	var err error
	expectedCtx, err = validateContext(expectedCtx)
	if err != nil {
		return nil, err
	}
	kemCT, err := VerifyEnvelope(env, expectedCtx, signerPub)
	if err != nil {
		return nil, err
	}
	if len(recipientPriv.MLKEM1024Seed) != mlkemSeedSize || len(recipientPriv.X25519Priv) != x25519KeySize {
		return nil, errDecryptFailed
	}
	salt, err := base64.StdEncoding.DecodeString(env.SaltBase64)
	if err != nil || len(salt) != saltSizeBytes {
		return nil, errInvalidEnvelope
	}
	ephPubBytes, err := base64.StdEncoding.DecodeString(env.X25519EphemeralPubBase64)
	if err != nil || len(ephPubBytes) != x25519KeySize {
		return nil, errInvalidEnvelope
	}

	dk, err := mlkem.NewDecapsulationKey1024(recipientPriv.MLKEM1024Seed)
	if err != nil {
		return nil, errDecryptFailed
	}
	mlkemSS, err := dk.Decapsulate(kemCT)
	if err != nil {
		return nil, errDecryptFailed
	}

	xPriv, err := ecdh.X25519().NewPrivateKey(recipientPriv.X25519Priv)
	if err != nil {
		return nil, errDecryptFailed
	}
	xEphPub, err := ecdh.X25519().NewPublicKey(ephPubBytes)
	if err != nil {
		return nil, errDecryptFailed
	}
	x25519SS, err := xPriv.ECDH(xEphPub)
	if err != nil {
		return nil, errDecryptFailed
	}

	dek, err := deriveHybridDEK(mlkemSS, x25519SS, salt, expectedCtx)
	if err != nil {
		return nil, errDecryptFailed
	}
	defer func() {
		clear(dek)
		clear(mlkemSS)
		clear(x25519SS)
	}()

	return decryptChunksWithDEK(env, dek)
}

// DecryptWithRecoveryPassphrase verifies hybrid signatures & integrity, unwraps
// the DEK via RecoverySlot, and decrypts all chunks.
func DecryptWithRecoveryPassphrase(env *Envelope, expectedCtx Context, passphrase string, signerPub PublicKeyBundle) ([]byte, error) {
	var err error
	expectedCtx, err = validateContext(expectedCtx)
	if err != nil {
		return nil, err
	}
	if _, err := VerifyEnvelope(env, expectedCtx, signerPub); err != nil {
		return nil, err
	}
	dek, err := OpenRecoverySlot(env.RecoverySlot, passphrase, expectedCtx)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	return decryptChunksWithDEK(env, dek)
}

// Ensure no unused import errors if sha512DigestSize isn't referenced directly.
var _ = sha512DigestSize
