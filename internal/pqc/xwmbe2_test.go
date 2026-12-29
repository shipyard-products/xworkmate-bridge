package pqc

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestXWMBE2SingleAndMultiChunkRoundTrip(t *testing.T) {
	recipient, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair recipient: %v", err)
	}
	signer, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair signer: %v", err)
	}

	cases := []struct {
		name      string
		plaintext []byte
		chunkSize int
		wantCount int
	}{
		{"empty", []byte{}, 1024, 1},
		{"single-chunk", []byte("xworkmate post-quantum archive payload"), 1024, 1},
		{"multi-chunk-exact", bytes.Repeat([]byte("A"), 300), 100, 3},
		{"multi-chunk-odd", bytes.Repeat([]byte("B"), 350), 100, 4},
		{"five-chunks-odd-merkle", bytes.Repeat([]byte("C"), 450), 100, 5},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := Context{
				TenantID:       "tenant-alpha",
				AccountID:      "account-001",
				ArchiveID:      "archive-" + tc.name,
				KeyVersion:     "v1",
				ChunkSizeBytes: tc.chunkSize,
			}
			env, err := Encrypt(tc.plaintext, ctx, recipient.Public, signer.Private, &EncryptOptions{
				RecoveryPassphrase: "test-recovery-passphrase-only",
				RecoveryIterations: 12000,
			})
			if err != nil {
				t.Fatalf("Encrypt failed: %v", err)
			}
			if len(env.Chunks) != tc.wantCount {
				t.Fatalf("chunk count = %d, want %d", len(env.Chunks), tc.wantCount)
			}
			if env.Magic != "XWMBE2" || env.Version != 2 || env.KEM != "ml-kem-1024+x25519" || env.Sig != "ml-dsa-65+ed25519" {
				t.Fatalf("unexpected envelope header: %+v", env)
			}

			// Decrypt via hybrid KEM.
			got, err := Decrypt(env, ctx, recipient.Private, signer.Public)
			if err != nil {
				t.Fatalf("Decrypt failed: %v", err)
			}
			if !bytes.Equal(got, tc.plaintext) {
				t.Fatalf("decrypted plaintext mismatch (got %dB, want %dB)", len(got), len(tc.plaintext))
			}

			// Decrypt via optional recovery slot passphrase.
			gotRec, err := DecryptWithRecoveryPassphrase(env, ctx, "test-recovery-passphrase-only", signer.Public)
			if err != nil {
				t.Fatalf("DecryptWithRecoveryPassphrase failed: %v", err)
			}
			if !bytes.Equal(gotRec, tc.plaintext) {
				t.Fatalf("recovery decrypted plaintext mismatch")
			}

			// Wrong recovery passphrase fails.
			if _, err := DecryptWithRecoveryPassphrase(env, ctx, "wrong-passphrase", signer.Public); err == nil {
				t.Fatal("expected error with wrong recovery passphrase")
			}

			// Ensure no passphrase or private key bytes are serialized in the JSON envelope.
			rawJSON, err := json.Marshal(env)
			if err != nil {
				t.Fatalf("marshal envelope: %v", err)
			}
			if bytes.Contains(rawJSON, []byte("test-recovery-passphrase-only")) {
				t.Fatal("recovery passphrase leaked into envelope JSON")
			}
		})
	}
}

func TestXWMBE2TamperReplayAndWrongKeyRejections(t *testing.T) {
	recipient, _ := GenerateKeyPair()
	otherRecipient, _ := GenerateKeyPair()
	signer, _ := GenerateKeyPair()
	otherSigner, _ := GenerateKeyPair()

	ctx := Context{
		TenantID:       "tenant-a",
		AccountID:      "acc-a",
		ArchiveID:      "arc-security",
		KeyVersion:     "v1",
		ChunkSizeBytes: 64,
	}
	plaintext := bytes.Repeat([]byte("secret-backup-data-"), 12)
	env, err := Encrypt(plaintext, ctx, recipient.Public, signer.Private, nil)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}
	baseJSON, _ := json.Marshal(env)
	cloneEnv := func() *Envelope {
		var c Envelope
		if err := json.Unmarshal(baseJSON, &c); err != nil {
			t.Fatalf("clone envelope: %v", err)
		}
		return &c
	}

	// 1. Tampered chunk ciphertext rejected.
	t1 := cloneEnv()
	ct, _ := base64.StdEncoding.DecodeString(t1.Chunks[0].CiphertextBase64)
	ct[0] ^= 0xFF
	t1.Chunks[0].CiphertextBase64 = base64.StdEncoding.EncodeToString(ct)
	if _, err := Decrypt(t1, ctx, recipient.Private, signer.Public); err == nil {
		t.Fatal("expected rejection on tampered chunk ciphertext")
	}

	// 2. Reordered chunks rejected.
	t2 := cloneEnv()
	t2.Chunks[0], t2.Chunks[1] = t2.Chunks[1], t2.Chunks[0]
	if _, err := Decrypt(t2, ctx, recipient.Private, signer.Public); err == nil {
		t.Fatal("expected rejection on reordered chunks")
	}

	// 3. Truncated chunks rejected.
	t3 := cloneEnv()
	t3.Chunks = t3.Chunks[:len(t3.Chunks)-1]
	if _, err := Decrypt(t3, ctx, recipient.Private, signer.Public); err == nil {
		t.Fatal("expected rejection on truncated chunks")
	}

	// 4. Cross-account / cross-tenant / cross-archive context replay rejected.
	for _, badCtx := range []Context{
		{TenantID: "tenant-b", AccountID: ctx.AccountID, ArchiveID: ctx.ArchiveID, KeyVersion: ctx.KeyVersion},
		{TenantID: ctx.TenantID, AccountID: "acc-b", ArchiveID: ctx.ArchiveID, KeyVersion: ctx.KeyVersion},
		{TenantID: ctx.TenantID, AccountID: ctx.AccountID, ArchiveID: "other-arc", KeyVersion: ctx.KeyVersion},
		{TenantID: ctx.TenantID, AccountID: ctx.AccountID, ArchiveID: ctx.ArchiveID, KeyVersion: "v2"},
	} {
		if _, err := Decrypt(cloneEnv(), badCtx, recipient.Private, signer.Public); err == nil {
			t.Fatalf("expected context mismatch rejection for %+v", badCtx)
		}
	}

	// 5. Wrong recipient private key rejected.
	if _, err := Decrypt(cloneEnv(), ctx, otherRecipient.Private, signer.Public); err == nil {
		t.Fatal("expected rejection with wrong recipient key")
	}

	// 6. Wrong signer public key rejected.
	if _, err := Decrypt(cloneEnv(), ctx, recipient.Private, otherSigner.Public); err == nil {
		t.Fatal("expected rejection with wrong signer key")
	}

	// 7. Tampered ML-DSA-65 signature rejected (even when Ed25519 is valid).
	t7 := cloneEnv()
	dsaSig, _ := base64.StdEncoding.DecodeString(t7.MLDSA65SigBase64)
	dsaSig[0] ^= 0x01
	t7.MLDSA65SigBase64 = base64.StdEncoding.EncodeToString(dsaSig)
	if _, err := Decrypt(t7, ctx, recipient.Private, signer.Public); err == nil {
		t.Fatal("expected rejection on tampered ML-DSA-65 signature")
	}

	// 8. Tampered Ed25519 signature rejected (even when ML-DSA-65 is valid).
	t8 := cloneEnv()
	edSig, _ := base64.StdEncoding.DecodeString(t8.Ed25519SigBase64)
	edSig[0] ^= 0x01
	t8.Ed25519SigBase64 = base64.StdEncoding.EncodeToString(edSig)
	if _, err := Decrypt(t8, ctx, recipient.Private, signer.Public); err == nil {
		t.Fatal("expected rejection on tampered Ed25519 signature")
	}
}

func TestXWMBE2InteropVectorFixture(t *testing.T) {
	vectorPath := filepath.Join("testdata", "xwmbe2_vector.json")
	if os.Getenv("GENERATE_XWMBE2_VECTOR") == "1" {
		recipient, err := GenerateKeyPair()
		if err != nil {
			t.Fatalf("GenerateKeyPair recipient: %v", err)
		}
		signer, err := GenerateKeyPair()
		if err != nil {
			t.Fatalf("GenerateKeyPair signer: %v", err)
		}
		ctx := Context{
			TenantID:       "svc-plus-xworkmate",
			AccountID:      "test-account-interop-001",
			ArchiveID:      "backup-2026-12-29-interop",
			KeyVersion:     "v1",
			ChunkSizeBytes: 64,
		}
		plaintext := []byte("XWorkmate Go-to-Node XWMBE2 hybrid post-quantum interop test vector payload (0123456789abcdef). Second chunk verifies Merkle root and chunked AAD binding.")
		const testPassphrase = "interop-test-passphrase-not-a-secret"
		env, err := Encrypt(plaintext, ctx, recipient.Public, signer.Private, &EncryptOptions{
			RecoveryPassphrase: testPassphrase,
			RecoveryIterations: 15000,
		})
		if err != nil {
			t.Fatalf("Encrypt fixture: %v", err)
		}
		fixture := map[string]any{
			"note":                     "SYNTHETIC TEST KEYS ONLY — NEVER USE IN PRODUCTION",
			"context":                  map[string]any{"tenantId": ctx.TenantID, "accountId": ctx.AccountID, "archiveId": ctx.ArchiveID, "keyVersion": ctx.KeyVersion, "chunkSizeBytes": ctx.ChunkSizeBytes},
			"plaintextBase64":          base64.StdEncoding.EncodeToString(plaintext),
			"recoveryPassphrase":       testPassphrase,
			"recipientPublic":          map[string]string{"mlkem1024PubBase64": base64.StdEncoding.EncodeToString(recipient.Public.MLKEM1024Pub), "x25519PubBase64": base64.StdEncoding.EncodeToString(recipient.Public.X25519Pub)},
			"recipientPrivateTestOnly": map[string]string{"mlkem1024SeedBase64": base64.StdEncoding.EncodeToString(recipient.Private.MLKEM1024Seed), "x25519PrivBase64": base64.StdEncoding.EncodeToString(recipient.Private.X25519Priv)},
			"signerPublic":             map[string]string{"mldsa65PubBase64": base64.StdEncoding.EncodeToString(signer.Public.MLDSA65Pub), "ed25519PubBase64": base64.StdEncoding.EncodeToString(signer.Public.Ed25519Pub)},
			"envelope":                 env,
		}
		if err := os.MkdirAll(filepath.Dir(vectorPath), 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		encoded, err := json.MarshalIndent(fixture, "", "  ")
		if err != nil {
			t.Fatalf("marshal fixture: %v", err)
		}
		if err := os.WriteFile(vectorPath, append(encoded, '\n'), 0o644); err != nil {
			t.Fatalf("write fixture: %v", err)
		}
	}

	raw, err := os.ReadFile(vectorPath)
	if err != nil {
		t.Fatalf("read interop vector %s: %v", vectorPath, err)
	}
	var fixture struct {
		Context struct {
			TenantID       string `json:"tenantId"`
			AccountID      string `json:"accountId"`
			ArchiveID      string `json:"archiveId"`
			KeyVersion     string `json:"keyVersion"`
			ChunkSizeBytes int    `json:"chunkSizeBytes"`
		} `json:"context"`
		PlaintextBase64          string `json:"plaintextBase64"`
		RecoveryPassphrase       string `json:"recoveryPassphrase"`
		RecipientPrivateTestOnly struct {
			MLKEM1024SeedBase64 string `json:"mlkem1024SeedBase64"`
			X25519PrivBase64    string `json:"x25519PrivBase64"`
		} `json:"recipientPrivateTestOnly"`
		SignerPublic struct {
			MLDSA65PubBase64 string `json:"mldsa65PubBase64"`
			Ed25519PubBase64 string `json:"ed25519PubBase64"`
		} `json:"signerPublic"`
		Envelope Envelope `json:"envelope"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatalf("unmarshal fixture: %v", err)
	}

	wantPT, _ := base64.StdEncoding.DecodeString(fixture.PlaintextBase64)
	mlkemSeed, _ := base64.StdEncoding.DecodeString(fixture.RecipientPrivateTestOnly.MLKEM1024SeedBase64)
	xPriv, _ := base64.StdEncoding.DecodeString(fixture.RecipientPrivateTestOnly.X25519PrivBase64)
	mldsaPub, _ := base64.StdEncoding.DecodeString(fixture.SignerPublic.MLDSA65PubBase64)
	edPub, _ := base64.StdEncoding.DecodeString(fixture.SignerPublic.Ed25519PubBase64)

	ctx := Context{
		TenantID:       fixture.Context.TenantID,
		AccountID:      fixture.Context.AccountID,
		ArchiveID:      fixture.Context.ArchiveID,
		KeyVersion:     fixture.Context.KeyVersion,
		ChunkSizeBytes: fixture.Context.ChunkSizeBytes,
	}
	got, err := Decrypt(&fixture.Envelope, ctx, PrivateKeyBundle{MLKEM1024Seed: mlkemSeed, X25519Priv: xPriv}, PublicKeyBundle{MLDSA65Pub: mldsaPub, Ed25519Pub: edPub})
	if err != nil {
		t.Fatalf("Decrypt fixture failed: %v", err)
	}
	if !bytes.Equal(got, wantPT) {
		t.Fatalf("fixture decrypted plaintext mismatch")
	}
	gotRec, err := DecryptWithRecoveryPassphrase(&fixture.Envelope, ctx, fixture.RecoveryPassphrase, PublicKeyBundle{MLDSA65Pub: mldsaPub, Ed25519Pub: edPub})
	if err != nil || !bytes.Equal(gotRec, wantPT) {
		t.Fatalf("fixture recovery decrypt failed: err=%v", err)
	}
}
