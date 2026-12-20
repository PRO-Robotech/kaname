// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// assertion_verifier_single_injection_test.go — инъекция в обе стороны на
// синтетике (Ф13-31): копия сверки под другим именем в пакете полосы —
// красное с координатой; законный близнец — обёртка, ЗОВУЩАЯ проверяющего, —
// молчит и считается вызывающим; псевдоним импорта примитива не прячет копию.
package check_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/check"
	"github.com/PRO-Robotech/kaname/internal/testsupport/platformtree"
)

const avHome = `package webauthnverify
import "crypto/ecdsa"
func verifySignature(k *ecdsa.PublicKey, h, sig []byte) bool { return ecdsa.VerifyASN1(k, h, sig) }
func VerifyAssertion() {}`

func TestAssertionVerifierInjection_CopyIsFoundTwinIsSilent(t *testing.T) {
	t.Parallel()
	twin := `package humansession
import wv "github.com/PRO-Robotech/kaname/internal/webauthnverify"
func (uc *AccessKeyLoginUseCase) Execute() { wv.VerifyAssertion() }`
	copyOf := `package humansession
import sig "crypto/ecdsa"
func checkLoginAssertion(k *sig.PublicKey, h, s []byte) bool { return sig.VerifyASN1(k, h, s) }`

	findings, c, err := check.JudgeAssertionVerifiers(check.TreeCorpus{
		"internal/webauthnverify/verify.go":                         avHome,
		"internal/apps/kaname/api/humansession/access_key_login.go": twin,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 || len(c.Declarations) != 1 || len(c.Callers) != 1 {
		t.Fatalf("законный близнец обязан молчать и считаться вызывающим: находки %v, перепись %+v", findings, c)
	}

	findings, _, err = check.JudgeAssertionVerifiers(check.TreeCorpus{
		"internal/webauthnverify/verify.go":                   avHome,
		"internal/apps/kaname/api/humansession/copy_of_it.go": copyOf,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || !strings.Contains(findings[0], "internal/apps/kaname/api/humansession/copy_of_it.go:3") ||
		!strings.Contains(findings[0], "checkLoginAssertion") {
		t.Fatalf("копия сверки под псевдонимом обязана краснеть с координатой: %v", findings)
	}

	_, c, err = check.JudgeAssertionVerifiers(check.TreeCorpus{"internal/webauthnverify/verify.go": `package webauthnverify`})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Declarations) != 0 {
		t.Fatalf("дом без сверки — объявлений ноль, пробе ответить «предмета нет»: %+v", c)
	}
}

func TestAssertionVerifierInjection_IoriHistoryProofIsScopedToItsMessage(t *testing.T) {
	t.Parallel()
	const rel = "internal/iorihistory/client.go"
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root, err := platformtree.ModuleRootFrom(wd)
	if err != nil {
		t.Fatal(err)
	}
	source, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatal(err)
	}
	body := string(source)
	judge := func(t *testing.T, candidate string, wantFindings, wantIori int) {
		t.Helper()
		findings, c, err := check.JudgeAssertionVerifiers(check.TreeCorpus{
			"internal/webauthnverify/verify.go": avHome,
			rel:                                 candidate,
		})
		if err != nil {
			t.Fatal(err)
		}
		if c.Files != 2 || len(c.Declarations) != 1 || len(c.IoriHistoryProofs) != wantIori || len(findings) != wantFindings {
			t.Fatalf("находки %v, перепись %+v", findings, c)
		}
		if wantFindings == 1 && (!strings.Contains(findings[0], rel+":") || !strings.Contains(findings[0], "ed25519.Verify")) {
			t.Fatalf("не названа координата второй сверки: %v", findings)
		}
	}

	judge(t, body, 0, 1)
	t.Run("assertion verifier beside the owner proof", func(t *testing.T) {
		judge(t, body+`
func verifyAccessKey(key ed25519.PublicKey, authData []byte, clientDataHash [32]byte, signature []byte) bool {
	message := append(append([]byte(nil), authData...), clientDataHash[:]...)
	return ed25519.Verify(key, message, signature)
}
`, 1, 1)
	})

	const prefixCheck = "bytes.HasPrefix(message, []byte(signatureScope+`{\"`))"
	const returnStart = "return fence, err == nil &&"
	const verifyCall = "ed25519.Verify(key, message, signature)"
	t.Run("proof inside a function literal", func(t *testing.T) {
		proof := returnStart + " " + prefixCheck + " &&\n\t\t" + verifyCall
		if strings.Count(body, proof) != 1 {
			t.Fatal("точка проверки подписанного конверта должна быть одна")
		}
		closure := "return func() (Fence, bool) {\n\t" + proof + "\n\t}()"
		judge(t, strings.Replace(body, proof, closure, 1), 1, 0)
	})
	t.Run("proof inside a method", func(t *testing.T) {
		const signature = "func verify(query challenge,"
		if strings.Count(body, signature) != 1 {
			t.Fatal("объявление функции должно быть одно")
		}
		judge(t, strings.Replace(body, signature, "func (Client) verify(query challenge,", 1), 1, 0)
	})
	t.Run("ambiguous qualifier anywhere in the file", func(t *testing.T) {
		judge(t, body+"\nfunc marker[bytes any]() {}\n", 1, 0)
	})
	for _, tc := range []struct {
		name, before, after string
		wantIori            int
	}{
		{
			name: "unguarded call in the same function", before: returnStart,
			after:    "_ = ed25519.Verify(key, body, signature)" + "\n\t" + returnStart,
			wantIori: 1,
		},
		{
			name: "different signed bytes", before: verifyCall,
			after: "ed25519.Verify(key, body, signature)",
		},
		{
			name: "bypassable prefix check", before: prefixCheck,
			after: "(" + prefixCheck + " || err == nil)",
		},
		{
			name: "prefix ends before the flags byte", before: prefixCheck,
			after: "bytes.HasPrefix(message, []byte(signatureScope+`{`))",
		},
		{
			name: "shadowed bytes import", before: returnStart,
			after: "bytes := struct{ HasPrefix func([]byte, []byte) bool }{func([]byte, []byte) bool { return false }}" + "\n\t" + returnStart,
		},
		{
			name: "shadowed domain constant", before: returnStart,
			after: "signatureScope := \"different protocol\"" + "\n\t" + returnStart,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if strings.Count(body, tc.before) != 1 {
				t.Fatalf("точка инъекции должна быть одна: %q", tc.before)
			}
			judge(t, strings.Replace(body, tc.before, tc.after, 1), 1, tc.wantIori)
		})
	}
}
