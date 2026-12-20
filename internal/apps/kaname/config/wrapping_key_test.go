// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// wrapping_key_test.go — F1-09: ручка ключа ОБЁРТКИ приватной половины.
//
// Ручка та же, что была; сменился её смысл, и вместе со смыслом у неё снова
// появился потребитель — ключница. Проба утверждает обе половины: страж
// отвергает старт без годной ручки И пропускает с годной.
// Команда из инструкции проверяется вместе с рабочим резолвером ниже.

package config

import (
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/keywrap"
	"github.com/PRO-Robotech/kaname/internal/testsupport/platformtree"
)

func TestInstallationContractWrappingKey(t *testing.T) {
	// Инструкцию читаем как данные. Ни одна строка из Markdown не попадает в shell.
	read := func(t *testing.T, path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(string(data), "\r\n", "\n")
	}
	const command = "openssl rand -hex 32"
	install := read(t, platformtree.RequirePath(t, "services/iam/INSTALL.md"))
	if !strings.Contains(install, `export KANAME_JWKS_ENC_KEY="$(`+command+`)"`) {
		t.Fatal("в INSTALL.md отсутствует команда создания ключа обёртки")
	}
	raw, err := exec.CommandContext(t.Context(), "openssl", "rand", "-hex", "32").Output()
	if err != nil {
		t.Fatalf("создание временного ключа обёртки: %v", err)
	}
	cfg := AuthNConfig{JWKSEncryptionKeyHex: strings.TrimSpace(string(raw))}
	keys, err := cfg.ResolveJWKSEncryptionKeys()
	if err != nil || len(keys) != 1 || len(keys[0]) != keywrap.KeySize {
		t.Fatal("резолвер не принял ключ, созданный по инструкции")
	}

	if dir, supplied := os.LookupEnv("KANAME_CONSUMER_DIR"); supplied {
		t.Run("consumer", func(t *testing.T) {
			if !filepath.IsAbs(dir) {
				t.Fatal("нужен абсолютный путь к экспорту")
			}
			doc := read(t, filepath.Join(dir, "README.md"))
			header := regexp.MustCompile(`(?m)^#{1,6}[ \t]+Sealed-secret integration[ \t]*$`)
			section := header.Split(doc, -1)
			if len(section) != 2 {
				t.Fatal("ожидается один раздел Sealed-secret integration")
			}
			body := regexp.MustCompile(`(?m)^#{1,6}[ \t]+`).Split(section[1], 2)[0]
			if !regexp.MustCompile(`(?m)^[ \t]*(?:openssl rand -hex 32|(?:export )?KANAME_JWKS_ENC_KEY="\$\(openssl rand -hex 32\)")[ \t]*$`).MatchString(body) {
				t.Fatal("команда выпуска ключа в инструкции подчарта расходится с INSTALL.md")
			}
		})
	}
}

func TestF1_09_WrappingKeyGuardRefusesAndAdmits(t *testing.T) {
	const goodHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

	// Форма ручки и размер ключа обёртки — ОДНА величина, а не две похожие.
	// Расхождение здесь означало бы, что страж пропускает то, чем обернуть
	// нельзя, и узналось бы это на первом порождении ключа.
	raw, err := hex.DecodeString(goodHex)
	if err != nil {
		t.Fatalf("контроль пробы сам неверен: %v", err)
	}
	if len(raw) != keywrap.KeySize {
		t.Fatalf("страж требует %d байт, обёртка — %d: два места об одном предмете", len(raw), keywrap.KeySize)
	}
	if _, err := keywrap.New(raw); err != nil {
		t.Fatalf("ключ, который страж считает годным, обёрткой не принимается: %v", err)
	}

	for name, val := range map[string]string{
		"пусто":         "",
		"не hex":        "zzzz",
		"короче нормы":  "00010203",
		"длиннее нормы": goodHex + "00",
	} {
		cfg := AuthNConfig{JWKSEncryptionKeyHex: val, JWKSEncryptionKeyHexEnv: "KANAME_JWKS_ENC_KEY_ABSENT_FOR_TEST"}
		_, err := cfg.ResolveJWKSEncryptionKeys()
		if err == nil {
			t.Fatalf("%s: негодная ручка принята — старт обязан отвергаться", name)
		}
		if !strings.Contains(err.Error(), "authn.jwks-encryption-key-hex") {
			t.Fatalf("%s: отказ обязан называть ручку: %v", name, err)
		}
		// И НИКОГДА — значение: текст отказа читает оператор, и он не обязан
		// становиться носителем секрета.
		if val != "" && strings.Contains(err.Error(), val) {
			t.Fatalf("%s: отказ вынес значение секрета наружу: %v", name, err)
		}
	}

	// Положительный контроль — с годной по длине ручкой резолв проходит. Без
	// него отрицания выше зелены на страже, не пускающем никого.
	cfg := AuthNConfig{JWKSEncryptionKeyHex: goodHex}
	keys, err := cfg.ResolveJWKSEncryptionKeys()
	if err != nil {
		t.Fatalf("годная ручка отвергнута: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("одиночная ручка дала %d ключей вместо одного", len(keys))
	}
	if len(keys[0]) != keywrap.KeySize {
		t.Fatalf("резолв вернул %d байт вместо %d", len(keys[0]), keywrap.KeySize)
	}
}
