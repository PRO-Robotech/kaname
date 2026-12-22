// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Пакет installruntime запускает штатный исполняемый файл Kaname для приёмки
// установки. Он не подставляет идентичность, умолчания конфигурации, базу данных или обход
// TLS. Фикстура должна подготовить их существующими механизмами стенда.
package installruntime

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

type Input struct {
	Binary               string
	ExpectedBinarySHA256 string
	ConfigFile           string
	Environment          []string
	EvidenceDir          string
}

type Process struct {
	cmd          *exec.Cmd
	done         chan struct{}
	mu           sync.Mutex
	err          error
	BinarySHA256 string
	ConfigSHA256 string
	StdoutPath   string
	StderrPath   string
}

// Start вызывает существующую команду serve. Окружение явно, чтобы ранее
// работавшая фикстура не могла незаметно подставить другое удостоверение или DSN.
// ctx — настоящий срок процесса; отмена завершает процесс, а не служит
// лишь метаданными в файле доказательства.
func Start(ctx context.Context, in Input) (*Process, error) {
	if !filepath.IsAbs(in.Binary) || !filepath.IsAbs(in.ConfigFile) || !filepath.IsAbs(in.EvidenceDir) {
		return nil, errors.New("runtime fixture requires absolute binary, config and evidence paths")
	}
	f, err := os.Open(in.Binary) // #nosec G304 -- абсолютный путь исполняемого файла задаёт фикстура; его байты хешируются до запуска.
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	_, err = io.Copy(h, f)
	err = errors.Join(err, f.Close())
	if err != nil {
		return nil, err
	}
	digest := hex.EncodeToString(h.Sum(nil))
	config, err := os.ReadFile(in.ConfigFile) // #nosec G304 -- абсолютный путь профиля принадлежит фикстуре, байты связаны с квитанцией процесса.
	if err != nil {
		return nil, err
	}
	configDigest := sha256.Sum256(config)
	if in.ExpectedBinarySHA256 != "" && digest != in.ExpectedBinarySHA256 {
		return nil, errors.New("serve executable differs from frozen artifact before launch")
	}
	if err := os.Mkdir(in.EvidenceDir, 0700); err != nil {
		return nil, err
	}
	p := &Process{done: make(chan struct{}), BinarySHA256: digest, ConfigSHA256: hex.EncodeToString(configDigest[:]),
		StdoutPath: filepath.Join(in.EvidenceDir, "stdout.jsonl"), StderrPath: filepath.Join(in.EvidenceDir, "stderr.jsonl")}
	out, err := os.OpenFile(p.StdoutPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	errout, err := os.OpenFile(p.StderrPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, errors.Join(err, out.Close())
	}
	p.cmd = exec.CommandContext(ctx, in.Binary, "serve") // #nosec G204 -- абсолютный путь задаёт вызывающая фикстура, argv постоянен и оболочка не используется.
	p.cmd.Dir = in.EvidenceDir
	p.cmd.Env = append(append([]string{}, in.Environment...), "KANAME_CONFIG_PATH="+in.ConfigFile)
	p.cmd.Stdout, p.cmd.Stderr = out, errout
	if err := p.cmd.Start(); err != nil {
		return nil, errors.Join(err, out.Close(), errout.Close())
	}
	identity, _ := json.Marshal(map[string]any{"pid": p.cmd.Process.Pid, "binarySHA256": digest, "configSHA256": p.ConfigSHA256})
	if err := os.WriteFile(filepath.Join(in.EvidenceDir, "process.json"), identity, 0600); err != nil {
		_ = p.cmd.Process.Kill()
		_ = p.cmd.Wait()
		return nil, errors.Join(err, out.Close(), errout.Close())
	}
	go func() {
		err := errors.Join(p.cmd.Wait(), out.Close(), errout.Close())
		terminal, _ := json.Marshal(map[string]any{"pid": p.cmd.Process.Pid, "exited": true, "exitCode": p.cmd.ProcessState.ExitCode()})
		err = errors.Join(err, os.WriteFile(filepath.Join(in.EvidenceDir, "terminal.json"), terminal, 0600))
		p.mu.Lock()
		p.err = err
		p.mu.Unlock()
		close(p.done)
	}()
	return p, nil
}

type awaitError struct {
	outcome, stage string
	cause          error
}

func (e *awaitError) Error() string {
	return fmt.Sprintf("serve readiness: %s (%s)", e.outcome, e.stage)
}
func (e *awaitError) Unwrap() error { return e.cause }

// AwaitReady требует настоящую пробу слушателя/приложения, переданную
// фикстурой. Готовность после окончания попытки или выхода процесса недействительна.
func (p *Process) AwaitReady(ctx context.Context, probe func(context.Context) error) error {
	if probe == nil {
		return errors.New("readiness probe is required")
	}
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	stage := "not-probed"
	stopped := func() error {
		select {
		case <-p.done:
			return &awaitError{"process-exited", stage, p.ExitError()}
		default:
		}
		if err := ctx.Err(); err != nil {
			outcome := "canceled"
			if errors.Is(err, context.DeadlineExceeded) {
				outcome = "deadline"
			}
			return &awaitError{outcome, stage, err}
		}
		return nil
	}
	for {
		if err := stopped(); err != nil {
			return err
		}
		attempt, cancel := context.WithTimeout(ctx, time.Second)
		err := probe(attempt)
		if err == nil {
			err = attempt.Err()
		}
		cancel()
		if err == nil {
			return stopped()
		}
		stage = "unknown"
		var failed *probeError
		if errors.As(err, &failed) {
			stage = failed.stage
		}
		select {
		case <-ctx.Done():
		case <-p.done:
		case <-ticker.C:
		}
	}
}

func (p *Process) ExitError() error { p.mu.Lock(); defer p.mu.Unlock(); return p.err }

func (p *Process) Wait(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-p.done:
		return p.ExitError()
	}
}

// Stop сохраняет результат производственного плавного завершения; принудительная очистка —
// отказ, а не успешный выход установки.
func (p *Process) Stop(ctx context.Context) error {
	select {
	case <-p.done:
		return p.ExitError()
	default:
	}
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return err
	}
	if err := p.Wait(ctx); err != nil {
		_ = p.cmd.Process.Kill()
		return err
	}
	return nil
}

// Results читает только структурный объект установки, а необработанные журналы остаются
// закрытым доказательством. Сообщения драйвера и значения удостоверений не печатаются
// этим помощником. Вызывающие всё равно проверяют отсутствие точных байтов секретов в ОБОИХ
// необработанных потоках до публикации доказательства.
func (p *Process) Results() ([]json.RawMessage, error) {
	var results []json.RawMessage
	for _, path := range []string{p.StdoutPath, p.StderrPath} {
		f, err := os.Open(path) // #nosec G304 -- пути двух потоков сохранены при запуске собственного процесса фикстуры.
		if err != nil {
			return nil, err
		}
		s := bufio.NewScanner(f)
		s.Buffer(make([]byte, 4096), 1024*1024)
		for s.Scan() {
			var record map[string]json.RawMessage
			if json.Unmarshal(s.Bytes(), &record) == nil && record["installation"] != nil {
				results = append(results, append(json.RawMessage{}, record["installation"]...))
			}
		}
		err = errors.Join(s.Err(), f.Close())
		if err != nil {
			return nil, err
		}
	}
	return results, nil
}
