// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"sync"
	"sync/atomic"
)

// ridArrival обозначает наблюдаемую границу производственного кода. Контроллер должен
// получить все ожидаемые сигналы достижения до освобождения конкурентных попыток; истёкшее
// время не заменяет доказательства прибытия обоих настоящих исполнителей.
type ridArrival struct {
	Boundary    string
	Writer      int64
	OperationID string
}
type ridBarrier struct {
	arrivals chan ridArrival
	release  chan struct{}
	once     sync.Once
}

func newRIDBarrier(participants int) *ridBarrier {
	if participants < 1 {
		panic("RID barrier requires actual participants")
	}
	return &ridBarrier{arrivals: make(chan ridArrival, participants), release: make(chan struct{})}
}
func (b *ridBarrier) arrive(ctx context.Context, arrival ridArrival) error {
	select {
	case b.arrivals <- arrival:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-b.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (b *ridBarrier) await(ctx context.Context, count int) ([]ridArrival, error) {
	var got []ridArrival
	for len(got) < count {
		select {
		case a := <-b.arrivals:
			got = append(got, a)
		case <-ctx.Done():
			return got, ctx.Err()
		}
	}
	return got, nil
}
func (b *ridBarrier) open() { b.once.Do(func() { close(b.release) }) }

// Count actual attempts after Operation creation and before the protected writer.
func observeRIDWriterArrivals(observe func(context.Context, int64) error) func(context.Context) error {
	var arrivals atomic.Int64
	return func(ctx context.Context) error {
		return observe(ctx, arrivals.Add(1))
	}
}
