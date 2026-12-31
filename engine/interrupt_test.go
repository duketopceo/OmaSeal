package main

import (
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestWatchTestInterruptFirstSignalStopsSweep(t *testing.T) {
	sig := make(chan os.Signal, 2)
	done := make(chan struct{})
	returned := make(chan struct{})
	forced := make(chan int, 1)
	var interrupted atomic.Bool
	go func() {
		watchTestInterrupt(sig, &interrupted, done, func(code int) { forced <- code })
		close(returned)
	}()

	sig <- os.Interrupt
	deadline := time.Now().Add(time.Second)
	for !interrupted.Load() {
		if time.Now().After(deadline) {
			t.Fatal("first signal did not interrupt")
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case code := <-forced:
		t.Fatalf("first signal force-exited with %d", code)
	default:
	}
	close(done)
	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("watcher did not return after normal completion")
	}
}

func TestWatchTestInterruptSecondSignalForceExits(t *testing.T) {
	sig := make(chan os.Signal, 2)
	done := make(chan struct{})
	forced := make(chan int, 1)
	var interrupted atomic.Bool
	go watchTestInterrupt(sig, &interrupted, done, func(code int) { forced <- code })

	sig <- syscall.SIGTERM
	sig <- syscall.SIGINT
	select {
	case code := <-forced:
		if code != 130 {
			t.Fatalf("force exit code = %d, want 130", code)
		}
	case <-time.After(time.Second):
		t.Fatal("second signal did not force exit")
	}
}

func TestWatchTestInterruptIgnoresSignalsAfterCompletion(t *testing.T) {
	sig := make(chan os.Signal, 2)
	done := make(chan struct{})
	close(done)
	var interrupted atomic.Bool
	forced := make(chan int, 1)
	watchTestInterrupt(sig, &interrupted, done, func(code int) { forced <- code })
	if interrupted.Load() {
		t.Fatal("completed sweep was marked interrupted")
	}
	select {
	case code := <-forced:
		t.Fatalf("completed sweep force-exited with %d", code)
	default:
	}
}
