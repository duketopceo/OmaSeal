package main

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

func TestDesktopKeyringConnectDeadline(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix session bus")
	}
	// Stall authentication on a private socket, never the desktop's session bus.
	dir, err := os.MkdirTemp("/tmp", "oma-bus-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "bus")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path="+path)
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := unlockDesktopKeyring(ctx); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Second {
		t.Fatalf("connect did not respect request deadline: %v after %v", err, time.Since(start))
	}
}

// A Secret Service peer on a disposable bus. No keyring or real prompt is used.
type desktopKeyringPeer struct {
	conn      *dbus.Conn
	started   chan struct{}
	dismissed chan struct{}
	approve   bool
}

const testDesktopPrompt = dbus.ObjectPath("/org/freedesktop/secrets/prompt/42")

func (p *desktopKeyringPeer) Unlock(_ []dbus.ObjectPath) ([]dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	return nil, testDesktopPrompt, nil
}

func (p *desktopKeyringPeer) Prompt(_ string) *dbus.Error {
	close(p.started)
	if p.approve {
		if err := p.conn.Emit(testDesktopPrompt, "org.freedesktop.Secret.Prompt.Completed", false, dbus.MakeVariant([]dbus.ObjectPath{"/org/freedesktop/secrets/collection/login"})); err != nil {
			return dbus.MakeFailedError(err)
		}
	}
	return nil
}

func (p *desktopKeyringPeer) Dismiss() *dbus.Error {
	close(p.dismissed)
	return nil
}

func TestDesktopKeyringStalledUnlock(t *testing.T) {
	bus := newSvcTestBus(t)
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", bus.addr)
	conn := bus.connect(t)
	if err := svcClaimName(conn); err != nil {
		t.Fatal(err)
	}
	started, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	methods := map[string]any{"Unlock": func(_ []dbus.ObjectPath) ([]dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
		close(started)
		<-release
		return nil, "/", nil
	}}
	if err := conn.ExportMethodTable(methods, svcBasePath, "org.freedesktop.Secret.Service"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- unlockDesktopKeyring(ctx) }()
	select {
	case <-started:
		cancel()
	case <-ctx.Done():
		t.Fatal("Unlock was never called")
	}
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("Unlock ignored cancellation")
	}
}

func TestDesktopKeyringPrompt(t *testing.T) {
	for _, approve := range []bool{false, true} {
		bus := newSvcTestBus(t)
		t.Setenv("DBUS_SESSION_BUS_ADDRESS", bus.addr)
		peer := &desktopKeyringPeer{bus.connect(t), make(chan struct{}), make(chan struct{}), approve}
		if err := svcClaimName(peer.conn); err != nil {
			t.Fatal(err)
		}
		if err := peer.conn.Export(peer, svcBasePath, "org.freedesktop.Secret.Service"); err != nil {
			t.Fatal(err)
		}
		if err := peer.conn.Export(peer, testDesktopPrompt, "org.freedesktop.Secret.Prompt"); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		t.Cleanup(cancel)
		done := make(chan error, 1)
		go func() { done <- unlockDesktopKeyring(ctx) }()
		select {
		case <-peer.started:
		case <-ctx.Done():
			t.Fatal("prompt never opened")
		}
		if !approve {
			cancel()
		}
		select {
		case err := <-done:
			if approve && err != nil || !approve && !errors.Is(err, context.Canceled) {
				t.Fatalf("approve=%v: %v", approve, err)
			}
		case <-time.After(time.Second):
			t.Fatal("unlock exceeded request cancellation")
		}
		if !approve {
			select {
			case <-peer.dismissed:
			case <-time.After(time.Second):
				t.Fatal("pending prompt was not dismissed")
			}
		}
	}
}
