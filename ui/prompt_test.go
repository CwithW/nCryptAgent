package ui

import (
	"runtime"
	"testing"
	"time"

	"github.com/lxn/win"
	"golang.org/x/sys/windows"
)

func testWindow(t *testing.T, owner win.HWND) win.HWND {
	t.Helper()
	style := uint32(win.WS_OVERLAPPEDWINDOW)
	if owner != 0 {
		style = win.WS_POPUP | win.WS_CAPTION
	}
	hwnd := win.CreateWindowEx(win.WS_EX_TOOLWINDOW, windows.StringToUTF16Ptr("STATIC"), nil,
		style, -30000, -30000, 100, 100, owner, 0, 0, nil)
	if hwnd == 0 {
		t.Fatal("could not create test window")
	}
	return hwnd
}

func TestTrayActivationTargetsOwnedPopup(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	owner := testWindow(t, 0)
	defer win.DestroyWindow(owner)
	raise(owner)
	popup := testWindow(t, owner)
	defer win.DestroyWindow(popup)
	win.ShowWindow(popup, win.SW_SHOWNOACTIVATE)
	raise(owner)
	if win.GetActiveWindow() != popup || win.GetFocus() != popup {
		t.Fatalf("owner=%x popup=%x active=%x focus=%x foreground=%x", owner, popup, win.GetActiveWindow(), win.GetFocus(), win.GetForegroundWindow())
	}
}

func TestDelayedAuthorizationPopup(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	owner := testWindow(t, 0)
	defer win.DestroyWindow(owner)
	var window ManageKeysWindow
	p := &window.prompt
	hadForeground := p.begin(owner)
	defer p.end(owner)
	p.focusPopup(owner)
	if p.focusUntil.IsZero() {
		t.Fatal("stopped waiting before the provider opened its window")
	}
	popup := testWindow(t, owner)
	defer win.DestroyWindow(popup)
	win.EnableWindow(owner, false)
	defer win.EnableWindow(owner, true)
	win.ShowWindow(popup, win.SW_SHOWNOACTIVATE)
	var msg win.MSG
	deadline := time.Now().Add(2 * time.Second)
	for !win.PeekMessage(&msg, owner, win.WM_TIMER, win.WM_TIMER, win.PM_REMOVE) {
		if time.Now().After(deadline) {
			t.Fatal("missing authorization window timer")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if msg.WParam != promptTimer {
		t.Fatalf("unexpected timer: %d", msg.WParam)
	}
	window.WndProc(owner, msg.Message, msg.WParam, msg.LParam)
	t.Logf("owner=%x popup=%x active=%x focus=%x foreground=%x", owner, popup, win.GetActiveWindow(), win.GetFocus(), win.GetForegroundWindow())
	if win.GetActiveWindow() != popup || win.GetFocus() != popup || !p.focusUntil.IsZero() {
		t.Fatal("delayed popup did not receive keyboard focus exactly once")
	}
	if !hadForeground && win.GetForegroundWindow() != popup {
		t.Skip("Windows denied foreground activation on this desktop")
	}
	if win.GetForegroundWindow() != popup {
		t.Fatal("the foreground did not transfer to the popup")
	}
}

func TestPromptStopsWaitingOnAppSwitchOrTimeout(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	owner := testWindow(t, 0)
	defer win.DestroyWindow(owner)
	var p promptState
	p.begin(owner)
	defer p.end(owner)
	popup := testWindow(t, owner)
	defer win.DestroyWindow(popup)
	win.ShowWindow(popup, win.SW_SHOWNOACTIVATE)
	other := testWindow(t, 0)
	defer win.DestroyWindow(other)
	raise(other)
	if win.GetForegroundWindow() != other {
		t.Skip("Windows denied the foreground switch on this desktop")
	}
	p.focusPopup(owner)
	if win.GetForegroundWindow() != other || !p.focusUntil.IsZero() {
		t.Fatal("activation should stop after switching windows")
	}
	p.initialForeground = win.GetForegroundWindow()
	p.focusUntil = time.Now().Add(-time.Second)
	p.focusPopup(owner)
	if win.GetActiveWindow() == popup || !p.focusUntil.IsZero() {
		t.Fatal("expired timer activated the popup")
	}
}

func TestOverlappingPromptPlacement(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	hwnd := testWindow(t, 0)
	defer win.DestroyWindow(hwnd)
	var p promptState
	for _, state := range []int32{win.SW_HIDE, win.SW_SHOWNOACTIVATE, win.SW_SHOWMINNOACTIVE} {
		win.ShowWindow(hwnd, state)
		p.begin(hwnd)
		p.begin(hwnd)
		p.end(hwnd)
		if !win.IsWindowVisible(hwnd) || win.IsIconic(hwnd) {
			t.Fatalf("state %d: window unavailable during second prompt", state)
		}
		p.end(hwnd)
		if win.IsWindowVisible(hwnd) != (state != win.SW_HIDE) || win.IsIconic(hwnd) != (state == win.SW_SHOWMINNOACTIVE) {
			t.Fatalf("state %d was not restored", state)
		}
	}
}
