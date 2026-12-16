package ui

import (
	"runtime"
	"testing"

	"github.com/lxn/win"
	"golang.org/x/sys/windows"
)

func TestOverlappingPromptPlacement(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	hwnd := win.CreateWindowEx(win.WS_EX_TOOLWINDOW, windows.StringToUTF16Ptr("STATIC"), nil,
		win.WS_OVERLAPPEDWINDOW, -30000, -30000, 100, 100, 0, 0, 0, nil)
	if hwnd == 0 {
		t.Fatal("could not create test window")
	}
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
