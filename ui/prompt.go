package ui

import (
	"unsafe"

	"github.com/lxn/win"
	"golang.org/x/sys/windows"
)

// Only the window thread accesses this state. Overlapping prompts share
// the original placement until the last provider finishes.
type promptState struct {
	active            int
	hidden, minimized bool
	previous          win.HWND
}

func (p *promptState) begin(hwnd win.HWND) bool {
	p.active++
	if p.active == 1 {
		p.hidden = !win.IsWindowVisible(hwnd)
		p.minimized = win.IsIconic(hwnd)
		p.previous = win.GetForegroundWindow()
	}
	if !ownsForeground(hwnd) || win.IsIconic(hwnd) || !win.IsWindowVisible(hwnd) {
		raise(hwnd)
	}
	return ownsForeground(hwnd)
}

func ownsForeground(hwnd win.HWND) bool {
	current := win.GetForegroundWindow()
	return current == hwnd || win.GetAncestor(current, win.GA_ROOTOWNER) == hwnd
}

func (p *promptState) end(hwnd win.HWND) {
	if p.active == 0 {
		return
	}
	p.active--
	if p.active != 0 {
		return
	}
	// Don't steal focus if the user has switched to another application.
	if ownsForeground(hwnd) && p.previous != hwnd && win.IsWindowVisible(p.previous) && !win.IsIconic(p.previous) {
		win.SetForegroundWindow(p.previous)
	}
	if p.hidden {
		win.ShowWindow(hwnd, win.SW_HIDE)
	} else if p.minimized && win.IsWindowVisible(hwnd) {
		win.ShowWindow(hwnd, win.SW_SHOWMINNOACTIVE)
	}
}

var flashWindowEx = windows.NewLazySystemDLL("user32.dll").NewProc("FlashWindowEx")

func flashTaskbar(hwnd win.HWND) {
	const flashTray = 2
	info := struct {
		size                  uint32
		window                win.HWND
		flags, count, timeout uint32
	}{window: hwnd, flags: flashTray, count: 3}
	info.size = uint32(unsafe.Sizeof(info))
	flashWindowEx.Call(uintptr(unsafe.Pointer(&info)))
}
