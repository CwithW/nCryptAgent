package ui

import (
	"time"
	"unsafe"

	"github.com/lxn/win"
	"golang.org/x/sys/windows"
)

const promptTimer = 0x353

// Only the window thread accesses this state. Overlapping prompts share
// the original placement until the last provider finishes.
type promptState struct {
	active            int
	hidden, minimized bool
	previous          win.HWND
	focusUntil        time.Time
	initialForeground win.HWND
}

func (p *promptState) begin(hwnd win.HWND) bool {
	p.active++
	if p.active == 1 {
		p.hidden = !win.IsWindowVisible(hwnd)
		p.minimized = win.IsIconic(hwnd)
		p.previous = win.GetForegroundWindow()
	}
	if p.active == 1 || !win.IsWindowVisible(hwnd) || win.IsIconic(hwnd) {
		raise(hwnd)
		// NCrypt and WebAuthn create the dialog after this message returns.
		p.initialForeground = win.GetForegroundWindow()
		if p.initialForeground == hwnd || p.initialForeground == p.previous || p.initialForeground == 0 {
			p.focusUntil = time.Now().Add(3 * time.Second)
			win.SetTimer(hwnd, promptTimer, 75, 0)
		}
	}
	return ownsForeground(hwnd)
}

var sendMessageTimeout = windows.NewLazySystemDLL("user32.dll").NewProc("SendMessageTimeoutW")

// Retry only the initial tray activation, never a later user-initiated switch.
// Keep input queues separate while the user interacts with the provider.
func retryTrayActivation(hwnd, foreground win.HWND) {
	if foreground == 0 || foreground == hwnd || !win.IsWindowEnabled(hwnd) {
		return
	}
	uiThread := win.GetCurrentThreadId()
	other := win.GetWindowThreadProcessId(foreground, nil)
	if other == 0 || other == uiThread {
		return
	}
	// Do not couple the UI to a foreground thread that is not responding.
	const abortIfHung = 0x0002
	ok, _, _ := sendMessageTimeout.Call(uintptr(foreground), win.WM_NULL, 0, 0, abortIfHung, 100, 0)
	if ok == 0 || win.GetForegroundWindow() != foreground {
		return
	}
	if win.AttachThreadInput(int32(uiThread), int32(other), true) {
		defer win.AttachThreadInput(int32(uiThread), int32(other), false)
		win.SetForegroundWindow(hwnd)
	}
}

func (p *promptState) focusPopup(hwnd win.HWND) {
	current := win.GetForegroundWindow()
	// There may temporarily be no foreground window while the provider
	// disables its owner and creates a modal dialog.
	switched := current != 0 && current != hwnd && current != p.initialForeground
	if switched || time.Now().After(p.focusUntil) || !win.IsWindowVisible(hwnd) || win.IsIconic(hwnd) {
		p.stopFocusTimer(hwnd)
		return
	}
	if popup := enabledPopup(hwnd); popup != 0 {
		p.stopFocusTimer(hwnd)
		if current != popup {
			activate(popup)
		}
	}
}

func (p *promptState) stopFocusTimer(hwnd win.HWND) {
	win.KillTimer(hwnd, promptTimer)
	p.focusUntil = time.Time{}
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
	p.stopFocusTimer(hwnd)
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
