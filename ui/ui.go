/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019 WireGuard LLC. All Rights Reserved.
 */

package ui

import (
	"fmt"
	"log"
	"ncryptagent/deviceevents"
	"ncryptagent/keyman"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"time"

	"github.com/lxn/walk"
	"github.com/lxn/win"
	"golang.org/x/sys/windows"
)

var noTrayAvailable = false

func RunUI() {
	runtime.LockOSThread()
	windows.SetProcessPriorityBoost(windows.CurrentProcess(), false)
	defer func() {
		if err := recover(); err != nil {
			showErrorCustom(nil, "Panic", fmt.Sprint(err, "\n\n", string(debug.Stack())))
			panic(err)
		}
	}()

	var (
		err  error
		mkw  *ManageKeysWindow
		tray *Tray
	)

	homeDir, err := os.UserConfigDir()
	if err != nil {
		showErrorCustom(nil, "Unable discover home directory", fmt.Sprintf("%s", err))
		return
	}
	configPath := filepath.Join(homeDir, "nCryptAgent/config.json")
	logPath := filepath.Join(homeDir, "nCryptAgent/nCryptAgent.log")

	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0600)
	if err == nil {
		log.Default().SetOutput(f)
	} else {
		log.Printf("Could not open log file, logging to STDOUT")
	}

	km, err := keyman.NewKeyManager(configPath)
	if err != nil {
		showErrorCustom(nil, "Unable to load KeyManager", fmt.Sprintf("%s", err))
		return
	}

	defer km.Close()

	for mkw == nil {
		mkw, err = NewManageKeysWindow(km)
		if err != nil {
			time.Sleep(time.Millisecond * 400)
		}
	}

	for tray == nil {
		tray, err = NewTray(mkw)
		if err != nil {
			time.Sleep(time.Millisecond * 400)
		}
	}

	mkw.tray = tray
	km.SetHwnd(mkw.Handle())
	err = km.Start()
	if err != nil {
		showErrorCustom(nil, "Unable to start KeyManager", fmt.Sprintf("%s", err))
		return
	}

	mkw.ReloadKeys()

	if tray == nil {
		win.ShowWindow(mkw.Handle(), win.SW_MINIMIZE)
	}

	// Setup a chan to receive notification messages
	notifyChan := make(chan keyman.NotifyMsg)
	quitChan := make(chan int)

	go func() {
		for {
			select {
			case v := <-notifyChan:
				icon, _ := loadSystemIcon(v.Icon.DLL, v.Icon.Index, v.Icon.Size)
				tray.ShowCustom(v.Title, v.Message, icon)
			case <-quitChan:
				return
			}
		}
	}()

	km.SetNotifyChan(notifyChan)

	if km.GetUSBEventsEnabled() {
		// register for usb insert/remove events
		err = deviceevents.RegisterDeviceNotification(windows.HWND(mkw.Handle()))
		if err != nil {
			showErrorCustom(nil, "Unable to register for USB events KeyManager", fmt.Sprintf("Inserting/Removing USB will not update available keys: %s", err))
		}
	}

	mkw.Run()
	if tray != nil {
		tray.Dispose()
	}
	mkw.Dispose()
	quitChan <- 0
}

func onQuit() {
	walk.App().Exit(0)
}

func showError(err error, owner walk.Form) bool {
	if err == nil {
		return false
	}

	showErrorCustom(owner, fmt.Sprintf("Error"), err.Error())

	return true
}

func showErrorCustom(owner walk.Form, title, message string) {
	walk.MsgBox(owner, title, message, walk.MsgBoxIconError)
}

func showWarningCustom(owner walk.Form, title, message string) {
	walk.MsgBox(owner, title, message, walk.MsgBoxIconWarning)
}

func raise(hwnd win.HWND) {
	hidden := !win.IsWindowVisible(hwnd)
	previous := win.GetForegroundWindow()
	if win.IsIconic(hwnd) {
		win.ShowWindow(hwnd, win.SW_RESTORE)
	} else if hidden {
		win.ShowWindow(hwnd, win.SW_SHOW)
	}

	if popup := enabledPopup(hwnd); popup != 0 {
		activate(popup)
		return
	}
	activate(hwnd)
	if hidden && win.GetForegroundWindow() == previous {
		retryTrayActivation(hwnd, previous)
	}
	if !ownsForeground(hwnd) && win.IsWindowEnabled(hwnd) {
		// Keep the tray window visible even if Windows denies activation.
		const flags = win.SWP_NOMOVE | win.SWP_NOSIZE | win.SWP_NOACTIVATE
		win.SetWindowPos(hwnd, win.HWND_TOPMOST, 0, 0, 0, 0, flags)
		win.SetWindowPos(hwnd, win.HWND_NOTOPMOST, 0, 0, 0, 0, flags)
	}
}

func enabledPopup(owner win.HWND) win.HWND {
	popup := win.GetWindow(owner, win.GW_ENABLEDPOPUP)
	if popup == 0 || popup == owner || !win.IsWindowVisible(popup) ||
		win.GetWindowLong(popup, win.GWL_EXSTYLE)&win.WS_EX_NOACTIVATE != 0 {
		return 0
	}
	return popup
}

func activate(hwnd win.HWND) {
	win.SetForegroundWindow(hwnd)
	// The provider owns its own input queue and chooses its PIN control.
	if win.GetWindowThreadProcessId(hwnd, nil) == win.GetCurrentThreadId() && win.IsWindowEnabled(hwnd) {
		win.SetActiveWindow(hwnd)
		if win.GetFocus() == 0 {
			win.SetFocus(hwnd)
		}
	}
}
