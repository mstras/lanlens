//go:build desktop && windows

package main

import (
	"syscall"
	"unsafe"
)

// appID matches the AppUserModelID on the installer's shortcuts, so the running window,
// the Start menu entry and a pinned taskbar icon are one and the same app.
const appID = "LANLens.Desktop"

func init() {
	p, err := syscall.UTF16PtrFromString(appID)
	if err == nil {
		syscall.NewLazyDLL("shell32.dll").NewProc("SetCurrentProcessExplicitAppUserModelID").Call(uintptr(unsafe.Pointer(p)))
	}
}

// The icon itself is compiled into the .exe (winres/, resource ID 32512 = IDI_APPLICATION,
// which webview uses for the window class). This also sets it on the window directly, so
// the taskbar and Alt-Tab pick up crisp small and large sizes.
func setWindowIcon(hwnd unsafe.Pointer) {
	if hwnd == nil {
		return
	}
	user32 := syscall.NewLazyDLL("user32.dll")
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	loadImage := user32.NewProc("LoadImageW")
	sendMessage := user32.NewProc("SendMessageW")
	getSystemMetrics := user32.NewProc("GetSystemMetrics")
	getModuleHandle := kernel32.NewProc("GetModuleHandleW")
	const (
		imageIcon  = 1
		wmSetIcon  = 0x0080
		iconSmall  = 0
		iconBig    = 1
		smCxIcon   = 11
		smCxSmIcon = 49
		idiAppIcon = 32512
		lrShared   = 0x8000
	)
	hinst, _, _ := getModuleHandle.Call(0)
	for _, which := range []struct{ msg, metric uintptr }{{iconBig, smCxIcon}, {iconSmall, smCxSmIcon}} {
		size, _, _ := getSystemMetrics.Call(which.metric)
		h, _, _ := loadImage.Call(hinst, idiAppIcon, imageIcon, size, size, lrShared)
		if h != 0 {
			sendMessage.Call(uintptr(hwnd), wmSetIcon, which.msg, h)
		}
	}
}
