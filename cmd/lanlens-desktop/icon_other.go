//go:build desktop && !windows && !linux

package main

import "unsafe"

// macOS takes the Dock icon from the app bundle (Contents/Resources/LANLens.icns).
func setWindowIcon(unsafe.Pointer) {}
