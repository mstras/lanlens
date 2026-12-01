//go:build !desktop

package main

import "fmt"

func main() {
	fmt.Println("build the desktop app with: CGO_ENABLED=1 go build -tags desktop ./cmd/lanlens-desktop")
}
