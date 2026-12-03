//go:build desktop && linux

package main

/*
#cgo pkg-config: gtk+-3.0
#include <stdlib.h>
#include <gtk/gtk.h>

static void lanlens_set_icon(void *win, const unsigned char *data, gsize len) {
	GInputStream *in = g_memory_input_stream_new_from_data(data, len, NULL);
	GdkPixbuf *pb = gdk_pixbuf_new_from_stream(in, NULL, NULL);
	if (pb) {
		gtk_window_set_icon(GTK_WINDOW(win), pb);
		gtk_window_set_default_icon(pb);
		g_object_unref(pb);
	}
	g_object_unref(in);
}
*/
import "C"

import (
	_ "embed"
	"unsafe"
)

//go:embed winres/icon.png
var iconPNG []byte

// Window managers without a .desktop entry for LANLens use the window's own icon.
func setWindowIcon(win unsafe.Pointer) {
	if win == nil || len(iconPNG) == 0 {
		return
	}
	data := C.CBytes(iconPNG)
	defer C.free(data)
	C.lanlens_set_icon(win, (*C.uchar)(data), C.gsize(len(iconPNG)))
}
