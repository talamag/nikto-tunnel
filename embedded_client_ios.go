//go:build ios && cgo

package main

/*
#include <stddef.h>
*/
import "C"

import (
	"sync"
	"unsafe"
)

var iosClient struct {
	sync.Mutex
	active *embeddedClient
}

func copyBridgeError(dst *C.char, size C.size_t, message string) {
	if dst == nil || size == 0 || size > 4096 {
		return
	}
	buf := unsafe.Slice((*byte)(unsafe.Pointer(dst)), int(size))
	n := copy(buf[:len(buf)-1], message)
	buf[n] = 0
}

//export NiktoStart
func NiktoStart(endpoint, key, caPEM, mode, localPassword, errBuf *C.char, errSize C.size_t) C.int {
	iosClient.Lock()
	defer iosClient.Unlock()
	if iosClient.active != nil {
		copyBridgeError(errBuf, errSize, "A client is already running.")
		return 0
	}
	client, err := startEmbeddedClient(C.GoString(endpoint), C.GoString(key), C.GoString(caPEM), C.GoString(mode), C.GoString(localPassword))
	if err != nil {
		copyBridgeError(errBuf, errSize, err.Error())
		return 0
	}
	iosClient.active = client
	return C.int(client.address.Port)
}

//export NiktoStop
func NiktoStop() {
	iosClient.Lock()
	defer iosClient.Unlock()
	if iosClient.active != nil {
		iosClient.active.stop()
		iosClient.active = nil
	}
}
