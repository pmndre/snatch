package main

/*
#include <stdlib.h>
#include <stdint.h>

typedef void (*wg_logger_fn_t)(void *context, int level, const char *msg);

static inline void call_wg_logger(void *context, wg_logger_fn_t fn, int level, const char *msg) {
    if (fn != NULL) {
        fn(context, level, msg);
    }
}
*/
import "C"

import (
	"fmt"
	"math"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

type tunnelEntry struct {
	dev    *device.Device
	logger *device.Logger
}

var (
	loggerMu  sync.RWMutex
	loggerCtx unsafe.Pointer
	loggerFn  C.wg_logger_fn_t

	tunnelsMu sync.Mutex
	tunnels   = make(map[int32]*tunnelEntry)
)

func init() {
	// Keep Go GC footprint small inside macOS NetworkExtension processes.
	debug.SetGCPercent(50)
}

func emitLog(level int, format string, args ...any) {
	loggerMu.RLock()
	ctx := loggerCtx
	fn := loggerFn
	loggerMu.RUnlock()
	if fn == nil {
		return
	}
	msg := fmt.Sprintf(format, args...)
	cmsg := C.CString(msg)
	C.call_wg_logger(ctx, fn, C.int(level), cmsg)
	C.free(unsafe.Pointer(cmsg))
}

func newLogger(tag string) *device.Logger {
	return &device.Logger{
		Verbosef: func(format string, args ...any) {
			emitLog(0, "[%s] "+format, append([]any{tag}, args...)...)
		},
		Errorf: func(format string, args ...any) {
			emitLog(1, "[%s] "+format, append([]any{tag}, args...)...)
		},
	}
}

//export wgSetLogger
func wgSetLogger(context unsafe.Pointer, fn C.wg_logger_fn_t) {
	loggerMu.Lock()
	loggerCtx = context
	loggerFn = fn
	loggerMu.Unlock()
}

//export wgTurnOn
func wgTurnOn(settings *C.char, tunFd C.int32_t) C.int32_t {
	logger := newLogger("wg-go")

	dupFd, err := unix.Dup(int(tunFd))
	if err != nil {
		logger.Errorf("Unable to dup tunnel fd %d: %v", int(tunFd), err)
		return -1
	}
	if err := unix.SetNonblock(dupFd, true); err != nil {
		_ = unix.Close(dupFd)
		logger.Errorf("Unable to set non-blocking mode on tunnel fd: %v", err)
		return -1
	}

	tunFile := os.NewFile(uintptr(dupFd), "/dev/tun")
	tunDev, err := tun.CreateTUNFromFile(tunFile, 0)
	if err != nil {
		_ = tunFile.Close()
		logger.Errorf("Unable to create TUN device from fd: %v", err)
		return -1
	}

	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), logger)
	if settings != nil {
		uapi := C.GoString(settings)
		if err := dev.IpcSet(uapi); err != nil {
			logger.Errorf("Unable to apply WireGuard UAPI config: %v", err)
			dev.Close()
			return -1
		}
	}

	if err := dev.Up(); err != nil {
		logger.Errorf("Unable to bring WireGuard device up: %v", err)
		dev.Close()
		return -1
	}

	tunnelsMu.Lock()
	defer tunnelsMu.Unlock()
	var handle int32 = 1
	for handle < math.MaxInt32 {
		if _, exists := tunnels[handle]; !exists {
			break
		}
		handle++
	}
	tunnels[handle] = &tunnelEntry{dev: dev, logger: logger}
	return C.int32_t(handle)
}

//export wgTurnOff
func wgTurnOff(handle C.int32_t) {
	tunnelsMu.Lock()
	entry, ok := tunnels[int32(handle)]
	if ok {
		delete(tunnels, int32(handle))
	}
	tunnelsMu.Unlock()
	if ok && entry != nil && entry.dev != nil {
		entry.dev.Close()
		runtime.GC()
	}
}

//export wgSetConfig
func wgSetConfig(handle C.int32_t, settings *C.char) C.int64_t {
	tunnelsMu.Lock()
	entry := tunnels[int32(handle)]
	tunnelsMu.Unlock()
	if entry == nil || entry.dev == nil {
		return -1
	}
	if settings == nil {
		return -1
	}
	if err := entry.dev.IpcSet(C.GoString(settings)); err != nil {
		entry.logger.Errorf("wgSetConfig failed: %v", err)
		return -1
	}
	return 0
}

//export wgBumpSockets
func wgBumpSockets(handle C.int32_t) {
	tunnelsMu.Lock()
	entry := tunnels[int32(handle)]
	tunnelsMu.Unlock()
	if entry == nil || entry.dev == nil {
		return
	}
	go func(d *device.Device, l *device.Logger) {
		if err := d.BindUpdate(); err != nil {
			l.Errorf("BindUpdate failed: %v", err)
		}
		d.SendKeepalivesToPeersWithCurrentKeypair()
	}(entry.dev, entry.logger)
}

//export wgGetStats
func wgGetStats(handle C.int32_t) *C.char {
	tunnelsMu.Lock()
	entry := tunnels[int32(handle)]
	tunnelsMu.Unlock()
	if entry == nil || entry.dev == nil {
		return nil
	}
	raw, err := entry.dev.IpcGet()
	if err != nil {
		return nil
	}
	// Strip any sensitive keys before crossing the C boundary: return only
	// safe telemetry lines (rx_bytes, tx_bytes, last_handshake_time_sec, endpoint).
	var safe []string
	for _, line := range strings.Split(raw, "\n") {
		if strings.HasPrefix(line, "rx_bytes=") ||
			strings.HasPrefix(line, "tx_bytes=") ||
			strings.HasPrefix(line, "last_handshake_time_sec=") ||
			strings.HasPrefix(line, "endpoint=") {
			safe = append(safe, line)
		}
	}
	return C.CString(strings.Join(safe, "\n"))
}

//export wgVersion
func wgVersion() *C.char {
	return C.CString("wireguard-go-embedded")
}

func main() {}
