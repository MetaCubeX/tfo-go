//go:build windows && go1.28

package tfo

import (
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// operation contains superset of data necessary to perform all async IO.
//
// Copied from src/internal/poll/fd_windows.go
type operation struct {
	// Used by IOCP interface, it must be first field
	// of the struct, as our code relies on it.
	o syscall.Overlapped

	// fields used by runtime.netpoll
	runtimeCtx uintptr
	mode       int32
}

func (o *operation) setOffset(off int64) {
	o.o.OffsetHigh = uint32(off >> 32)
	o.o.Offset = uint32(off)
}

var operationPool = sync.Pool{
	New: func() any {
		return new(operation)
	},
}

// waitIO waits for the IO operation to complete,
// handling cancellation if necessary.
func (fd *pFD) waitIO(o *operation) error {
	if o.o.HEvent != 0 {
		// Close may have tried to cancel I/O before this request was
		// submitted. Retry cancellation now that the request is pending.
		if fd.kind == kindPipe && fd.closing() {
			if err := syscall.CancelIoEx(fd.Sysfd, &o.o); err != nil && err != syscall.ERROR_NOT_FOUND {
				// TODO: maybe do something else, but panic.
				panic(err)
			}
		}
		// The overlapped handle is not added to the runtime poller,
		// the only way to wait for the IO to complete is block until
		// the overlapped event is signaled.
		_, err := syscall.WaitForSingleObject(o.o.HEvent, syscall.INFINITE)
		return err
	}
	// Wait for our request to complete.
	err := fd.pd.wait(int(o.mode), fd.isFile)
	switch err {
	case nil:
		// IO completed successfully.
	case ErrNetClosing, ErrFileClosing, ErrDeadlineExceeded:
		// IO interrupted by "close" or "timeout", cancel our request.
		// ERROR_NOT_FOUND can be returned when the request succeded
		// between the time wait returned and CancelIoEx was executed.
		if err := syscall.CancelIoEx(fd.Sysfd, &o.o); err != nil && err != syscall.ERROR_NOT_FOUND {
			// TODO(brainman): maybe do something else, but panic.
			panic(err)
		}
		fd.pd.waitCanceled(int(o.mode))
	default:
		// No other error is expected.
		panic("unexpected runtime.netpoll error: " + err.Error())
	}
	return err
}

// execIO executes a single IO operation o.
// It supports both synchronous and asynchronous IO.
// pinPtrs is a list of pointers that will be pinned to a fixed location in memory
// during the lifetime of the operation.
func (fd *pFD) execIO(
	mode int,
	submit func(o *operation) (uint32, error),
	pinPtrs ...any,
) (int, error) {
	if err := fd.ensureInit(); err != nil {
		return 0, err
	}
	// Notify runtime netpoll about starting IO.
	err := fd.pd.prepare(mode, fd.isFile)
	if err != nil {
		return 0, err
	}
	o := operationPool.Get().(*operation)
	defer operationPool.Put(o)
	*o = operation{
		runtimeCtx: fd.pd.runtimeCtx,
		mode:       int32(mode),
	}
	if !fd.isBlocking {
		var pinner *runtime.Pinner
		if mode == 'r' {
			pinner = &fd.readPinner
		} else {
			pinner = &fd.writePinner
		}
		defer pinner.Unpin()

		pinner.Pin(o)
		for _, ptr := range pinPtrs {
			pinner.Pin(ptr)
		}

		if !fd.associated {
			// If the handle is opened for overlapped IO but we can't
			// use the runtime poller, then we need to use an
			// event to wait for the IO to complete.
			h, err := windows.CreateEvent(nil, 0, 0, nil)
			if err != nil {
				// This shouldn't happen when all CreateEvent arguments are zero.
				panic(err)
			}
			// Set the low bit so that the external IOCP doesn't receive the completion packet.
			o.o.HEvent = syscall.Handle(h | 1)
			defer syscall.CloseHandle(syscall.Handle(h))
		}
	}
	// Start IO.
	qty, err := submit(o)
	var waitErr error
	// An event-backed operation that succeeds inline is already complete.
	// Only IOCP may require waiting for a completion packet on success.
	waitOnSuccess := o.o.HEvent == 0 && fd.waitOnSuccess
	// Blocking operations shouldn't return ERROR_IO_PENDING.
	// Continue without waiting if that happens.
	if !fd.isBlocking && (err == syscall.ERROR_IO_PENDING || (err == nil && waitOnSuccess)) {
		// IO started asynchronously or completed synchronously but
		// an IOCP completion packet is expected. Wait for completion.
		waitErr = fd.waitIO(o)
		if fd.isFile {
			err = windows.GetOverlappedResult(windows.Handle(fd.Sysfd), (*windows.Overlapped)(unsafe.Pointer(&o.o)), &qty, false)
		} else {
			var flags uint32
			err = windows.WSAGetOverlappedResult(windows.Handle(fd.Sysfd), (*windows.Overlapped)(unsafe.Pointer(&o.o)), &qty, false, &flags)
		}
	}
	switch err {
	case syscall.ERROR_OPERATION_ABORTED:
		// ERROR_OPERATION_ABORTED may have been caused by us. In that case,
		// map it to our own error. Don't do more than that, each submitted
		// function may have its own meaning for each error.
		if waitErr != nil {
			// IO canceled by the poller while waiting for completion.
			err = waitErr
		} else if fd.kind == kindPipe && fd.closing() {
			// Close cancels concurrent pipe I/O. If the fd is closing,
			// assume it caused the cancellation.
			err = errClosing(fd.isFile)
		}
	case windows.ERROR_IO_INCOMPLETE:
		// waitIO couldn't wait for the IO to complete.
		if waitErr != nil {
			// The wait error will be more informative.
			err = waitErr
		}
	}
	return int(qty), err
}

// fileKind describes the kind of file.
type fileKind byte

const (
	kindNet fileKind = iota
	kindFile
	kindConsole
	kindPipe
)

// ifsHandlesOnly returns true if the system only has IFS handles for TCP sockets.
// See https://support.microsoft.com/kb/2568167 for details.
var ifsHandlesOnly = sync.OnceValue(func() bool {
	protos := [2]int32{syscall.IPPROTO_TCP, 0}
	var buf [32]syscall.WSAProtocolInfo
	len := uint32(unsafe.Sizeof(buf))
	n, err := syscall.WSAEnumProtocols(&protos[0], &buf[0], &len)
	if err != nil {
		return false
	}
	for i := int32(0); i < n; i++ {
		if buf[i].ServiceFlags1&syscall.XP1_IFS_HANDLES == 0 {
			return false
		}
	}
	return true
})

// canSkipCompletionPortOnSuccess returns true if we use FILE_SKIP_COMPLETION_PORT_ON_SUCCESS for the given handle.
// See https://support.microsoft.com/kb/2568167 for details.
func canSkipCompletionPortOnSuccess(h syscall.Handle, isSocket bool) bool {
	if !isSocket {
		// Non-socket handles can use SetFileCompletionNotificationModes without problems.
		return true
	}
	if ifsHandlesOnly() {
		// If the system only has IFS handles for TCP sockets, then there is nothing else to check.
		return true
	}
	var info syscall.WSAProtocolInfo
	size := int32(unsafe.Sizeof(info))
	const SO_PROTOCOL_INFOW = 0x2005
	if syscall.Getsockopt(h, syscall.SOL_SOCKET, SO_PROTOCOL_INFOW, (*byte)(unsafe.Pointer(&info)), &size) != nil {
		return false
	}
	return info.ServiceFlags1&syscall.XP1_IFS_HANDLES != 0
}

var (
	modntdll                   = syscall.NewLazyDLL("ntdll.dll")
	procNtQueryInformationFile = modntdll.NewProc("NtQueryInformationFile")
)

func windowsNtQueryInformationFile(handle syscall.Handle, iosb *windows.IO_STATUS_BLOCK, inBuffer unsafe.Pointer, inBufferLen uint32, class uint32) (ntstatus error) {
	r0, _, _ := syscall.SyscallN(procNtQueryInformationFile.Addr(), uintptr(handle), uintptr(unsafe.Pointer(iosb)), uintptr(inBuffer), uintptr(inBufferLen), uintptr(class))
	if r0 != 0 {
		ntstatus = windows.NTStatus(r0)
	}
	return
}

const (
	windowsFileIoCompletionNotificationInformation = 41
)

type windowsFILE_IO_COMPLETION_NOTIFICATION_INFORMATION struct {
	Flags uint32
}

// IsNonblock returns whether the file descriptor fd is opened
// in non-blocking mode, that is, the [windows.O_FILE_FLAG_OVERLAPPED] flag
// was set when the file was opened.
func windowsIsNonblock(fd syscall.Handle) (nonblocking bool, err error) {
	var info windowsFILE_MODE_INFORMATION
	if err := windowsNtQueryInformationFile(syscall.Handle(fd), &windows.IO_STATUS_BLOCK{}, unsafe.Pointer(&info), uint32(unsafe.Sizeof(info)), windowsFileModeInformation); err != nil {
		return false, err
	}
	return info.Mode&(windows.FILE_SYNCHRONOUS_IO_ALERT|windows.FILE_SYNCHRONOUS_IO_NONALERT) == 0, nil
}

// https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_file_mode_information
type windowsFILE_MODE_INFORMATION struct {
	Mode uint32
}

const (
	windowsFileModeInformation = 16
)

func (fd *pFD) Init(net string, overlapped *bool) error {
	//if initErr != nil {
	//	return initErr
	//}

	switch net {
	case "file":
		fd.kind = kindFile
	case "console":
		fd.kind = kindConsole
	case "pipe":
		fd.kind = kindPipe
	default:
		// We don't actually care about the various network types.
		fd.kind = kindNet
	}
	fd.isFile = fd.kind != kindNet
	fd.lazyInit = overlapped == nil
	fd.isBlocking = overlapped == nil || !*overlapped

	if fd.isBlocking {
		return nil
	}
	return fd.initIOCP()
}

// ensureInit resolves the I/O mode and attempts poller initialization on first
// use. The caller must hold an FD reference throughout this call and its I/O.
func (fd *pFD) ensureInit() error {
	if !fd.lazyInit {
		return nil
	}
	fd.initOnce.Do(func() {
		fd.initMu.Lock()
		defer fd.initMu.Unlock()
		if fd.closing() {
			return
		}

		// This query may block behind synchronous I/O, including I/O in
		// another process. Close cancels I/O before waiting for initMu,
		// and raw-handle access does not wait for it.
		overlapped, _ := windowsIsNonblock(fd.Sysfd)
		fd.isBlocking = !overlapped
		if overlapped && !fd.skipIOCP && !fd.closing() {
			// Like os.NewFile's eager initialization, association failures
			// fall back to event-backed I/O rather than failing the operation.
			_ = fd.initIOCP()
		}
	})
	if fd.closing() {
		return errClosing(fd.isFile)
	}
	return nil
}

// initIOCP sets up the runtime poller and completion notification modes for an
// overlapped handle. If the existing notification modes cannot be determined,
// it leaves the handle unassociated for event-backed I/O.
func (fd *pFD) initIOCP() error {
	var modes uint32
	if fd.KeepFileCompletionModes {
		// Query before associating: we must know whether inline success
		// queues a completion packet before using the runtime poller.
		var err error
		modes, err = fd.getFileCompletionModes()
		if err != nil {
			// Without knowing the modes, neither waiting for a completion
			// packet on success nor skipping it is safe. Leave the handle
			// unassociated and use explicit events for pending I/O instead.
			// Inline success needs no wait, and deadlines are unavailable.
			return nil
		}
	}

	// It is safe to add overlapped handles that also perform I/O
	// outside of the runtime poller. The runtime poller will ignore
	// I/O completion notifications not initiated by us.
	if err := fd.pd.init(fd); err != nil {
		return err
	}
	fd.associated = true

	if !fd.KeepFileCompletionModes {
		// Only change notification modes after association succeeds.
		modes = fd.setFileCompletionModes()
	}
	fd.waitOnSuccess = modes&syscall.FILE_SKIP_COMPLETION_PORT_ON_SUCCESS == 0
	return nil
}

// getFileCompletionModes queries the file object's completion notification modes.
func (fd *pFD) getFileCompletionModes() (uint32, error) {
	var info windowsFILE_IO_COMPLETION_NOTIFICATION_INFORMATION
	err := windowsNtQueryInformationFile(fd.Sysfd, &windows.IO_STATUS_BLOCK{},
		unsafe.Pointer(&info), uint32(unsafe.Sizeof(info)), windowsFileIoCompletionNotificationInformation)
	return info.Flags, err
}

// setFileCompletionModes enables completion notification optimizations and returns
// the requested modes on success, or zero if the request fails.
func (fd *pFD) setFileCompletionModes() uint32 {
	// Suppressing the file object's event saves work for the I/O manager.
	// Explicit per-operation events are still signaled.
	// See https://devblogs.microsoft.com/oldnewthing/20200221-00/?p=103466.
	modes := uint8(syscall.FILE_SKIP_SET_EVENT_ON_HANDLE)
	if canSkipCompletionPortOnSuccess(fd.Sysfd, fd.kind == kindNet) {
		modes |= syscall.FILE_SKIP_COMPLETION_PORT_ON_SUCCESS
	}
	if syscall.SetFileCompletionNotificationModes(fd.Sysfd, modes) != nil {
		// Retain the default policy of waiting for an inline-success packet
		// unless skip-success was enabled successfully.
		return 0
	}
	return uint32(modes)
}
