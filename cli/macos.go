package main

// Bindings to the few macOS framework functions agent-creds needs. They're
// loaded at run time with purego instead of linked with cgo, which is what
// keeps the build free of Apple's SDK and reproducible.

import (
	"errors"
	"fmt"
	"unsafe"

	"github.com/ebitengine/purego"
	"github.com/ebitengine/purego/objc"
)

var (
	security  = dlopen("/System/Library/Frameworks/Security.framework/Security")
	iokit     = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit")
	libSystem = dlopen("/usr/lib/libSystem.B.dylib")
	_         = dlopen("/System/Library/Frameworks/Foundation.framework/Foundation")
	_         = dlopen("/System/Library/Frameworks/DeviceCheck.framework/DeviceCheck")

	// Security.framework: https://developer.apple.com/documentation/security/seckey
	secKeyCreateRandomKey            func(attrs objc.ID, err *objc.ID) objc.ID
	secKeyCopyPublicKey              func(key objc.ID) objc.ID
	secKeyCopyExternalRepresentation func(key objc.ID, err *objc.ID) objc.ID
	secKeyCreateSignature            func(key, algorithm, digest objc.ID, err *objc.ID) objc.ID
	secKeyCreateEncryptedData        func(key, algorithm, plaintext objc.ID, err *objc.ID) objc.ID
	secKeyCreateDecryptedData        func(key, algorithm, ciphertext objc.ID, err *objc.ID) objc.ID
	secItemCopyMatching              func(query objc.ID, result *objc.ID) int32
	secItemDelete                    func(query objc.ID) int32
	secCopyErrorMessageString        func(status int32, reserved uintptr) objc.ID
	secAccessControlCreateWithFlags  func(allocator uintptr, protection objc.ID, flags uintptr, err *objc.ID) objc.ID

	// IOKit, for the Mac's serial number.
	ioServiceMatching               func(name string) objc.ID
	ioServiceGetMatchingService     func(port uint32, matching objc.ID) uint32
	ioRegistryEntryCreateCFProperty func(entry uint32, key objc.ID, allocator uintptr, options uint32) objc.ID

	// libSystem, for our ancestors' executable paths.
	procPidPath func(pid int32, buf *byte, size uint32) int32
)

func init() {
	purego.RegisterLibFunc(&secKeyCreateRandomKey, security, "SecKeyCreateRandomKey")
	purego.RegisterLibFunc(&secKeyCopyPublicKey, security, "SecKeyCopyPublicKey")
	purego.RegisterLibFunc(&secKeyCopyExternalRepresentation, security, "SecKeyCopyExternalRepresentation")
	purego.RegisterLibFunc(&secKeyCreateSignature, security, "SecKeyCreateSignature")
	purego.RegisterLibFunc(&secKeyCreateEncryptedData, security, "SecKeyCreateEncryptedData")
	purego.RegisterLibFunc(&secKeyCreateDecryptedData, security, "SecKeyCreateDecryptedData")
	purego.RegisterLibFunc(&secItemCopyMatching, security, "SecItemCopyMatching")
	purego.RegisterLibFunc(&secItemDelete, security, "SecItemDelete")
	purego.RegisterLibFunc(&secCopyErrorMessageString, security, "SecCopyErrorMessageString")
	purego.RegisterLibFunc(&secAccessControlCreateWithFlags, security, "SecAccessControlCreateWithFlags")
	purego.RegisterLibFunc(&ioServiceMatching, iokit, "IOServiceMatching")
	purego.RegisterLibFunc(&ioServiceGetMatchingService, iokit, "IOServiceGetMatchingService")
	purego.RegisterLibFunc(&ioRegistryEntryCreateCFProperty, iokit, "IORegistryEntryCreateCFProperty")
	purego.RegisterLibFunc(&procPidPath, libSystem, "proc_pidpath")
}

// executablePath returns the path of process pid's executable, as the kernel
// reports it, or "" if we can't read it.
func executablePath(pid int) string {
	buf := make([]byte, 4096) // PROC_PIDPATHINFO_MAXSIZE
	n := procPidPath(int32(pid), &buf[0], uint32(len(buf)))
	return string(buf[:max(n, 0)])
}

// serialNumber returns the Mac's hardware serial number.
func serialNumber() string {
	device := ioServiceGetMatchingService(0, ioServiceMatching("IOPlatformExpertDevice"))
	return goString(ioRegistryEntryCreateCFProperty(device, nsString("IOPlatformSerialNumber"), 0, 0))
}

// secConst returns the value of a constant such as kSecAttrKeyType.
func secConst(name string) objc.ID {
	p := must(purego.Dlsym(security, name))
	return **(**objc.ID)(unsafe.Pointer(&p))
}

// secCall unwraps the result of a Security.framework call that reports failure in an out parameter.
func secCall(result, err objc.ID) objc.ID {
	if result == 0 {
		panic(nsError(err))
	}
	return result
}

// await calls an Objective-C method that reports its result to a completion
// handler, and waits for that result.
func await(call func(handler objc.Block)) objc.ID {
	type result struct{ value, err objc.ID }
	ch := make(chan result, 1)
	handler := objc.NewBlock(func(_ objc.Block, value, err objc.ID) {
		ch <- result{value.Send(sel("retain")), err.Send(sel("retain"))} // keep them alive after the handler returns
	})
	defer handler.Release()
	call(handler)
	r := <-ch
	if r.err != 0 {
		panic(nsError(r.err))
	}
	return r.value
}

// Converting between Go and Foundation values.

func sel(name string) objc.SEL { return objc.RegisterName(name) }

func nsData(b []byte) objc.ID {
	return objc.ID(objc.GetClass("NSData")).Send(sel("dataWithBytes:length:"), unsafe.SliceData(b), len(b))
}

func goBytes(data objc.ID) []byte {
	return append([]byte(nil), unsafe.Slice(objc.Send[*byte](data, sel("bytes")), objc.Send[int](data, sel("length")))...)
}

func nsString(s string) objc.ID {
	return objc.ID(objc.GetClass("NSString")).Send(sel("stringWithUTF8String:"), s)
}

func goString(s objc.ID) string { return objc.Send[string](s, sel("UTF8String")) }

func nsNumber(n int) objc.ID {
	return objc.ID(objc.GetClass("NSNumber")).Send(sel("numberWithInt:"), n)
}

func nsBool(b bool) objc.ID {
	return objc.ID(objc.GetClass("NSNumber")).Send(sel("numberWithBool:"), b)
}

func secStatusError(status int32) error {
	if msg := secCopyErrorMessageString(status, 0); msg != 0 {
		return fmt.Errorf("keychain error %d: %s", status, goString(msg))
	}
	return fmt.Errorf("keychain error %d", status)
}

// nsDictionary builds a dictionary from alternating keys and values.
func nsDictionary(keysAndValues ...objc.ID) objc.ID {
	d := objc.ID(objc.GetClass("NSMutableDictionary")).Send(sel("dictionary"))
	for i := 0; i < len(keysAndValues); i += 2 {
		d.Send(sel("setObject:forKey:"), keysAndValues[i+1], keysAndValues[i])
	}
	return d
}

func nsError(err objc.ID) error {
	if err == 0 {
		return errors.New("unknown error")
	}
	return errors.New(goString(err.Send(sel("description"))))
}

func dlopen(path string) uintptr {
	return must(purego.Dlopen(path, purego.RTLD_NOW|purego.RTLD_GLOBAL))
}
