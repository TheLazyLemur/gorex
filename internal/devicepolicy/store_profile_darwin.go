package devicepolicy

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
)

// profileStore is the policy a configuration profile sets: the string
// RexDevicePolicy of the domain com.superlogical.rex, which only a
// profile an administrator installs forces.
type profileStore struct{}

const (
	profileDomain = "com.superlogical.rex"
	profileKey    = "RexDevicePolicy"
	managedPrefs  = "/Library/Managed Preferences"
)

func (profileStore) kind() string     { return "profile" }
func (profileStore) location() string { return profileDomain + ":" + profileKey }

// scope is whom the profile applies to, from where macOS keeps the
// managed preferences it installs: the whole Mac's, or this user's.
func (profileStore) scope() string {
	if _, err := os.Stat(filepath.Join(managedPrefs, profileDomain+".plist")); err == nil {
		return "whole Mac"
	}
	if u, err := user.Current(); err == nil {
		if _, err := os.Stat(filepath.Join(managedPrefs, u.Username, profileDomain+".plist")); err == nil {
			return "this user only"
		}
	}
	return ""
}

// CoreFoundation's preferences and strings, bound on first use; cfErr
// is why they could not be.
var (
	cfOnce                    sync.Once
	cfErr                     error
	cfStringCreate            func(alloc uintptr, s string, encoding uint32) uintptr
	cfPreferencesCopyAppValue func(key, app uintptr) uintptr
	cfPreferencesIsForced     func(key, app uintptr) bool
	cfGetTypeID               func(v uintptr) uintptr
	cfStringGetTypeID         func() uintptr
	cfStringGetLength         func(s uintptr) int
	cfStringGetMaxSize        func(length int, encoding uint32) int
	cfStringGetCString        func(s uintptr, buf unsafe.Pointer, size int, encoding uint32) bool
	cfRelease                 func(v uintptr)
)

const utf8Encoding = 0x08000100 // kCFStringEncodingUTF8

func loadCF() {
	lib, err := purego.Dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", purego.RTLD_NOW|purego.RTLD_GLOBAL)
	if err != nil {
		cfErr = err
		return
	}
	purego.RegisterLibFunc(&cfStringCreate, lib, "CFStringCreateWithCString")
	purego.RegisterLibFunc(&cfPreferencesCopyAppValue, lib, "CFPreferencesCopyAppValue")
	purego.RegisterLibFunc(&cfPreferencesIsForced, lib, "CFPreferencesAppValueIsForced")
	purego.RegisterLibFunc(&cfGetTypeID, lib, "CFGetTypeID")
	purego.RegisterLibFunc(&cfStringGetTypeID, lib, "CFStringGetTypeID")
	purego.RegisterLibFunc(&cfStringGetLength, lib, "CFStringGetLength")
	purego.RegisterLibFunc(&cfStringGetMaxSize, lib, "CFStringGetMaximumSizeForEncoding")
	purego.RegisterLibFunc(&cfStringGetCString, lib, "CFStringGetCString")
	purego.RegisterLibFunc(&cfRelease, lib, "CFRelease")
}

func (profileStore) read() ([]byte, error) {
	cfOnce.Do(loadCF)
	if cfErr != nil {
		// Without CoreFoundation no profile can be read, so none is
		// trusted to be absent.
		return nil, fmt.Errorf("the configuration profile cannot be read (%v)", cfErr)
	}
	key, app := cfStringCreate(0, profileKey, utf8Encoding), cfStringCreate(0, profileDomain, utf8Encoding)
	if key == 0 || app == 0 {
		return nil, errors.New("the configuration profile cannot be read (no memory for its names)")
	}
	defer cfRelease(key)
	defer cfRelease(app)
	v := cfPreferencesCopyAppValue(key, app)
	if v == 0 {
		return nil, nil
	}
	defer cfRelease(v)
	// A value no profile forces is the user's own, which an administrator
	// did not set.
	if !cfPreferencesIsForced(key, app) {
		return nil, nil
	}
	if cfGetTypeID(v) != cfStringGetTypeID() {
		return nil, fmt.Errorf("the configuration profile sets %s to a value that is not a string, but it must be a string that holds the policy's JSON text", profileKey)
	}
	size := cfStringGetMaxSize(cfStringGetLength(v), utf8Encoding) + 1
	if size > 4*maxSize+1 {
		return nil, fmt.Errorf("the policy is larger than %d bytes", maxSize)
	}
	buf := make([]byte, size)
	if !cfStringGetCString(v, unsafe.Pointer(&buf[0]), size, utf8Encoding) {
		return nil, errors.New("the configuration profile cannot be read (its text is not UTF-8)")
	}
	n := 0
	for n < len(buf) && buf[n] != 0 {
		n++
	}
	if n > maxSize {
		return nil, fmt.Errorf("the policy is larger than %d bytes", maxSize)
	}
	return buf[:n], nil
}
