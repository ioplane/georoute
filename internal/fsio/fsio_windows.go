//go:build windows

package fsio

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"golang.org/x/sys/windows"
)

func openWindows(path string, sa *windows.SecurityAttributes) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, fmt.Errorf("file name: %w", err)
	}
	access, creation := uint32(windows.GENERIC_READ), uint32(windows.OPEN_EXISTING)
	if sa != nil {
		access |= windows.GENERIC_WRITE
		creation = windows.CREATE_NEW
	}
	h, err := windows.CreateFile(name, access, windows.FILE_SHARE_READ, sa, creation,
		windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, fmt.Errorf("open artifact: %w", err)
	}
	return os.NewFile(uintptr(h), path), nil
}

func inspectWindows(file *os.File) error {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(file.Fd()), &info); err != nil {
		return fmt.Errorf("inspect file: %w", err)
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		return ErrArtifact
	}
	return nil
}

// ReadRegularBounded inspects the handle before reading any bytes.
func ReadRegularBounded(path string, limit int64, secret bool) ([]byte, error) {
	file, err := openWindows(path, nil)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if err = inspectWindows(file); err != nil {
		return nil, err
	}
	return readRegularBounded(file, limit, secret)
}

func ownerDescriptor() (*windows.SECURITY_DESCRIPTOR, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("token user: %w", err)
	}
	sid := user.User.Sid.String()
	if sid == "" {
		return nil, ErrArtifact
	}
	sd, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;FA;;;" + sid + ")")
	if err != nil {
		return nil, fmt.Errorf("private descriptor: %w", err)
	}
	return sd, nil
}

func checkFileAccess(file *os.File, _ os.FileInfo, secret bool) error {
	if !secret {
		return nil
	}
	return checkSecret(file, nil)
}

func checkSecret(file *os.File, _ os.FileInfo) error {
	expected, err := ownerDescriptor()
	if err != nil {
		return err
	}
	sd, err := windows.GetSecurityInfo(windows.Handle(file.Fd()), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read security descriptor: %w", err)
	}
	owner, _, err := sd.Owner()
	user, _, userErr := expected.Owner()
	if err != nil || userErr != nil || owner == nil || user == nil || !owner.Equals(user) {
		return ErrArtifact
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount == 0 {
		return ErrArtifact
	}
	return ownerOnly(sd.String(), expected.String(), dacl.AceCount)
}

// Parse only ordinary allow ACEs. Reject unknown layouts without traversing SID pointers.
func ownerOnly(actual, expected string, count uint16) error {
	_, tail, ok := strings.Cut(expected, ";;;")
	if !ok || tail == ")" {
		return ErrArtifact
	}
	aces := strings.Split(actual, "(")
	if len(aces) != int(count)+1 {
		return ErrArtifact
	}
	for _, ace := range aces[1:] {
		if !strings.HasPrefix(ace, "A;") || !strings.HasSuffix(ace, ";;;"+tail) || strings.Count(ace, ";") != 5 {
			return ErrArtifact
		}
	}
	return nil
}

// AtomicWriteMode publishes a private sibling with a protected owner-only DACL.
func AtomicWriteMode(path string, data []byte, mode os.FileMode) (err error) {
	if mode != SecretFileMode {
		return ErrArtifact
	}
	if old, e := openWindows(path, nil); e == nil {
		err = errors.Join(inspectWindows(old), checkSecret(old, nil), old.Close())
		if err != nil {
			return err
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	sd, err := ownerDescriptor()
	if err != nil {
		return err
	}
	var sa windows.SecurityAttributes
	size := reflect.TypeOf(sa).Size()
	if size > math.MaxUint32 {
		return ErrArtifact
	}
	sa.Length = uint32(size)
	sa.SecurityDescriptor = sd
	name := filepath.Join(filepath.Dir(path), ".grctl-"+rand.Text())
	tmp, err := openWindows(name, &sa)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.Remove(name))
		}
	}()
	if err = checkSecret(tmp, nil); err == nil {
		_, err = tmp.Write(data)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	if err = os.Rename(name, path); err != nil {
		return fmt.Errorf("publish configuration: %w", err)
	}
	return nil
}
