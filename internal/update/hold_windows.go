package update

import (
	"bytes"
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

// held is an open file that no other program can write, rename or delete. The
// folders above it cannot be renamed either.
type held struct{ h windows.Handle }

// hold opens path and checks that it contains exactly want. The handle is not
// closed by the garbage collector: it lasts until close or the process exit.
func hold(path string, want []byte) (*held, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.DELETE, windows.FILE_SHARE_READ, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	got := make([]byte, len(want)+1)
	n := 0
	for n < len(got) {
		var read uint32
		if err := windows.ReadFile(h, got[n:], &read, nil); err != nil {
			windows.CloseHandle(h)
			return nil, err
		}
		if read == 0 {
			break
		}
		n += int(read)
	}
	if !bytes.Equal(got[:n], want) {
		windows.CloseHandle(h)
		return nil, errors.New("fichier modifié par un autre programme")
	}
	return &held{h}, nil
}

// rename moves the held file itself, whatever its old path now leads to.
func (f *held) rename(to string) error {
	name, err := windows.UTF16FromString(to)
	if err != nil {
		return err
	}
	type info struct { // FILE_RENAME_INFO
		replace uint32
		root    windows.Handle
		length  uint32
		name    [1]uint16
	}
	buf := make([]uint64, (int(unsafe.Sizeof(info{}))+2*len(name)+7)/8)
	i := (*info)(unsafe.Pointer(&buf[0]))
	i.replace, i.length = 1, uint32(2*(len(name)-1))
	copy(unsafe.Slice(&i.name[0], len(name)), name)
	return windows.SetFileInformationByHandle(f.h, windows.FileRenameInfo, (*byte)(unsafe.Pointer(&buf[0])), uint32(8*len(buf)))
}

func (f *held) close() { windows.CloseHandle(f.h) }
