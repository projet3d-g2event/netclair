// Package lnk reads Windows shortcuts (MS-SHLLINK) and rewrites their
// command-line arguments. Everything else in the file is kept as is.
package lnk

import (
	"bytes"
	"encoding/binary"
	"errors"
	"unicode/utf16"
)

const (
	headerSize = 76

	hasIDList       = 1 << 0
	hasLinkInfo     = 1 << 1
	hasName         = 1 << 2
	hasRelativePath = 1 << 3
	hasWorkingDir   = 1 << 4
	hasArguments    = 1 << 5
	isUnicode       = 1 << 7
)

var clsid = []byte{0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46}

var errFormat = errors.New("raccourci illisible")

// Link is a parsed shortcut.
type Link struct {
	Target    string // may be relative when the file has no absolute path
	Arguments string

	raw              []byte
	flags            uint32
	argStart, argEnd int // the arguments block, length prefix included
}

// Parse reads a .lnk file.
func Parse(b []byte) (*Link, error) {
	if len(b) < headerSize || binary.LittleEndian.Uint32(b) != headerSize || !bytes.Equal(b[4:20], clsid) {
		return nil, errFormat
	}
	l := &Link{raw: b, flags: binary.LittleEndian.Uint32(b[20:])}
	pos := headerSize
	if l.flags&hasIDList != 0 {
		if pos+2 > len(b) {
			return nil, errFormat
		}
		pos += 2 + int(binary.LittleEndian.Uint16(b[pos:]))
	}
	if l.flags&hasLinkInfo != 0 {
		if pos+4 > len(b) {
			return nil, errFormat
		}
		size := int(binary.LittleEndian.Uint32(b[pos:]))
		if size < 4 || size > len(b)-pos {
			return nil, errFormat
		}
		l.Target = localPath(b[pos : pos+size])
		pos += size
	}
	for _, flag := range []uint32{hasName, hasRelativePath, hasWorkingDir, hasArguments} {
		if l.flags&flag == 0 {
			continue
		}
		s, end, err := l.readString(pos)
		if err != nil {
			return nil, err
		}
		switch flag {
		case hasRelativePath:
			if l.Target == "" {
				l.Target = s
			}
		case hasArguments:
			l.Arguments, l.argStart, l.argEnd = s, pos, end
		}
		pos = end
	}
	if pos > len(b) {
		return nil, errFormat
	}
	return l, nil
}

func (l *Link) readString(pos int) (string, int, error) {
	if pos+2 > len(l.raw) {
		return "", 0, errFormat
	}
	n := int(binary.LittleEndian.Uint16(l.raw[pos:]))
	pos += 2
	if l.flags&isUnicode == 0 {
		if pos+n > len(l.raw) {
			return "", 0, errFormat
		}
		return latin(l.raw[pos : pos+n]), pos + n, nil
	}
	if pos+2*n > len(l.raw) {
		return "", 0, errFormat
	}
	u := make([]uint16, n)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(l.raw[pos+2*i:])
	}
	return string(utf16.Decode(u)), pos + 2*n, nil
}

// localPath reads the target from a LinkInfo structure.
func localPath(b []byte) string {
	if len(b) < 28 || binary.LittleEndian.Uint32(b[8:])&1 == 0 {
		return ""
	}
	hdr := binary.LittleEndian.Uint32(b[4:])
	if hdr >= 0x24 && len(b) >= 0x24 {
		if s := wide(b, binary.LittleEndian.Uint32(b[0x1C:])); s != "" {
			return s + wide(b, binary.LittleEndian.Uint32(b[0x20:]))
		}
	}
	return narrow(b, binary.LittleEndian.Uint32(b[16:])) + narrow(b, binary.LittleEndian.Uint32(b[24:]))
}

func narrow(b []byte, off uint32) string {
	if off == 0 || int64(off) >= int64(len(b)) {
		return ""
	}
	s, _, _ := bytes.Cut(b[off:], []byte{0})
	return latin(s)
}

func wide(b []byte, off uint32) string {
	if off == 0 || int64(off) >= int64(len(b)) {
		return ""
	}
	var u []uint16
	for i := int(off); i+1 < len(b); i += 2 {
		c := binary.LittleEndian.Uint16(b[i:])
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return string(utf16.Decode(u))
}

// latin decodes ANSI text. Only ASCII matters here, for matching and display.
func latin(b []byte) string {
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
}

// WithArguments returns the shortcut file with new arguments.
func (l *Link) WithArguments(args string) ([]byte, error) {
	if l.flags&hasArguments == 0 {
		return nil, errors.New("raccourci sans arguments")
	}
	var block []byte
	flags := l.flags
	if args == "" {
		flags &^= hasArguments
	} else if flags&isUnicode != 0 {
		u := utf16.Encode([]rune(args))
		block = binary.LittleEndian.AppendUint16(nil, uint16(len(u)))
		for _, c := range u {
			block = binary.LittleEndian.AppendUint16(block, c)
		}
	} else {
		r := []rune(args)
		block = binary.LittleEndian.AppendUint16(nil, uint16(len(r)))
		for _, c := range r {
			block = append(block, byte(c))
		}
	}
	out := append([]byte(nil), l.raw[:l.argStart]...)
	out = append(out, block...)
	out = append(out, l.raw[l.argEnd:]...)
	binary.LittleEndian.PutUint32(out[20:], flags)
	return out, nil
}

// Build makes a minimal Unicode shortcut. The tests and the demo use it.
func Build(target, args string) []byte {
	b := make([]byte, headerSize)
	binary.LittleEndian.PutUint32(b, headerSize)
	copy(b[4:], clsid)
	flags := uint32(isUnicode | hasLinkInfo)
	if args != "" {
		flags |= hasArguments
	}
	binary.LittleEndian.PutUint32(b[20:], flags)

	path := append(latinBytes(target), 0)
	info := make([]byte, 28)
	binary.LittleEndian.PutUint32(info[0:], uint32(28+len(path)+1))
	binary.LittleEndian.PutUint32(info[4:], 28)
	binary.LittleEndian.PutUint32(info[8:], 1)
	binary.LittleEndian.PutUint32(info[16:], 28)
	binary.LittleEndian.PutUint32(info[24:], uint32(28+len(path)))
	b = append(append(append(b, info...), path...), 0)
	if args != "" {
		u := utf16.Encode([]rune(args))
		b = binary.LittleEndian.AppendUint16(b, uint16(len(u)))
		for _, c := range u {
			b = binary.LittleEndian.AppendUint16(b, c)
		}
	}
	return append(b, 0, 0, 0, 0) // terminal block
}

func latinBytes(s string) []byte {
	var b []byte
	for _, r := range s {
		b = append(b, byte(r))
	}
	return b
}
