package winsys

import (
	"errors"
	"fmt"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"netclair/internal/sysapi"
)

var (
	advapi32            = windows.NewLazySystemDLL("advapi32.dll")
	procRegSetValueExW  = advapi32.NewProc("RegSetValueExW")
	procRegDeleteKeyExW = advapi32.NewProc("RegDeleteKeyExW")
)

type reg struct{}

func split(k sysapi.Key) (hive registry.Key, path string, view uint32, err error) {
	root, path, _ := strings.Cut(k.Path, `\`)
	switch strings.ToUpper(root) {
	case "HKLM":
		hive = registry.LOCAL_MACHINE
	case "HKCU":
		hive = registry.CURRENT_USER
	default:
		return 0, "", 0, fmt.Errorf("ruche inconnue : %s", k.Path)
	}
	if path == "" {
		return 0, "", 0, fmt.Errorf("clé vide : %s", k.Path)
	}
	view = registry.WOW64_64KEY
	if k.View == 32 {
		view = registry.WOW64_32KEY
	}
	return hive, path, view, nil
}

func open(k sysapi.Key, access uint32) (registry.Key, error) {
	hive, path, view, err := split(k)
	if err != nil {
		return 0, err
	}
	h, err := registry.OpenKey(hive, path, access|view)
	return h, wrap(k.String(), err)
}

func (reg) SubKeys(k sysapi.Key) ([]string, error) {
	h, err := open(k, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		return nil, err
	}
	defer h.Close()
	names, err := h.ReadSubKeyNames(-1)
	return names, wrap(k.String(), err)
}

func read(h registry.Key, name string) (sysapi.Value, error) {
	n, typ, err := h.GetValue(name, nil)
	if err != nil {
		return sysapi.Value{}, err
	}
	for {
		buf := make([]byte, n)
		n, typ, err = h.GetValue(name, buf)
		if errors.Is(err, registry.ErrShortBuffer) && n > len(buf) {
			continue // the value grew in between
		}
		if err != nil {
			return sysapi.Value{}, err
		}
		return sysapi.Value{Name: name, Type: typ, Data: buf[:n]}, nil
	}
}

func (reg) Values(k sysapi.Key) ([]sysapi.Value, error) {
	h, err := open(k, registry.QUERY_VALUE)
	if err != nil {
		return nil, err
	}
	defer h.Close()
	names, err := h.ReadValueNames(-1)
	if err != nil {
		return nil, wrap(k.String(), err)
	}
	var out []sysapi.Value
	for _, name := range names {
		v, err := read(h, name)
		if errors.Is(err, registry.ErrNotExist) {
			continue // deleted in between
		}
		if err != nil {
			return nil, wrap(k.String()+" ["+name+"]", err)
		}
		out = append(out, v)
	}
	return out, nil
}

func (reg) GetValue(k sysapi.Key, name string) (sysapi.Value, error) {
	h, err := open(k, registry.QUERY_VALUE)
	if err != nil {
		return sysapi.Value{}, err
	}
	defer h.Close()
	v, err := read(h, name)
	return v, wrap(k.String()+" ["+name+"]", err)
}

func (reg) CreateKey(k sysapi.Key) error {
	h, err := create(k)
	if err != nil {
		return err
	}
	return h.Close()
}

func create(k sysapi.Key) (registry.Key, error) {
	hive, path, view, err := split(k)
	if err != nil {
		return 0, err
	}
	h, _, err := registry.CreateKey(hive, path, registry.SET_VALUE|view)
	return h, wrap(k.String(), err)
}

func (reg) SetValue(k sysapi.Key, v sysapi.Value) error {
	h, err := create(k)
	if err != nil {
		return err
	}
	defer h.Close()
	name, err := windows.UTF16PtrFromString(v.Name)
	if err != nil {
		return err
	}
	var data *byte
	if len(v.Data) > 0 {
		data = &v.Data[0]
	}
	r, _, _ := procRegSetValueExW.Call(uintptr(h), uintptr(unsafe.Pointer(name)), 0, uintptr(v.Type), uintptr(unsafe.Pointer(data)), uintptr(len(v.Data)))
	return result(k.String()+" ["+v.Name+"]", r)
}

func (reg) DeleteValue(k sysapi.Key, name string) error {
	h, err := open(k, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer h.Close()
	return wrap(k.String()+" ["+name+"]", h.DeleteValue(name))
}

// DeleteKey uses RegDeleteKeyEx: registry.DeleteKey cannot choose the view.
func (reg) DeleteKey(k sysapi.Key) error {
	hive, path, view, err := split(k)
	if err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	r, _, _ := procRegDeleteKeyExW.Call(uintptr(hive), uintptr(unsafe.Pointer(p)), uintptr(view), 0)
	return result(k.String(), r)
}

func result(what string, code uintptr) error {
	if code == 0 {
		return nil
	}
	return wrap(what, syscall.Errno(code))
}
