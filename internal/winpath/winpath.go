// Package winpath manipulates Windows paths on any host OS, so that the engine
// can be tested away from Windows.
package winpath

import "strings"

// Clean normalizes separators, resolves "." and "..", and drops the trailing
// dots and spaces that Windows ignores in a component.
func Clean(p string) string {
	p = strings.ReplaceAll(p, "/", `\`)
	p = strings.TrimPrefix(p, `\\?\`)
	if len(p) > 4 && strings.EqualFold(p[:4], `UNC\`) {
		p = `\\` + p[4:]
	}
	prefix := ""
	if strings.HasPrefix(p, `\\`) {
		prefix = `\\`
	}
	var out []string
	for _, c := range strings.Split(p, `\`) {
		if c == ".." {
			if len(out) > 1 {
				out = out[:len(out)-1]
			}
			continue
		}
		c = strings.TrimRight(c, " .")
		if c == "" {
			continue
		}
		out = append(out, c)
	}
	return prefix + strings.Join(out, `\`)
}

// FromKernel converts a path given by GetFinalPathNameByHandle. Unlike Clean it
// keeps the trailing dots and spaces of a name: "app." made with a \\?\ path is
// another folder than "app", and a link check must tell them apart.
func FromKernel(p string) string {
	if rest, ok := strings.CutPrefix(p, `\\?\UNC\`); ok {
		p = `\\` + rest
	}
	return strings.TrimSuffix(strings.TrimPrefix(p, `\\?\`), `\`)
}

// Same compares a path given by FromKernel with p, without cleaning the former.
// Only ASCII letters may differ in case: Unicode folding equates letters that
// Windows tells apart, such as the long s and s.
func Same(real, p string) bool { return LowerASCII(real) == LowerASCII(Clean(p)) }

// LowerASCII puts only the ASCII letters in lower case.
func LowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// Join joins components and cleans the result.
func Join(parts ...string) string { return Clean(strings.Join(parts, `\`)) }

// Base returns the last component.
func Base(p string) string {
	p = Clean(p)
	return p[strings.LastIndex(p, `\`)+1:]
}

// Dir returns everything but the last component.
func Dir(p string) string {
	p = Clean(p)
	i := strings.LastIndex(p, `\`)
	if i < 0 {
		return ""
	}
	return p[:i]
}

// Ext returns the lower-case extension, dot included.
func Ext(p string) string {
	b := Base(p)
	i := strings.LastIndex(b, ".")
	if i < 0 {
		return ""
	}
	return strings.ToLower(b[i:])
}

// Equal compares two paths the way Windows does.
func Equal(a, b string) bool { return strings.EqualFold(Clean(a), Clean(b)) }

// Rel returns the path of p below root. ok is false when p is not strictly
// inside root.
func Rel(root, p string) (rel string, ok bool) {
	root, p = Clean(root), Clean(p)
	if root == "" || len(p) <= len(root)+1 || p[len(root)] != '\\' || !strings.EqualFold(p[:len(root)], root) {
		return "", false
	}
	return p[len(root)+1:], true
}

// Within reports whether p is root or lies inside it.
func Within(root, p string) bool {
	if root == "" {
		return false
	}
	_, ok := Rel(root, p)
	return ok || Equal(root, p)
}
