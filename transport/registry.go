package transport

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Registry maps a transport name to its constructor. There is no plugin
// mechanism beyond this map (PLAN D8).
type Registry map[string]Constructor

// ErrNotBuilt is a transport that exists but is not in this build.
var ErrNotBuilt = errors.New("transport: not in this build")

// optional maps each transport that is built only under a build tag to
// that tag, so that naming it in a build without it says how to get it.
var optional = map[string]string{NamePigeonhole: TagPigeonhole}

// Lookup returns the constructor for name, or an error listing the
// registered names.
func (r Registry) Lookup(name string) (Constructor, error) {
	c, ok := r[name]
	if ok {
		return c, nil
	}
	if tag, ok := optional[name]; ok {
		return nil, fmt.Errorf("%w: transport %q is experimental and built only with -tags %s (valid here: %s)", ErrNotBuilt, name, tag, strings.Join(r.Names(), ", "))
	}
	return nil, fmt.Errorf("transport: unknown transport %q; valid: %s", name, strings.Join(r.Names(), ", "))
}

// Names returns the registered names, sorted.
func (r Registry) Names() []string {
	names := make([]string, 0, len(r))
	for n := range r {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}
