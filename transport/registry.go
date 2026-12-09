package transport

import (
	"fmt"
	"sort"
	"strings"
)

// Registry maps a transport name to its constructor. There is no plugin
// mechanism beyond this map (PLAN D8).
type Registry map[string]Constructor

// Lookup returns the constructor for name, or an error listing the
// registered names.
func (r Registry) Lookup(name string) (Constructor, error) {
	c, ok := r[name]
	if !ok {
		return nil, fmt.Errorf("transport: unknown transport %q; valid: %s", name, strings.Join(r.Names(), ", "))
	}
	return c, nil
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
