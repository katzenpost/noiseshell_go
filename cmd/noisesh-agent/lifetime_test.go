package main

import (
	"math"
	"strings"
	"testing"
	"time"
)

func TestLifetimeSeconds(t *testing.T) {
	good := map[time.Duration]uint32{
		0:                            0, // the flag's default: no lifetime
		time.Second:                  1,
		time.Hour:                    3600,
		math.MaxUint32 * time.Second: math.MaxUint32,
	}
	for d, want := range good {
		got, err := lifetimeSeconds(d)
		if err != nil || got != want {
			t.Errorf("%v: %d, %v; want %d", d, got, err, want)
		}
	}
	bad := map[time.Duration]string{
		-time.Second:                       "negative",
		500 * time.Millisecond:             "at least",
		1500 * time.Millisecond:            "whole number",
		(math.MaxUint32 + 1) * time.Second: "at most",
	}
	for d, msg := range bad {
		if _, err := lifetimeSeconds(d); err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("%v: %v, want an error saying %q", d, err, msg)
		}
	}
}
