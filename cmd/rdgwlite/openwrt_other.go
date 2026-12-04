//go:build !linux

package main

import (
	"context"
	"errors"
)

func openWrtCommand(context.Context, []string) error {
	return errors.New("OpenWrt integration requires Linux")
}
