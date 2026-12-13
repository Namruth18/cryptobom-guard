//go:build !libpcap

package main

import "errors"

const liveCaptureSupported = false

func captureLive(string, int, string, int) (captureResult, error) {
	return captureResult{}, errors.New("live capture support was not built; compile with the libpcap build tag")
}
