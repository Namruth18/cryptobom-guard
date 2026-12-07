package main

import (
	"crypto/des"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"crypto/rsa"
	"crypto/tls"
)

func keys() {
	rsa.GenerateKey(rand.Reader, 1024)
	_ = md5.New()
	_, _ = des.NewCipher(make([]byte, 8))
	_, _ = rc4.NewCipher(make([]byte, 16))
}

func cfg() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS10}
}
