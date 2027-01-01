package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
)

func main() {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	e, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	sum := md5.Sum([]byte("x"))
	curve := ecdh.X25519()
	dk, _ := mlkem.GenerateKey768()
	_, _, _, _, _ = k, e, sum, curve, dk
}
