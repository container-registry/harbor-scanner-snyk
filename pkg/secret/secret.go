// Package secret encrypts the credentials that the adapter keeps in Redis.
package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
)

// ErrOpen is the only error of Open. It does not say what was wrong, so it is
// safe to log.
var ErrOpen = errors.New("sealed value could not be opened")

var errNoKey = errors.New("encryption key is not set")

// Seal encrypts plaintext with AES-256-GCM. The result is a random nonce
// followed by the ciphertext, so two calls never give the same result. Open
// needs the same additionalData, which is authenticated but not included.
func Seal(key [32]byte, plaintext, additionalData []byte) ([]byte, error) {
	aead, err := newAEAD(key)
	if err != nil {
		return nil, fmt.Errorf("sealing value: %w", err)
	}
	return aead.Seal(nil, nil, plaintext, additionalData), nil
}

// Open decrypts a value sealed with the same key and additionalData.
func Open(key [32]byte, sealed, additionalData []byte) ([]byte, error) {
	aead, err := newAEAD(key)
	if err != nil {
		return nil, ErrOpen
	}
	plaintext, err := aead.Open(nil, nil, sealed, additionalData)
	if err != nil {
		return nil, ErrOpen
	}
	return plaintext, nil
}

// newAEAD returns a cipher that adds and removes the nonce itself. It rejects
// the zero key, which means that the caller never loaded one.
func newAEAD(key [32]byte) (cipher.AEAD, error) {
	if key == ([32]byte{}) {
		return nil, errNoKey
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}
