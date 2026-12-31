//go:build !darwin && !windows

package main

import "errors"

var errKeychainUnsupported = errors.New("keychain identity is not available on this platform")

// systemKeyring is a refusing stub on builds without a system keyring the
// identity holder can use. selectStore rejects backend: keychain on those
// platforms before this is used; the stub exists so the call compiles and
// a stray call fails closed.
func systemKeyring() identityKeyring {
	return unsupportedKeyring{}
}

type unsupportedKeyring struct{}

func (unsupportedKeyring) Get(string, string) (string, error) {
	return "", errKeychainUnsupported
}

func (unsupportedKeyring) Set(string, string, string) error {
	return errKeychainUnsupported
}

func (unsupportedKeyring) Delete(string, string) error {
	return errKeychainUnsupported
}

func keychainBackendSupported() bool { return false }
