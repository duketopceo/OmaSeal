package main

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"

	"filippo.io/age"
	"golang.org/x/crypto/chacha20poly1305"
)

// capture records the file key, so the payload can be re-chunked.
type capture struct {
	age.Recipient
	key []byte
}

func (c *capture) Wrap(fileKey []byte) ([]*age.Stanza, error) {
	c.key = bytes.Clone(fileKey)
	return c.Recipient.Wrap(fileKey)
}

func die(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func main() {
	if len(os.Args) < 2 {
		die(errors.New("usage: parity <keygen|encrypt-x25519|decrypt-x25519|encrypt-scrypt|decrypt-scrypt> ..."))
	}
	switch os.Args[1] {
	case "keygen":
		id, err := age.GenerateX25519Identity()
		die(err)
		fmt.Printf("%s\n%s\n", id.String(), id.Recipient().String())
	case "encrypt-x25519":
		if len(os.Args) != 5 {
			die(errors.New("usage: encrypt-x25519 RECIPIENT PLAIN AGE_OUT"))
		}
		recipient, err := age.ParseX25519Recipient(os.Args[2])
		die(err)
		plain, err := os.ReadFile(os.Args[3])
		die(err)
		out, err := os.Create(os.Args[4])
		die(err)
		w, err := age.Encrypt(out, recipient)
		die(err)
		_, err = w.Write(plain)
		die(err)
		die(w.Close())
		die(out.Close())
	case "decrypt-x25519":
		if len(os.Args) != 5 {
			die(errors.New("usage: decrypt-x25519 IDENTITY AGE_IN PLAIN_OUT"))
		}
		identity, err := age.ParseX25519Identity(os.Args[2])
		die(err)
		ct, err := os.ReadFile(os.Args[3])
		die(err)
		r, err := age.Decrypt(bytes.NewReader(ct), identity)
		die(err)
		plain, err := io.ReadAll(r)
		die(err)
		die(os.WriteFile(os.Args[4], plain, 0o600))
	case "split-final":
		// A 64 KiB plaintext as one non-final chunk followed by a final chunk
		// holding TAIL. Both authenticate; an empty TAIL breaks the age format.
		if len(os.Args) != 6 {
			die(errors.New("usage: split-final RECIPIENT PLAIN_64K TAIL AGE_OUT"))
		}
		x25519, err := age.ParseX25519Recipient(os.Args[2])
		die(err)
		plain, err := os.ReadFile(os.Args[3])
		die(err)
		if len(plain) != 64*1024 {
			die(errors.New("plaintext must be 65536 bytes"))
		}
		recipient := &capture{Recipient: x25519}
		var whole bytes.Buffer
		w, err := age.Encrypt(&whole, recipient)
		die(err)
		_, err = w.Write(plain)
		die(err)
		die(w.Close())
		// header || 16-byte payload nonce || one sealed final chunk
		start := whole.Len() - len(plain) - chacha20poly1305.Overhead
		key, err := hkdf.Key(sha256.New, recipient.key, whole.Bytes()[start-16:start], "payload", chacha20poly1305.KeySize)
		die(err)
		aead, err := chacha20poly1305.New(key)
		die(err)
		var first, last [chacha20poly1305.NonceSize]byte
		last[10], last[11] = 1, 1
		out := aead.Seal(bytes.Clone(whole.Bytes()[:start]), first[:], plain, nil)
		out = aead.Seal(out, last[:], []byte(os.Args[4]), nil)
		die(os.WriteFile(os.Args[5], out, 0o600))
	case "encrypt-scrypt":
		if len(os.Args) != 6 {
			die(errors.New("usage: encrypt-scrypt PASSPHRASE LOGN PLAIN AGE_OUT"))
		}
		recipient, err := age.NewScryptRecipient(os.Args[2])
		die(err)
		logn, err := strconv.Atoi(os.Args[3])
		die(err)
		if logn < 1 || logn > 22 {
			die(errors.New("log_n out of range"))
		}
		if logn != 18 {
			recipient.SetWorkFactor(logn)
		}
		plain, err := os.ReadFile(os.Args[4])
		die(err)
		out, err := os.Create(os.Args[5])
		die(err)
		w, err := age.Encrypt(out, recipient)
		die(err)
		_, err = w.Write(plain)
		die(err)
		die(w.Close())
		die(out.Close())
	case "decrypt-scrypt":
		if len(os.Args) != 5 {
			die(errors.New("usage: decrypt-scrypt PASSPHRASE AGE_IN PLAIN_OUT"))
		}
		identity, err := age.NewScryptIdentity(os.Args[2])
		die(err)
		ct, err := os.ReadFile(os.Args[3])
		die(err)
		r, err := age.Decrypt(bytes.NewReader(ct), identity)
		die(err)
		plain, err := io.ReadAll(r)
		die(err)
		die(os.WriteFile(os.Args[4], plain, 0o600))
	default:
		die(fmt.Errorf("unknown command %q", os.Args[1]))
	}
}
