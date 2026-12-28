package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"

	"filippo.io/age"
)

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
