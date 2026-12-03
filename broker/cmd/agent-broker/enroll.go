package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"agent-broker/internal/auth"
	"agent-broker/internal/policy"
)

const credentialsPath = "/etc/agent-broker/owner_credentials.json"

// Registration runs only at the host console. libfido2 verifies the newly made
// credential's attestation and UV flag before we accept its public key.
func registerDevice(device string, c *auth.Credentials) error {
	nonce, err := auth.Random(32)
	if err != nil {
		return err
	}
	b64 := base64.StdEncoding
	makeCred := exec.Command("/usr/bin/fido2-cred", "-M", "-r", "-v", device, "es256")
	makeCred.Stderr = os.Stderr
	makeCred.Stdin = strings.NewReader(fmt.Sprintf("%s\n%s\n%s\n%s\n", b64.EncodeToString(nonce), c.RPID, c.Actor, b64.EncodeToString([]byte(c.Actor))))
	attestation, err := makeCred.Output()
	if err != nil {
		return err
	}
	verify := exec.Command("/usr/bin/fido2-cred", "-V", "-v", "es256")
	verify.Stdin = bytes.NewReader(attestation)
	verify.Stderr = os.Stderr
	out, err := verify.Output()
	if err != nil {
		return err
	}
	id, key, ok := bytes.Cut(out, []byte{'\n'})
	raw, err := b64.DecodeString(string(id))
	block, _ := pem.Decode(key)
	if !ok || err != nil || block == nil || block.Type != "PUBLIC KEY" {
		return errors.New("invalid verified credential output")
	}
	c.CredentialID = base64.RawURLEncoding.EncodeToString(raw)
	c.PublicKey = block.Bytes
	return c.Validate()
}
func enroll(args []string) error {
	flags := flag.NewFlagSet("enroll-owner", flag.ContinueOnError)
	var c auth.Credentials
	flags.StringVar(&c.Origin, "origin", "", "HTTPS approval origin serving only host-trusted content")
	flags.StringVar(&c.PWAOrigin, "pwa-origin", "", "container PWA HTTPS origin (must differ from --origin)")
	flags.StringVar(&c.RPID, "rp-id", "", "exact approval hostname")
	flags.StringVar(&c.Actor, "actor", "", "owner user ID")
	device := flags.String("device", "", "optional host FIDO2 device, e.g. /dev/hidraw1 (ES256 with user verification)")
	dest := flags.String("credentials", credentialsPath, "new host-only credential file")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected enrollment arguments")
	}
	dir := filepath.Dir(*dest)
	if err := policy.CheckHostDir(dir, os.Geteuid()); err != nil {
		return err
	}
	secret, err := auth.Random(20)
	if err != nil {
		return err
	}
	c.TOTP = auth.Base32.EncodeToString(secret)
	if err = c.Validate(); err != nil {
		return err
	}
	tty, err := os.OpenFile("/dev/tty", os.O_WRONLY, 0)
	if err != nil {
		return errors.New("enroll-owner requires a private host terminal")
	}
	defer tty.Close()
	if *device != "" {
		if !strings.HasPrefix(*device, "/dev/") || filepath.Clean(*device) != *device {
			return errors.New("expected a host FIDO2 device path")
		}
		if err = registerDevice(*device, &c); err != nil {
			return err
		}
	}
	f, err := os.CreateTemp(dir, ".owner-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(c)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err = os.Link(f.Name(), *dest); err != nil {
		return err
	}
	if err = os.Remove(f.Name()); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err = d.Sync(); err != nil {
		return err
	}
	_, err = fmt.Fprintf(tty, "Owner enrolled. Add this secret to the owner's authenticator (SHA1, 6 digits, 30 seconds):\n%s\n", c.TOTP)
	return err
}
