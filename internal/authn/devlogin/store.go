package devlogin

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

// ErrNotFound is a profile with no stored login.
var ErrNotFound = errors.New("devlogin: not logged in")

// Store keeps logins by profile name.
type Store interface {
	// Name says where logins are kept, for messages.
	Name() string
	Load(profile string) (*Token, error)
	Save(profile string, t *Token) error
	// Delete removes a login; a profile with none is not an error.
	Delete(profile string) error
}

// ValidProfile checks a profile name: 1 to 64 letters, digits, dots,
// dashes and underscores, not starting with a dot. It names a file and a
// keychain item, so nothing else is allowed.
func ValidProfile(name string) error {
	if name == "" || len(name) > 64 || name[0] == '.' {
		return fmt.Errorf("devlogin: invalid profile %q", clip(name, 80))
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return fmt.Errorf("devlogin: invalid profile %q", clip(name, 80))
		}
	}
	return nil
}

func encodeToken(t *Token) ([]byte, error) { return json.Marshal(t) }

func decodeToken(b []byte) (*Token, error) {
	var t Token
	if err := json.Unmarshal(b, &t); err != nil {
		return nil, fmt.Errorf("devlogin: stored login is unreadable: %v", err)
	}
	if t.AccessToken == "" || t.Issuer == "" || t.ClientID == "" {
		return nil, errors.New("devlogin: stored login is incomplete")
	}
	return &t, nil
}

// FileStore keeps each login in Dir/<profile>.json, readable by the user
// alone: the directory is created 0700, files are written 0600 through a
// rename so a crash leaves the old login or the new one, and a file others
// can read is refused, as ssh refuses a private key others can read.
type FileStore struct{ Dir string }

// Name implements Store.
func (s FileStore) Name() string { return "file " + s.Dir }

func (s FileStore) path(profile string) (string, error) {
	if err := ValidProfile(profile); err != nil {
		return "", err
	}
	return filepath.Join(s.Dir, profile+".json"), nil
}

// Load implements Store.
func (s FileStore) Load(profile string) (*Token, error) {
	p, err := s.path(profile)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("devlogin: %s can be read by others (mode %v); remove it and log in again", p, info.Mode().Perm())
	}
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(f); err != nil {
		return nil, err
	}
	return decodeToken(buf.Bytes())
}

// Save implements Store.
func (s FileStore) Save(profile string, t *Token) error {
	p, err := s.path(profile)
	if err != nil {
		return err
	}
	b, err := encodeToken(t)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.Dir, "."+profile+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), p)
}

// Delete implements Store.
func (s FileStore) Delete(profile string) error {
	p, err := s.path(profile)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// Runner runs a program with stdin and returns its standard output and
// exit code; err is set only when it could not be run at all.
type Runner func(ctx context.Context, stdin []byte, name string, args ...string) (stdout []byte, code int, err error)

// ExecRunner runs programs with os/exec.
func ExecRunner(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, int, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	out, err := cmd.Output()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return out, ee.ExitCode(), nil
	}
	if err != nil {
		return nil, -1, err
	}
	return out, 0, nil
}

// keychainService is the service name of every keychain item; the
// profile is the account.
const keychainService = "authz"

// Keychain keeps logins in the operating system's credential store
// through its own command-line tool, so authz links no platform library:
//
//   - macOS: the login keychain, with security(1). The secret goes in on
//     standard input to "security -i", never on a command line where
//     other users could see it in the process list.
//   - Linux and the BSDs: the Secret Service (GNOME Keyring, KWallet)
//     with secret-tool(1), which reads the secret from standard input.
//
// A login is stored hex encoded, which neither tool can garble, and read
// back after every save, so a save the tool quietly failed is an error
// rather than a lost login.
type Keychain struct {
	tool string // "security" or "secret-tool"
	run  Runner
}

// DetectKeychain returns the keychain this system has, if any: security
// on macOS, and secret-tool elsewhere when a session bus is there to reach
// the Secret Service (without one it would fail or hang).
func DetectKeychain(goos string, lookPath func(string) (string, error), getenv func(string) string, run Runner) (*Keychain, bool) {
	switch goos {
	case "darwin":
		if _, err := lookPath("security"); err == nil {
			return &Keychain{tool: "security", run: run}, true
		}
	case "windows":
		// Windows Credential Manager has no tool that reads a secret
		// back; logins go to the file store.
	default:
		if getenv("DBUS_SESSION_BUS_ADDRESS") == "" {
			return nil, false
		}
		if _, err := lookPath("secret-tool"); err == nil {
			return &Keychain{tool: "secret-tool", run: run}, true
		}
	}
	return nil, false
}

// Name implements Store.
func (k *Keychain) Name() string {
	if k.tool == "security" {
		return "macOS keychain"
	}
	return "Secret Service keyring"
}

// Load implements Store.
func (k *Keychain) Load(profile string) (*Token, error) {
	if err := ValidProfile(profile); err != nil {
		return nil, err
	}
	ctx := context.Background()
	var out []byte
	var code int
	var err error
	if k.tool == "security" {
		out, code, err = k.run(ctx, nil, "security", "find-generic-password", "-s", keychainService, "-a", profile, "-w")
		if code == 44 { // errSecItemNotFound
			return nil, ErrNotFound
		}
	} else {
		out, code, err = k.run(ctx, nil, "secret-tool", "lookup", "service", keychainService, "account", profile)
		if code == 1 && len(bytes.TrimSpace(out)) == 0 {
			return nil, ErrNotFound
		}
	}
	if err != nil {
		return nil, fmt.Errorf("devlogin: %s: %w", k.tool, err)
	}
	if code != 0 {
		return nil, fmt.Errorf("devlogin: %s exited with status %d reading the login", k.tool, code)
	}
	b, err := hex.DecodeString(string(bytes.TrimSpace(out)))
	if err != nil {
		return nil, errors.New("devlogin: the keychain item is not one authz wrote")
	}
	return decodeToken(b)
}

// Save implements Store.
func (k *Keychain) Save(profile string, t *Token) error {
	if err := ValidProfile(profile); err != nil {
		return err
	}
	b, err := encodeToken(t)
	if err != nil {
		return err
	}
	secret := hex.EncodeToString(b)
	ctx := context.Background()
	var code int
	if k.tool == "security" {
		// -U updates an existing item. The profile is a safe word
		// (ValidProfile), so the line needs no quoting.
		line := fmt.Sprintf("add-generic-password -U -s %s -a %s -w %s\n", keychainService, profile, secret)
		_, code, err = k.run(ctx, []byte(line), "security", "-i")
	} else {
		_, code, err = k.run(ctx, []byte(secret), "secret-tool", "store", "--label=authz login ("+profile+")",
			"service", keychainService, "account", profile)
	}
	if err != nil {
		return fmt.Errorf("devlogin: %s: %w", k.tool, err)
	}
	if code != 0 {
		return fmt.Errorf("devlogin: %s exited with status %d saving the login", k.tool, code)
	}
	got, err := k.Load(profile)
	if err != nil {
		return fmt.Errorf("devlogin: the login did not reach the %s: %w", k.Name(), err)
	}
	if got.AccessToken != t.AccessToken || got.RefreshToken != t.RefreshToken {
		return fmt.Errorf("devlogin: the %s returned a different login than was saved", k.Name())
	}
	return nil
}

// Delete implements Store.
func (k *Keychain) Delete(profile string) error {
	if err := ValidProfile(profile); err != nil {
		return err
	}
	ctx := context.Background()
	var code int
	var err error
	if k.tool == "security" {
		_, code, err = k.run(ctx, nil, "security", "delete-generic-password", "-s", keychainService, "-a", profile)
		if code == 44 {
			code = 0
		}
	} else {
		// secret-tool clear succeeds whether or not there was an item.
		_, code, err = k.run(ctx, nil, "secret-tool", "clear", "service", keychainService, "account", profile)
	}
	if err != nil {
		return fmt.Errorf("devlogin: %s: %w", k.tool, err)
	}
	if code != 0 {
		return fmt.Errorf("devlogin: %s exited with status %d removing the login", k.tool, code)
	}
	return nil
}

// Stores is the keychain, when there is one, with the file store behind
// it. It saves to the keychain, falling back to the file when the keychain
// refuses (a locked or missing keyring), and loads from whichever has the
// profile, so a login saved either way is found.
type Stores struct {
	Keychain *Keychain // nil when the system has none
	File     FileStore
	// Fallback is told why a save went to the file instead.
	Fallback func(err error)
}

// Name implements Store.
func (s Stores) Name() string {
	if s.Keychain != nil {
		return s.Keychain.Name() + ", or " + s.File.Name()
	}
	return s.File.Name()
}

// Load implements Store.
func (s Stores) Load(profile string) (*Token, error) {
	if s.Keychain != nil {
		t, err := s.Keychain.Load(profile)
		if !errors.Is(err, ErrNotFound) {
			return t, err
		}
	}
	return s.File.Load(profile)
}

// Save implements Store. A login saved to the keychain removes any older
// copy in the file, so only one is ever live.
func (s Stores) Save(profile string, t *Token) error {
	if s.Keychain != nil {
		err := s.Keychain.Save(profile, t)
		if err == nil {
			return s.File.Delete(profile)
		}
		if s.Fallback != nil {
			s.Fallback(err)
		}
		// An older login left in the keychain would be found first.
		_ = s.Keychain.Delete(profile)
	}
	return s.File.Save(profile, t)
}

// Delete implements Store.
func (s Stores) Delete(profile string) error {
	if s.Keychain != nil {
		if err := s.Keychain.Delete(profile); err != nil {
			return err
		}
	}
	return s.File.Delete(profile)
}

// Where says which store holds profile's login now.
func (s Stores) Where(profile string) string {
	if s.Keychain != nil {
		if _, err := s.Keychain.Load(profile); err == nil {
			return s.Keychain.Name()
		}
	}
	return s.File.Name()
}
