package devlogin

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func sample() *Token {
	return &Token{Issuer: "https://idp.example", ClientID: "cli", AccessToken: "access-1", RefreshToken: "refresh-1",
		TokenType: "Bearer", Subject: "dev", Scopes: []string{"openid", "offline_access"}}
}

func TestValidProfile(t *testing.T) {
	for _, ok := range []string{"default", "work.prod", "a-b_c", strings.Repeat("x", 64)} {
		if err := ValidProfile(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", ".hidden", "a/b", "../x", "a b", "é", strings.Repeat("x", 65), "a;rm"} {
		if ValidProfile(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestFileStore(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "logins")
	s := FileStore{Dir: dir}
	if !strings.Contains(s.Name(), dir) {
		t.Fatal(s.Name())
	}
	if _, err := s.Load("default"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty store: %v", err)
	}
	if err := s.Save("default", sample()); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]os.FileMode{dir: 0o700, filepath.Join(dir, "default.json"): 0o600} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != want {
			t.Fatalf("%s: %v %v", path, err, info.Mode())
		}
	}
	got, err := s.Load("default")
	if err != nil || got.AccessToken != "access-1" || got.RefreshToken != "refresh-1" || len(got.Scopes) != 2 {
		t.Fatalf("load: %v %+v", err, got)
	}
	// Overwrite in place, leaving no temporary file.
	next := sample()
	next.AccessToken = "access-2"
	if err := s.Save("default", next); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("files left: %v", entries)
	}
	if got, _ := s.Load("default"); got.AccessToken != "access-2" {
		t.Fatal("overwrite")
	}

	// A file others can read is refused.
	p := filepath.Join(dir, "default.json")
	os.Chmod(p, 0o644)
	if _, err := s.Load("default"); err == nil || !strings.Contains(err.Error(), "read by others") {
		t.Fatalf("0644 file: %v", err)
	}
	os.Chmod(p, 0o600)

	for name, content := range map[string]string{"corrupt": "{", "incomplete": `{"issuer":"x"}`} {
		os.WriteFile(filepath.Join(dir, name+".json"), []byte(content), 0o600)
		if _, err := s.Load(name); err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := s.Delete("default"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete("default"); err != nil {
		t.Fatal("deleting a missing login")
	}
	if _, err := s.Load("default"); !errors.Is(err, ErrNotFound) {
		t.Fatal("deleted login still there")
	}
	for _, op := range []func() error{
		func() error { _, err := s.Load("../x"); return err },
		func() error { return s.Save("../x", sample()) },
		func() error { return s.Delete("../x") },
	} {
		if op() == nil {
			t.Error("invalid profile accepted")
		}
	}

	// A directory where the login file should be, and a store under a file.
	os.Mkdir(filepath.Join(dir, "isdir.json"), 0o700)
	if _, err := s.Load("isdir"); err == nil {
		t.Error("directory loaded as a login")
	}
	if err := s.Save("isdir", sample()); err == nil {
		t.Error("saved over a directory")
	}
	os.WriteFile(filepath.Join(dir, "isdir.json", "x"), nil, 0o600)
	if err := s.Delete("isdir"); err == nil {
		t.Error("deleted a non-empty directory")
	}
	blocked := FileStore{Dir: filepath.Join(dir, "default.json", "sub")}
	s.Save("default", sample())
	if err := blocked.Save("default", sample()); err == nil {
		t.Error("store under a file")
	}
	if _, err := blocked.Load("default"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("load under a file: %v", err)
	}
	ro := filepath.Join(t.TempDir(), "ro")
	os.Mkdir(ro, 0o500)
	if os.Getuid() != 0 {
		if err := (FileStore{Dir: ro}).Save("default", sample()); err == nil {
			t.Error("saved into a read-only directory")
		}
	}
}

// fakeTool emulates security(1) and secret-tool(1) closely enough to
// check the exact commands the keychain store runs.
type fakeTool struct {
	mu    sync.Mutex
	items map[string]string // account -> secret
	calls []string
	// broken makes every call fail with this exit code; drop makes saves
	// succeed without storing; startErr makes the tool not start.
	broken   int
	drop     bool
	garble   bool
	startErr error
}

func (f *fakeTool) run(_ context.Context, stdin []byte, name string, args ...string) ([]byte, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	if f.startErr != nil {
		return nil, -1, f.startErr
	}
	if f.broken != 0 {
		return nil, f.broken, nil
	}
	if f.items == nil {
		f.items = map[string]string{}
	}
	arg := func(flag string) string {
		for i, a := range args {
			if a == flag && i+1 < len(args) {
				return args[i+1]
			}
		}
		return ""
	}
	switch name + " " + args[0] {
	case "security -i":
		// One command line on stdin.
		fields := strings.Fields(string(stdin))
		if fields[0] != "add-generic-password" || !strings.HasSuffix(string(stdin), "\n") {
			return nil, 1, nil
		}
		var account, secret, service string
		for i := 1; i+1 < len(fields); i++ {
			switch fields[i] {
			case "-a":
				account = fields[i+1]
			case "-w":
				secret = fields[i+1]
			case "-s":
				service = fields[i+1]
			}
		}
		if service != "authz" {
			return nil, 1, nil
		}
		if !f.drop {
			f.items[account] = secret
		}
		return nil, 0, nil
	case "security find-generic-password":
		v, ok := f.items[arg("-a")]
		if !ok {
			return nil, 44, nil
		}
		if f.garble {
			v = "zz"
		}
		return []byte(v + "\n"), 0, nil
	case "security delete-generic-password":
		if _, ok := f.items[arg("-a")]; !ok {
			return nil, 44, nil
		}
		delete(f.items, arg("-a"))
		return nil, 0, nil
	case "secret-tool store":
		if !f.drop {
			f.items[arg("account")] = string(stdin)
		}
		return nil, 0, nil
	case "secret-tool lookup":
		v, ok := f.items[arg("account")]
		if !ok {
			return nil, 1, nil
		}
		return []byte(v), 0, nil
	case "secret-tool clear":
		delete(f.items, arg("account"))
		return nil, 0, nil
	}
	return nil, 2, nil
}

func lookFor(names ...string) func(string) (string, error) {
	return func(n string) (string, error) {
		for _, x := range names {
			if x == n {
				return "/usr/bin/" + n, nil
			}
		}
		return "", errors.New("not found")
	}
}

func bus(k string) string {
	if k == "DBUS_SESSION_BUS_ADDRESS" {
		return "unix:path=/run/user/1000/bus"
	}
	return ""
}

func TestDetectKeychain(t *testing.T) {
	none := func(string) string { return "" }
	for name, c := range map[string]struct {
		goos   string
		look   func(string) (string, error)
		getenv func(string) string
		want   string
	}{
		"macos":            {"darwin", lookFor("security"), none, "macOS keychain"},
		"macos no tool":    {"darwin", lookFor(), none, ""},
		"linux":            {"linux", lookFor("secret-tool"), bus, "Secret Service keyring"},
		"linux no bus":     {"linux", lookFor("secret-tool"), none, ""},
		"linux no tool":    {"linux", lookFor(), bus, ""},
		"freebsd":          {"freebsd", lookFor("secret-tool"), bus, "Secret Service keyring"},
		"windows":          {"windows", lookFor("security", "secret-tool"), bus, ""},
		"linux has macos?": {"linux", lookFor("security"), bus, ""},
	} {
		k, ok := DetectKeychain(c.goos, c.look, c.getenv, (&fakeTool{}).run)
		if (c.want == "") == ok || (ok && k.Name() != c.want) {
			t.Errorf("%s: %v %v", name, k, ok)
		}
	}
}

func TestKeychain(t *testing.T) {
	for _, tool := range []string{"security", "secret-tool"} {
		t.Run(tool, func(t *testing.T) {
			f := &fakeTool{}
			k := &Keychain{tool: tool, run: f.run}
			if _, err := k.Load("default"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("empty: %v", err)
			}
			if err := k.Save("default", sample()); err != nil {
				t.Fatal(err)
			}
			got, err := k.Load("default")
			if err != nil || got.AccessToken != "access-1" || got.RefreshToken != "refresh-1" {
				t.Fatalf("load: %v", err)
			}
			// The secret never appears on a command line.
			for _, c := range f.calls {
				if strings.Contains(c, "access-1") || strings.Contains(c, "6163636573732d31") {
					t.Fatalf("secret on the command line: %s", c)
				}
			}
			if err := k.Delete("default"); err != nil {
				t.Fatal(err)
			}
			if err := k.Delete("default"); err != nil {
				t.Fatal("deleting a missing item")
			}
			if _, err := k.Load("default"); !errors.Is(err, ErrNotFound) {
				t.Fatal("deleted item still there")
			}

			// A save the tool dropped, a tool that fails or won't start,
			// an item another program wrote, and a bad profile.
			f.drop = true
			if err := k.Save("default", sample()); err == nil || !strings.Contains(err.Error(), "did not reach") {
				t.Fatalf("dropped save: %v", err)
			}
			f.drop = false
			f.items["other"] = "not hex"
			if _, err := k.Load("other"); err == nil || !strings.Contains(err.Error(), "not one authz wrote") {
				t.Fatalf("foreign item: %v", err)
			}
			f.broken = 5
			for name, op := range map[string]func() error{
				"load":   func() error { _, err := k.Load("default"); return err },
				"save":   func() error { return k.Save("default", sample()) },
				"delete": func() error { return k.Delete("default") },
			} {
				if err := op(); err == nil || !strings.Contains(err.Error(), "status 5") {
					t.Errorf("broken %s: %v", name, err)
				}
			}
			f.broken, f.startErr = 0, errors.New("exec: not found")
			for name, op := range map[string]func() error{
				"load":   func() error { _, err := k.Load("default"); return err },
				"save":   func() error { return k.Save("default", sample()) },
				"delete": func() error { return k.Delete("default") },
			} {
				if err := op(); err == nil || !strings.Contains(err.Error(), "not found") {
					t.Errorf("unstartable %s: %v", name, err)
				}
			}
			f.startErr = nil
			for _, op := range []func() error{
				func() error { _, err := k.Load("a b"); return err },
				func() error { return k.Save("a b", sample()) },
				func() error { return k.Delete("a b") },
			} {
				if op() == nil {
					t.Error("invalid profile accepted")
				}
			}
		})
	}
	// A keychain that hands back another login than was saved.
	f := &fakeTool{}
	k := &Keychain{tool: "security", run: f.run}
	k.Save("default", sample())
	other := sample()
	other.AccessToken = "access-9"
	f.drop = true
	if err := k.Save("default", other); err == nil || !strings.Contains(err.Error(), "different login") {
		t.Fatalf("stale read-back: %v", err)
	}
	f.drop, f.garble = false, true
	if _, err := k.Load("default"); err == nil {
		t.Fatal("garbled item")
	}
}

func TestStores(t *testing.T) {
	f := &fakeTool{}
	file := FileStore{Dir: t.TempDir()}
	var fellBack []error
	s := Stores{Keychain: &Keychain{tool: "secret-tool", run: f.run}, File: file, Fallback: func(err error) { fellBack = append(fellBack, err) }}
	if !strings.Contains(s.Name(), "Secret Service") || !strings.Contains(s.Name(), file.Dir) {
		t.Fatal(s.Name())
	}
	// A login left in the file from before is found, and saving moves it
	// to the keychain.
	file.Save("default", sample())
	if got, err := s.Load("default"); err != nil || got.AccessToken != "access-1" || s.Where("default") != file.Name() {
		t.Fatalf("file login: %v", err)
	}
	next := sample()
	next.AccessToken = "access-2"
	if err := s.Save("default", next); err != nil {
		t.Fatal(err)
	}
	if _, err := file.Load("default"); !errors.Is(err, ErrNotFound) || s.Where("default") != "Secret Service keyring" {
		t.Fatal("the file copy outlived the move to the keychain")
	}
	if got, _ := s.Load("default"); got.AccessToken != "access-2" {
		t.Fatal("keychain login")
	}
	// A keychain that won't take it: the file does, and the stale
	// keychain copy is removed so it isn't found first.
	f.drop = true
	next.AccessToken = "access-3"
	if err := s.Save("default", next); err != nil || len(fellBack) != 1 {
		t.Fatalf("fallback: %v %v", err, fellBack)
	}
	if got, _ := s.Load("default"); got.AccessToken != "access-3" || s.Where("default") != file.Name() {
		t.Fatal("fallback login not the one loaded")
	}
	f.drop = false
	// A keychain that fails outright is an error, not "not logged in".
	f.broken = 3
	if _, err := s.Load("default"); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("broken keychain load: %v", err)
	}
	if err := s.Delete("default"); err == nil {
		t.Fatal("broken keychain delete")
	}
	f.broken = 0
	if err := s.Delete("default"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load("default"); !errors.Is(err, ErrNotFound) {
		t.Fatal("deleted")
	}

	// No keychain: the file alone.
	only := Stores{File: file}
	if only.Name() != file.Name() || only.Save("p", sample()) != nil || only.Where("p") != file.Name() {
		t.Fatal("file-only stores")
	}
	if _, err := only.Load("p"); err != nil {
		t.Fatal(err)
	}
	if err := only.Delete("p"); err != nil {
		t.Fatal(err)
	}
}

func TestExecRunner(t *testing.T) {
	out, code, err := ExecRunner(context.Background(), []byte("in"), "sh", "-c", "cat; echo; exit 3")
	if err != nil || code != 3 || string(out) != "in\n" {
		t.Fatalf("%q %d %v", out, code, err)
	}
	if out, code, err := ExecRunner(context.Background(), nil, "sh", "-c", "printf ok"); err != nil || code != 0 || string(out) != "ok" {
		t.Fatalf("%q %d %v", out, code, err)
	}
	if _, _, err := ExecRunner(context.Background(), nil, filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing program")
	}
}
