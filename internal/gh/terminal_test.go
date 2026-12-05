package gh

import (
	"bytes"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/zwz211123/gatehouse/internal/console"
	"golang.org/x/crypto/ssh"
)

func TestTemporaryPasswordReviewAndDeletion(t *testing.T) {
	f := setup(t)
	ticket, pw := f.ticket(t, Spec{Modes: []string{"shell"}})
	var secret map[string]string
	if e := f.c.Store.Get("ticket-secret", ticket.ID, &secret); e != nil || secret["password"] != pw || secret["hash"] != "" {
		t.Fatal("temporary password not stored directly", e)
	}
	if _, got, e := f.c.TicketPassword(f.l, ticket.ID); e != nil || got != pw {
		t.Fatal("cannot review", e)
	}
	if e := f.c.DeleteTicket(f.l, ticket.ID); e == nil {
		t.Fatal("deleted live credential")
	}
	other := &Live{ID: f.l.ID, User: "someone-else", Source: f.l.Source, Key: f.l.Key}
	if _, _, e := f.c.TicketPassword(other, ticket.ID); e == nil {
		t.Fatal("password exposed to another user")
	}
	if e := f.c.Revoke(f.l.User, ticket.ID, f.l.Source); e != nil {
		t.Fatal(e)
	}
	if _, got, e := f.c.TicketPassword(f.l, ticket.ID); e != nil || got != pw {
		t.Fatal("revoked credential cannot be reviewed", e)
	}
	if e := f.c.DeleteTicket(other, ticket.ID); e == nil {
		t.Fatal("another user deleted ticket")
	}
	if e := f.c.DeleteTicket(f.l, ticket.ID); e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{"ticket", "ticket-secret", "ticket-failures"} {
		var out any
		if f.c.Store.Get(kind, ticket.ID, &out) == nil {
			t.Fatal("record survived", kind)
		}
	}
	events, _ := f.c.Store.Events(100)
	found := false
	for _, event := range events {
		if event.Action == "proxy.delete" && event.Resource == ticket.ID {
			found = true
		}
		if strings.Contains(encode(event), pw) {
			t.Fatal("password in audit")
		}
	}
	if !found {
		t.Fatal("deletion not audited")
	}
}

func TestLegacyPasswordAuthentication(t *testing.T) {
	f := setup(t)
	ticket, pw := f.ticket(t, Spec{Modes: []string{"shell"}})
	f.c.Store.Put("ticket-secret", ticket.ID, map[string]string{"hash": hash(ticket.ID + ":" + pw)})
	if _, _, e := f.c.TicketPassword(f.l, ticket.ID); e == nil || !strings.Contains(e.Error(), "重新申请") {
		t.Fatal("legacy review did not explain limitation", e)
	}
	if _, e := f.c.Claim(ticket.Username, "wrong", f.l.Source); e == nil {
		t.Fatal("wrong legacy password accepted")
	}
	if _, e := f.c.Claim(ticket.Username, pw, f.l.Source); e != nil {
		t.Fatal("legacy authentication failed", e)
	}
}

func TestMultiPurposeCommandsAndPicker(t *testing.T) {
	f := setup(t)
	ticket := Ticket{ID: "example", Username: "ghp_example", Owner: f.l.User, Spec: Spec{Account: "acct", Modes: []string{"shell", "exec", "sftp", "scp", "tcp"}, Command: "printf 'ok'", FileRoot: "/srv", LocalPath: "a file", RemotePath: "/srv/a file", TCPHost: "::1", TCPPort: 22, LocalPort: 2222}}
	out := f.c.ConnectionOutput(ticket, "secret")
	if strings.Count(out, "(\ncommand") != 5 {
		t.Fatal("missing purpose commands")
	}
	for _, mode := range ticket.Spec.Modes {
		command := f.c.connectionCommand(ticket, "secret", mode)
		cmd := exec.Command("bash", "-n")
		cmd.Stdin = strings.NewReader(command)
		if b, e := cmd.CombinedOutput(); e != nil {
			t.Fatal(mode, e, string(b))
		}
	}
	var b bytes.Buffer
	choices := []string{"invalid", "2", "6", "0"}
	index := 0
	if e := f.c.commandPicker(&b, func() (string, error) { s := choices[index]; index++; return s, nil }, ticket, "secret"); e != nil {
		t.Fatal(e)
	}
	if strings.Count(b.String(), "(\r\ncommand") != 6 {
		t.Fatal("picker did not honor individual/all selection")
	}
	b.Reset()
	if e := f.c.commandPicker(&b, func() (string, error) { return "0", nil }, ticket, "secret"); e != nil {
		t.Fatal(e)
	}
	if strings.Contains(b.String(), "secret") {
		t.Fatal("skip printed command password")
	}
}

func TestCompletionContextAndCycling(t *testing.T) {
	f := setup(t)
	tests := map[string]string{"clr": "clear", "proxy cr": "proxy create", "web log": "web login", "connect ac": "connect acct"}
	for input, want := range tests {
		xs := f.c.completions(f.l, input, len(input))
		if len(xs) == 0 || xs[0].value != want {
			t.Fatalf("%s: %v", input, xs)
		}
	}
	if len(f.c.completions(f.l, "web confirm ", 12)) != 0 {
		t.Fatal("completed confirmation digest")
	}
	terminal := console.NewTerminal(&bytes.Buffer{}, "ghb> ")
	f.c.setupCompletion(f.l, terminal)
	first, _, ok := terminal.AutoCompleteCallback("proxy ", 6, '\t')
	if !ok {
		t.Fatal("tab ignored")
	}
	second, _, _ := terminal.AutoCompleteCallback(first, len(first), '\t')
	if first == second {
		t.Fatal("tab did not cycle")
	}
	if _, _, ok := terminal.AutoCompleteCallback("abc", 3, 'x'); ok {
		t.Fatal("typing consumed")
	}
}

type completionStream struct {
	input  *strings.Reader
	output bytes.Buffer
}

func (s *completionStream) Read(p []byte) (int, error)  { return s.input.Read(p) }
func (s *completionStream) Write(p []byte) (int, error) { return s.output.Write(p) }

func TestCompletionRealKeys(t *testing.T) {
	f := setup(t)
	for _, tc := range []struct{ name, keys, want string }{
		{"down", "proxy \t\x1b[B\r\r", "proxy list"},
		{"right", "proxy \t\x1b[C\r\r", "proxy list"},
		{"up-wrap", "proxy \t\x1b[A\r\r", "proxy delete"},
		{"left-wrap", "proxy \t\x1b[D\r\r", "proxy delete"},
		{"backtab", "proxy \t\x1b[Z\r\r", "proxy delete"},
		{"cycle", "proxy \t\t\t\x1b[A\r\r", "proxy list"},
		{"cancel", "proxy \t\x07list\r", "proxy list"},
		{"single-cancel", "proxy cr\t\x07eate\r", "proxy create"},
		{"single-cycle", "proxy cr\t\x1b[D\x1b[Z\r\r", "proxy create"},
		{"edit-after-selection", "proxy \t\x1b[B\r\x1b[D\x7fX\r", "proxy liXt"},
		{"middle-of-token", "proxy create\x1b[D\x1b[D\x1b[D\t\r\r", "proxy create"},
		{"cursor-before-suffix", "proxy cr suffix\x1b[D\x1b[D\x1b[D\x1b[D\x1b[D\x1b[D\x1b[D\tX\r", "proxy createX suffix"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rw := &completionStream{input: strings.NewReader(tc.keys + "REMOTE")}
			terminal := console.NewTerminal(rw, "ghb> ")
			f.c.setupCompletion(f.l, terminal)
			got, err := terminal.ReadLine()
			if err != nil || got != tc.want {
				t.Fatalf("got %q %v; want %q", got, err, tc.want)
			}
			remaining, _ := io.ReadAll(rw.input)
			if string(remaining) != "REMOTE" {
				t.Fatalf("stole target input: %q", remaining)
			}
		})
	}
}

func TestSingleCompletionRequiresAcceptance(t *testing.T) {
	f := setup(t)
	for _, input := range []string{"proxy cr", "clr", "connect ac"} {
		rw := &completionStream{input: strings.NewReader(input + "\t\r")}
		terminal := console.NewTerminal(rw, "ghb> ")
		f.c.setupCompletion(f.l, terminal)
		line, err := terminal.ReadLine()
		if err != io.EOF {
			t.Fatalf("first Enter submitted single candidate %q: %v", line, err)
		}
		if !strings.Contains(rw.output.String(), "1/1") {
			t.Fatal("single preview lacks acceptance instructions")
		}
	}
}

func TestSingleDeleteCompletionOverSSH(t *testing.T) {
	f := setup(t)
	ticket, _ := f.ticket(t, Spec{Modes: []string{"shell"}})
	if err := f.c.Revoke(f.l.User, ticket.ID, f.l.Source); err != nil {
		t.Fatal(err)
	}
	client, err := ssh.Dial("tcp", f.address, &ssh.ClientConfig{User: "owner", Auth: []ssh.AuthMethod{ssh.PublicKeys(f.sign)}, HostKeyCallback: ssh.FixedHostKey(f.c.Signer.PublicKey()), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err = session.RequestPty("xterm", 24, 80, nil); err != nil {
		t.Fatal(err)
	}
	in, _ := session.StdinPipe()
	out, _ := session.StdoutPipe()
	if err = session.Shell(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- func() error {
			until := func(want string) error {
				var output strings.Builder
				for !strings.HasSuffix(output.String(), want) {
					var b [1]byte
					n, err := out.Read(b[:])
					if n > 0 {
						output.WriteByte(b[0])
					}
					if err != nil {
						return fmt.Errorf("waiting for %q: %w; output=%q", want, err, output.String())
					}
				}
				return nil
			}
			if err := until("\x1b[5C"); err != nil {
				return err
			}
			prefix := "proxy delete " + ticket.ID[:len(ticket.ID)-2]
			// First Enter must only accept. Clear the line and run whoami as
			// a synchronization barrier, then inspect the credential record.
			if _, err := io.WriteString(in, prefix+"\t\r\x15whoami\r"); err != nil {
				return err
			}
			if err := until("用户ID: "); err != nil {
				return err
			}
			if err := until("\x1b[5C"); err != nil {
				return err
			}
			var current Ticket
			if err := f.c.Store.Get("ticket", ticket.ID, &current); err != nil {
				return fmt.Errorf("first Enter deleted the credential: %w", err)
			}
			// With the second Enter, the same completed deletion must execute.
			if _, err := io.WriteString(in, prefix+"\t\r\r"); err != nil {
				return err
			}
			if err := until("已删除凭据记录，审计日志保留\r\n"); err != nil {
				return err
			}
			if err := until("\x1b[5C"); err != nil {
				return err
			}
			if err := f.c.Store.Get("ticket", ticket.ID, &current); err == nil {
				return fmt.Errorf("second Enter did not delete the credential")
			}
			if _, err := io.WriteString(in, "exit\r"); err != nil {
				return err
			}
			_, err := io.Copy(io.Discard, out)
			return err
		}()
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("single-candidate deletion confirmation stalled")
	}
}

func TestCompletionReplacementSpans(t *testing.T) {
	f := setup(t)
	var asset Asset
	if err := f.c.Store.Get("asset", "asset", &asset); err != nil {
		t.Fatal(err)
	}
	asset.Name = "中文 服务器"
	if err := f.c.Store.Put("asset", asset.ID, asset); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		line string
		pos  int
		want string
	}{
		{"proxy create", len("proxy cr"), "proxy create"},
		{"proxy cr suffix", len("proxy cr"), "proxy create suffix"},
		{"connect 中文 服务xxx 3600", len("connect 中文 服"), "connect 中文 服务器 3600"},
		{"connect 中文  3600 ", len("connect 中文"), "connect 中文 服务器  3600 "},
		{"connect 中文 ", len("connect 中文 "), "connect 中文 服务器"},
		{"  connect 中文", len("  connect 中文"), "  connect 中文 服务器"},
	} {
		xs := f.c.completions(f.l, tc.line, tc.pos)
		if len(xs) != 1 || xs[0].value != tc.want {
			t.Fatalf("%q @ %d: %v; want %q", tc.line, tc.pos, xs, tc.want)
		}
	}
	// Complete in the middle of a Chinese argument with a duration to its
	// right, then type at the returned cursor position (before that duration).
	keys := "connect 中文 服务xxx 3600" + strings.Repeat("\x1b[D", len([]rune("务xxx 3600"))) + "\tX\r"
	rw := &completionStream{input: strings.NewReader(keys)}
	terminal := console.NewTerminal(rw, "ghb> ")
	f.c.setupCompletion(f.l, terminal)
	if got, err := terminal.ReadLine(); err != nil || got != "connect 中文 服务器X 3600" {
		t.Fatalf("Chinese completion/cursor: %q %v", got, err)
	}
	for _, tc := range []struct {
		line string
		pos  int
	}{
		{"connect acct 3600", len("connect acct 36")},
		{"中文", 1},
		{"help", -1},
		{"help", 5},
	} {
		if xs := f.c.completions(f.l, tc.line, tc.pos); len(xs) != 0 {
			t.Fatalf("unexpected completions: %v", xs)
		}
	}
	asset.Name = "room 2"
	if err := f.c.Store.Put("asset", asset.ID, asset); err != nil {
		t.Fatal(err)
	}
	xs := f.c.completions(f.l, "connect room 2", len("connect room 2"))
	if len(xs) != 1 || xs[0].value != "connect room 2" {
		t.Fatalf("numeric name suffix treated as duration: %v", xs)
	}
}

func TestCompletionPartialNumericServerName(t *testing.T) {
	f := setup(t)
	var asset Asset
	if err := f.c.Store.Get("asset", "asset", &asset); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, input, want string }{
		{"room 20", "connect room 2", "connect room 20"},
		{"Room 20", "connect room 2", "connect Room 20"},
		{"中文机房 20", "connect 中文机房 2", "connect 中文机房 20"},
	} {
		asset.Name = tc.name
		if err := f.c.Store.Put("asset", asset.ID, asset); err != nil {
			t.Fatal(err)
		}
		xs := f.c.completions(f.l, tc.input, len(tc.input))
		if len(xs) != 1 || xs[0].value != tc.want {
			t.Fatalf("%q: %v; want %q", tc.input, xs, tc.want)
		}
		rw := &completionStream{input: strings.NewReader(tc.input + "\t\r\r")}
		terminal := console.NewTerminal(rw, "ghb> ")
		f.c.setupCompletion(f.l, terminal)
		got, err := terminal.ReadLine()
		if err != nil || got != tc.want {
			t.Fatalf("Tab: %q %v; want %q", got, err, tc.want)
		}
		account, duration, err := f.c.connectTarget(f.l, io.Discard, func() (string, error) { t.Fatal("single account prompted"); return "", io.EOF }, strings.TrimPrefix(got, "connect "))
		if err != nil || account != "acct" || duration != 7200 {
			t.Fatalf("completed numeric name parsed as duration: %q %d %v", account, duration, err)
		}
	}
	asset.Name = "room 20"
	if err := f.c.Store.Put("asset", asset.ID, asset); err != nil {
		t.Fatal(err)
	}
	line := "connect room 2 3600"
	xs := f.c.completions(f.l, line, len("connect room 2"))
	if len(xs) != 1 || xs[0].value != "connect room 20 3600" {
		t.Fatalf("lost explicit duration: %v", xs)
	}
	if xs = f.c.completions(f.l, line, len(line)); len(xs) != 0 {
		t.Fatalf("completed duration as a target: %v", xs)
	}
}

func TestNumericCompletionPrefixRespectsAvailabilityAndPermissions(t *testing.T) {
	f := setup(t)
	var asset Asset
	if err := f.c.Store.Get("asset", "asset", &asset); err != nil {
		t.Fatal(err)
	}
	asset.Name = "room"
	if err := f.c.Store.Put("asset", asset.ID, asset); err != nil {
		t.Fatal(err)
	}
	prefixAsset := asset
	prefixAsset.ID, prefixAsset.Name = "prefix-asset", "room 20"
	if err := f.c.Store.Put("asset", prefixAsset.ID, prefixAsset); err != nil {
		t.Fatal(err)
	}
	if err := f.c.Store.Put("account", "prefix-account", Account{ID: "prefix-account", Asset: prefixAsset.ID, Name: "other", Credential: "cred", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	// A complete "room" target also exists; its optional duration must not
	// prevent completing the authorized "room 20" prefix.
	xs := f.c.completions(f.l, "connect room 2", len("connect room 2"))
	if len(xs) != 1 || xs[0].value != "connect room 20" {
		t.Fatalf("duration won over authorized name prefix: %v", xs)
	}
	if err := f.c.Store.Put("user", "reader", User{ID: "reader", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := f.c.Store.Put("grant", "direct", Grant{ID: "direct", Subject: "reader", Issuer: f.l.User, Actions: []string{"shell.direct"}, Resources: []string{"acct"}, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"unauthorized", "source-denied", "disabled"} {
		t.Run(scenario, func(t *testing.T) {
			l := &Live{User: "reader", Source: f.l.Source}
			if scenario == "source-denied" {
				if err := f.c.Store.Put("grant", "prefix-direct", Grant{ID: "prefix-direct", Subject: "reader", Issuer: f.l.User, Actions: []string{"shell.direct"}, Resources: []string{"prefix-account"}, Enabled: true, CIDRs: []string{"192.0.2.0/24"}}); err != nil {
					t.Fatal(err)
				}
			}
			if scenario == "disabled" {
				l = f.l
				prefixAsset.Enabled = false
				if err := f.c.Store.Put("asset", prefixAsset.ID, prefixAsset); err != nil {
					t.Fatal(err)
				}
			}
			// An unavailable prefix must not change where the authorized
			// target ends, or completing "room" would silently remove " 2".
			xs := f.c.completions(l, "connect room 2", len("connect room"))
			if len(xs) != 1 || xs[0].value != "connect room 2" {
				t.Fatalf("unavailable prefix changed duration parsing: %v", xs)
			}
		})
	}
}

func TestMenuArrowCompletionOverSSH(t *testing.T) {
	f := setup(t)
	client, err := ssh.Dial("tcp", f.address, &ssh.ClientConfig{User: "owner", Auth: []ssh.AuthMethod{ssh.PublicKeys(f.sign)}, HostKeyCallback: ssh.FixedHostKey(f.c.Signer.PublicKey()), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err = session.RequestPty("xterm", 6, 28, nil); err != nil {
		t.Fatal(err)
	}
	in, _ := session.StdinPipe()
	out, _ := session.StdoutPipe()
	if err = session.Shell(); err != nil {
		t.Fatal(err)
	}
	done := make(chan string, 1)
	go func() { b, _ := io.ReadAll(out); done <- string(b) }()
	fmt.Fprint(in, "proxy \t\x1b[B\r\rexit\r")
	select {
	case output := <-done:
		if !strings.Contains(output, "你还没有申请临时账号。") {
			t.Fatalf("down arrow did not select proxy list: %q", output)
		}
		if strings.Contains(output, "JSON 申请") || strings.Contains(output, "补全候选（") {
			t.Fatalf("executed wrong command or used append-only pager: %q", output)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("arrow completion stalled SSH menu")
	}
}

func TestMenuTabClearAndCredentialList(t *testing.T) {
	f := setup(t)
	ticket, pw := f.ticket(t, Spec{Modes: []string{"shell", "exec"}, Command: "uname"})
	client, e := ssh.Dial("tcp", f.address, &ssh.ClientConfig{User: "owner", Auth: []ssh.AuthMethod{ssh.PublicKeys(f.sign)}, HostKeyCallback: ssh.FixedHostKey(f.c.Signer.PublicKey()), Timeout: 5 * time.Second})
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	session, e := client.NewSession()
	if e != nil {
		t.Fatal(e)
	}
	defer session.Close()
	if e = session.RequestPty("xterm", 24, 80, nil); e != nil {
		t.Fatal(e)
	}
	in, _ := session.StdinPipe()
	out, _ := session.StdoutPipe()
	if e = session.Shell(); e != nil {
		t.Fatal(e)
	}
	done := make(chan string, 1)
	go func() { b, _ := io.ReadAll(out); done <- string(b) }()
	// clear via fuzzy completion; review the existing account, show exec only, return.
	fmt.Fprint(in, "clr\t\r\rproxy list\r1\r2\r0\r0\rexit\r")
	select {
	case output := <-done:
		for _, want := range []string{"\x1b[3J", ticket.Username, pw, "[固定命令]", "uname"} {
			if !strings.Contains(output, want) {
				t.Fatalf("missing %q in %q", want, output)
			}
		}
		if strings.Contains(output, "[shell]") {
			t.Fatal("unselected shell command printed")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("interactive menu stalled")
	}
}

func TestSingleAndBulkDeletionEligibility(t *testing.T) {
	cases := []struct {
		name                      string
		revoked                   bool
		expires                   int64
		used, total, active       int
		connected, other, allowed bool
	}{
		{name: "unused", expires: now() + 300, total: 2},
		{name: "partially-used", expires: now() + 300, used: 1, total: 2},
		{name: "revoked", revoked: true, expires: now() + 300, total: 2, allowed: true},
		{name: "expired", expires: now() - 1, total: 2, allowed: true},
		{name: "exhausted", expires: now() + 300, used: 2, total: 2, allowed: true},
		{name: "active-revoked", revoked: true, expires: now() + 300, total: 2, active: 1},
		{name: "active-expired", expires: now() - 1, total: 2, active: 1},
		{name: "active-exhausted", expires: now() + 300, used: 2, total: 2, active: 1},
		{name: "connected-map", revoked: true, expires: now() + 300, total: 2, connected: true},
		{name: "other-owner", revoked: true, expires: now() - 1, total: 2, other: true},
	}
	for _, bulk := range []bool{false, true} {
		t.Run(fmt.Sprint("bulk=", bulk), func(t *testing.T) {
			f := setup(t)
			for _, tc := range cases {
				owner := f.l.User
				if tc.other {
					owner = "other"
				}
				ticket := Ticket{ID: tc.name, Owner: owner, Revoked: tc.revoked, Expires: tc.expires, Used: tc.used, Active: tc.active, Spec: Spec{Total: tc.total}}
				if e := f.c.Store.Put("ticket", ticket.ID, ticket); e != nil {
					t.Fatal(e)
				}
				f.c.Store.Put("ticket-secret", ticket.ID, map[string]string{"password": "temporary"})
				f.c.Store.Put("ticket-failures", ticket.ID, map[string]int{"count": 1})
				if tc.connected {
					f.c.mu.Lock()
					f.c.live["active-test"] = &Live{Ticket: ticket.ID}
					f.c.mu.Unlock()
				}
			}
			defer func() { f.c.mu.Lock(); delete(f.c.live, "active-test"); f.c.mu.Unlock() }()
			if bulk {
				var output bytes.Buffer
				choices := []string{"d all", "0"}
				i := 0
				if e := f.c.proxyListMenu(f.l, &output, func() (string, error) {
					if i >= len(choices) {
						return "", io.EOF
					}
					s := choices[i]
					i++
					return s, nil
				}); e != nil {
					t.Fatal(e)
				}
				if !strings.Contains(output.String(), "已删除 3 个账号记录，跳过 6 个") {
					t.Fatal(output.String())
				}
			} else {
				for _, tc := range cases {
					e := f.c.DeleteTicket(f.l, tc.name)
					if (e == nil) != tc.allowed {
						t.Fatalf("%s: %v", tc.name, e)
					}
				}
			}
			for _, tc := range cases {
				for _, kind := range []string{"ticket", "ticket-secret", "ticket-failures"} {
					var value any
					e := f.c.Store.Get(kind, tc.name, &value)
					if (e != nil) != tc.allowed {
						t.Fatalf("%s %s: deleted=%v", tc.name, kind, e != nil)
					}
				}
			}
			events, _ := f.c.Store.Events(100)
			count := 0
			for _, event := range events {
				if event.Action == "proxy.delete" {
					count++
				}
			}
			if count != 3 {
				t.Fatalf("delete audit count %d", count)
			}
		})
	}
}

func TestConnectByServerName(t *testing.T) {
	f := setup(t)
	var b bytes.Buffer
	noPrompt := func() (string, error) { t.Fatal("single account prompted"); return "", io.EOF }
	for _, args := range []string{"acct", "target", "target 1800", "acct 1800"} {
		id, duration, err := f.c.connectTarget(f.l, &b, noPrompt, args)
		wantDuration := 7200
		if strings.HasSuffix(args, "1800") {
			wantDuration = 1800
		}
		if err != nil || id != "acct" || duration != wantDuration {
			t.Fatalf("%q: %q %d %v", args, id, duration, err)
		}
	}
	var asset Asset
	f.c.Store.Get("asset", "asset", &asset)
	asset.Name = "中文 服务器 123"
	f.c.Store.Put("asset", asset.ID, asset)
	for _, args := range []string{asset.Name, asset.Name + " 1800"} {
		if id, _, err := f.c.connectTarget(f.l, &b, noPrompt, args); err != nil || id != "acct" {
			t.Fatal(args, id, err)
		}
	}
	if xs := f.c.completions(f.l, "connect 中文 服", len("connect 中文 服")); len(xs) != 1 || xs[0].value != "connect "+asset.Name {
		t.Fatal("server name completion", xs)
	}
	for _, args := range []string{"", "unknown", "acct invalid", "acct 9", "acct 99999999999999999999999999"} {
		if _, _, err := f.c.connectTarget(f.l, &b, noPrompt, args); err == nil {
			t.Fatal("accepted invalid target/duration", args)
		}
	}
}

func TestConnectAccountSelection(t *testing.T) {
	f := setup(t)
	f.c.Store.Put("account", "acct2", Account{ID: "acct2", Asset: "asset", Name: "other", Credential: "cred", Enabled: true})
	// Identical server names must remain distinguishable in the picker.
	f.c.Store.Put("asset", "asset2", Asset{ID: "asset2", Name: "target", Host: "192.0.2.1", Port: 2222, Enabled: true})
	f.c.Store.Put("account", "acct3", Account{ID: "acct3", Asset: "asset2", Name: "deploy", Credential: "cred", Enabled: true})
	var b bytes.Buffer
	inputs := []string{"bad", "4", "2"}
	i := 0
	id, duration, err := f.c.connectTarget(f.l, &b, func() (string, error) { s := inputs[i]; i++; return s, nil }, "target 1800")
	if err != nil || id != "acct2" || duration != 1800 || i != 3 {
		t.Fatal(id, duration, i, err)
	}
	for _, want := range []string{"无效选择", "acct", "acct2", "acct3", "192.0.2.1:2222"} {
		if !strings.Contains(b.String(), want) {
			t.Fatal("missing picker detail", want, b.String())
		}
	}
	for _, input := range []string{"0", ""} {
		if id, _, err := f.c.connectTarget(f.l, &b, func() (string, error) { return input, nil }, "target"); err != nil || id != "" {
			t.Fatal("cancel failed", id, err)
		}
	}
	if _, _, err := f.c.connectTarget(f.l, &b, func() (string, error) { return "", io.EOF }, "target"); err != io.EOF {
		t.Fatal("EOF lost", err)
	}
	if id, _, err := f.c.connectTarget(f.l, &b, func() (string, error) { t.Fatal("ID prompted"); return "", io.EOF }, "acct"); err != nil || id != "acct" {
		t.Fatal("ID compatibility", id, err)
	}
	// An existing account ID wins over a colliding asset name, even if disabled.
	f.c.Store.Put("account", "target", Account{ID: "target", Enabled: false})
	if xs, err := f.c.connectChoices(f.l, "target"); err != nil || len(xs) != 0 {
		t.Fatal("unavailable ID fell back to a name", xs, err)
	}
}

func TestConnectFiltersUnavailableAndUnauthorizedAccounts(t *testing.T) {
	f := setup(t)
	f.c.Store.Put("user", "reader", User{ID: "reader", Enabled: true})
	f.c.Store.Put("grant", "direct", Grant{ID: "direct", Subject: "reader", Issuer: f.l.User, Actions: []string{"shell.direct"}, Resources: []string{"acct"}, Enabled: true, CIDRs: []string{"127.0.0.0/8"}})
	l := &Live{User: "reader", Source: f.l.Source}
	f.c.Store.Put("account", "hidden", Account{ID: "hidden", Asset: "asset", Name: "hidden-user", Credential: "cred", Enabled: true})
	var b bytes.Buffer
	noPrompt := func() (string, error) { t.Fatal("unavailable account offered"); return "", io.EOF }
	if id, _, err := f.c.connectTarget(l, &b, noPrompt, "target"); err != nil || id != "acct" {
		t.Fatal("authorized account not selected", id, err)
	}
	l.Source = "192.0.2.1:1234"
	if xs, _ := f.c.connectChoices(l, "target"); len(xs) != 0 {
		t.Fatal("source restriction ignored", xs)
	}
	l.Source = f.l.Source
	for _, kind := range []string{"account", "asset", "credential"} {
		key := map[string]string{"account": "acct", "asset": "asset", "credential": "cred"}[kind]
		var record map[string]any
		f.c.Store.Get(kind, key, &record)
		record["enabled"] = false
		f.c.Store.Put(kind, key, record)
		if xs, _ := f.c.connectChoices(l, "target"); len(xs) != 0 {
			t.Fatal("disabled dependency offered", kind, xs)
		}
		record["enabled"] = true
		f.c.Store.Put(kind, key, record)
	}
	if xs := f.c.completions(l, "connect tar", len("connect tar")); len(xs) != 1 {
		t.Fatal("missing or duplicate server completion", xs)
	}
	if xs := f.c.completions(&Live{User: "nobody"}, "connect ", len("connect ")); len(xs) != 0 {
		t.Fatal("completion exposed unauthorized targets", xs)
	}
}

func TestMenuConnectByServerName(t *testing.T) {
	for _, multiple := range []bool{false, true} {
		t.Run(fmt.Sprint("multiple=", multiple), func(t *testing.T) {
			f := setup(t)
			if multiple {
				f.c.Store.Put("account", "acct2", Account{ID: "acct2", Asset: "asset", Name: "other", Credential: "cred", Enabled: true})
			}
			client, err := ssh.Dial("tcp", f.address, &ssh.ClientConfig{User: "owner", Auth: []ssh.AuthMethod{ssh.PublicKeys(f.sign)}, HostKeyCallback: ssh.FixedHostKey(f.c.Signer.PublicKey()), Timeout: 5 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			session, err := client.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			defer session.Close()
			in, _ := session.StdinPipe()
			out, _ := session.StdoutPipe()
			if err := session.Shell(); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				var output strings.Builder
				until := func(want string) error {
					for !strings.HasSuffix(output.String(), want) {
						var b [1]byte
						n, err := out.Read(b[:])
						if n > 0 {
							output.WriteByte(b[0])
						}
						if err != nil {
							return fmt.Errorf("waiting for %q: %w; output=%q", want, err, output.String())
						}
					}
					return nil
				}
				if err := until("ghb> "); err != nil {
					done <- err
					return
				}
				fmt.Fprint(in, "connect target 1800\n")
				if multiple {
					if err := until("输入账号序号: "); err != nil {
						done <- err
						return
					}
					fmt.Fprint(in, "2\n")
				}
				if err := until("TARGET-SHELL\n"); err != nil {
					done <- err
					return
				}
				fmt.Fprint(in, "hello")
				if err := until("ghb> "); err != nil {
					done <- err
					return
				}
				fmt.Fprint(in, "exit\n")
				_, err := io.Copy(io.Discard, out)
				done <- err
			}()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("server-name connection stalled")
			}
			events, _ := f.c.Store.Events(100)
			wantAccount := "acct"
			if multiple {
				wantAccount = "acct2"
			}
			for _, event := range events {
				if event.Action == "direct.start" && event.Resource == wantAccount {
					return
				}
			}
			t.Fatal("selected account not connected or audited")
		})
	}
}

func TestMenuConnectLineEndingHandoff(t *testing.T) {
	for _, tc := range []struct {
		name, initial, afterReady, want string
		multiple                        bool
	}{
		{"CRLF-queued", "connect acct\r\nhello", "", "hello", false},
		{"CRLF-fragmented", "connect acct\r", "\nhello", "hello", false},
		{"CR-only", "connect acct\r", "hello", "hello", false},
		{"CR-preserve-later-LF", "connect acct\r", "h\nabc", "h\nabc", false},
		{"LF-only", "connect acct\nhello", "", "hello", false},
		{"preserve-next-LF", "connect acct\r\n\nabcd", "", "\nabcd", false},
		{"numeric-prompt-CRLF", "connect target\r\n", "1\r\nhello", "hello", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t)
			if tc.multiple {
				if err := f.c.Store.Put("account", "acct2", Account{ID: "acct2", Asset: "asset", Name: "other", Credential: "cred", Enabled: true}); err != nil {
					t.Fatal(err)
				}
			}
			client, err := ssh.Dial("tcp", f.address, &ssh.ClientConfig{User: "owner", Auth: []ssh.AuthMethod{ssh.PublicKeys(f.sign)}, HostKeyCallback: ssh.FixedHostKey(f.c.Signer.PublicKey()), Timeout: 5 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			session, err := client.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			defer session.Close()
			if err = session.RequestPty("xterm", 24, 80, nil); err != nil {
				t.Fatal(err)
			}
			in, _ := session.StdinPipe()
			out, _ := session.StdoutPipe()
			if err = session.Shell(); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				done <- func() error {
					until := func(want string) error {
						var output strings.Builder
						for !strings.HasSuffix(output.String(), want) {
							var b [1]byte
							n, err := out.Read(b[:])
							if n > 0 {
								output.WriteByte(b[0])
							}
							if err != nil {
								return fmt.Errorf("waiting for %q: %w; output=%q", want, err, output.String())
							}
						}
						return nil
					}
					// The renderer positions the cursor after drawing the prompt.
					if err := until("\x1b[5C"); err != nil {
						return err
					}
					if _, err := io.WriteString(in, tc.initial); err != nil {
						return err
					}
					if tc.multiple {
						if err := until("\x1b[5C"); err != nil {
							return err
						}
						if _, err := io.WriteString(in, tc.afterReady); err != nil {
							return err
						}
					}
					if err := until("TARGET-SHELL\n"); err != nil {
						return err
					}
					if !tc.multiple && tc.afterReady != "" {
						if _, err := io.WriteString(in, tc.afterReady); err != nil {
							return err
						}
					}
					got := make([]byte, len(tc.want))
					if _, err := io.ReadFull(out, got); err != nil {
						return err
					}
					if string(got) != tc.want {
						return fmt.Errorf("target received %q; want exactly %q", got, tc.want)
					}
					if err := until("\x1b[5C"); err != nil {
						return err
					}
					_, err := io.WriteString(in, "exit\r\n")
					if err != nil {
						return err
					}
					_, err = io.Copy(io.Discard, out)
					return err
				}()
			}()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("line-ending handoff stalled")
			}
		})
	}
}

func TestCompletionOmitsTerminalControlCharacters(t *testing.T) {
	f := setup(t)
	var asset Asset
	if err := f.c.Store.Get("asset", "asset", &asset); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"target\x1b[2J",                     // ANSI screen control
		"target\x1b]52;c;c2VjcmV0\a",        // OSC clipboard control
		"target\rconnect other", "target\n", // line controls
		"target\t", "target\x00", "target\x7f", "target\u009b2J",
	} {
		t.Run(fmt.Sprintf("%q", name), func(t *testing.T) {
			asset.Name = name
			if err := f.c.Store.Put("asset", asset.ID, asset); err != nil {
				t.Fatal(err)
			}
			xs := f.c.completions(f.l, "connect ", len("connect "))
			if len(xs) != 1 || xs[0].value != "connect acct" {
				t.Fatal("unsafe name offered or account ID lost", xs)
			}
			// Exercise the actual callback that hands the replacement to x/console.
			terminal := console.NewTerminal(&bytes.Buffer{}, "ghb> ")
			f.c.setupCompletion(f.l, terminal)
			line, _, ok := terminal.AutoCompleteCallback("connect tar", len("connect tar"), '\t')
			if !ok || line != "connect tar" {
				t.Fatalf("unsafe callback replacement: %q", line)
			}
		})
	}
	// A display-safe name must remain exact, including Chinese text and spaces.
	asset.Name = "中文 服务器"
	if err := f.c.Store.Put("asset", asset.ID, asset); err != nil {
		t.Fatal(err)
	}
	xs := f.c.completions(f.l, "connect 中文", len("connect 中文"))
	if len(xs) != 1 || xs[0].value != "connect "+asset.Name {
		t.Fatal("safe name changed", xs)
	}
}
