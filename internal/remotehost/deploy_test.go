package remotehost

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

// exitError 通过回环 SSH 连接取得真实的 *ssh.ExitError。
func exitError(t *testing.T, code uint32) error {
	t.Helper()
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(private)
	config := &ssh.ServerConfig{NoClientAuth: true}
	config.AddHostKey(signer)
	// SSH 双方先同时写版本串，net.Pipe 无缓冲会死锁，这里用回环 TCP。
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		serverConn, err := listener.Accept()
		if err != nil {
			return
		}
		defer serverConn.Close()
		_, channels, requests, err := ssh.NewServerConn(serverConn, config)
		if err != nil {
			return
		}
		go ssh.DiscardRequests(requests)
		for in := range channels {
			channel, requests, err := in.Accept()
			if err != nil {
				return
			}
			go func() {
				for request := range requests {
					request.Reply(request.Type == "exec", nil)
					if request.Type == "exec" {
						channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{code}))
						channel.Close()
					}
				}
			}()
		}
	}()
	clientConn, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn, channels, requests, err := ssh.NewClientConn(clientConn, listener.Addr().String(), &ssh.ClientConfig{User: "test", HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	if err != nil {
		t.Fatal(err)
	}
	client := ssh.NewClient(conn, channels, requests)
	t.Cleanup(func() { client.Close() })
	_, err = runSSH(client, "true", nil)
	var exit *ssh.ExitError
	if !errors.As(err, &exit) || exit.ExitStatus() != int(code) {
		t.Fatalf("got %v, want exit status %d", err, code)
	}
	return err
}

func TestDeploymentErrorMapsExitStatus(t *testing.T) {
	for _, tc := range []struct {
		code     uint32
		want     string
		contains []string
	}{
		{61, "cloud_setup_failed", []string{"x86_64", "ARM64"}},
		{62, "cloud_setup_failed", []string{"cgroup v2"}},
		{77, "cloud_setup_failed", []string{"user@<UID>.service", "Delegate=cpu memory pids", "daemon-reload", "重新登录"}},
		{78, "cloud_setup_failed", []string{"架构不匹配"}},
		{99, "server_entry_failed", nil},
	} {
		var got *Error
		if !errors.As(deploymentError(exitError(t, tc.code)), &got) || got.Code != tc.want {
			t.Fatalf("exit %d: got %#v, want code %s", tc.code, got, tc.want)
		}
		for _, text := range tc.contains {
			if !strings.Contains(got.Message, text) {
				t.Errorf("exit %d: message %q lacks %q", tc.code, got.Message, text)
			}
		}
	}
	var got *Error
	if !errors.As(deploymentError(errors.New("dial")), &got) || got.Code != "server_entry_failed" {
		t.Fatalf("non-exit error: got %#v", got)
	}
}

func TestParseMissingArch(t *testing.T) {
	cases := []struct {
		input string
		arch  string
		ok    bool
	}{
		{"missing", "amd64", true},
		{"missing:amd64", "amd64", true},
		{"missing:arm64", "arm64", true},
		{"missing:riscv64", "", false},
		{"manual", "", false},
		{"managed", "", false},
		{"", "", false},
	}
	for _, tc := range cases {
		arch, ok := parseMissingArch(tc.input)
		if arch != tc.arch || ok != tc.ok {
			t.Errorf("parseMissingArch(%q) = (%q, %v), want (%q, %v)", tc.input, arch, ok, tc.arch, tc.ok)
		}
	}
}

func TestOpenCloudPayloadSelectsArchAndExplainsMissingARM64(t *testing.T) {
	dir := t.TempDir()
	amd64Data := []byte("amd64-cloud-kit-payload")
	amd64Sum := sha256.Sum256(amd64Data)
	amd64Hex := hex.EncodeToString(amd64Sum[:])
	if err := os.WriteFile(filepath.Join(dir, "cloud-linux-amd64.tar"), amd64Data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cloud-linux-amd64.tar.sha256"), []byte(amd64Hex+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	file, size, digest, err := openCloudPayload(dir, "amd64")
	if err != nil {
		t.Fatalf("openCloudPayload(amd64): %v", err)
	}
	file.Close()
	if size != int64(len(amd64Data)) || digest != amd64Hex {
		t.Fatalf("amd64 payload = (%d, %q), want (%d, %q)", size, digest, len(amd64Data), amd64Hex)
	}

	// Missing ARM64 kit must return a clear ARM64-specific payload_missing error.
	if _, _, _, err := openCloudPayload(dir, "arm64"); err == nil {
		t.Fatal("expected error when cloud-linux-arm64.tar is absent")
	} else {
		var structured *Error
		if !errors.As(err, &structured) || structured.Code != "payload_missing" || !strings.Contains(structured.Message, "ARM64") {
			t.Fatalf("missing arm64 error = %#v, want payload_missing mentioning ARM64", err)
		}
	}

	// Empty ARM64 archive must be rejected even if checksum exists.
	if err := os.WriteFile(filepath.Join(dir, "cloud-linux-arm64.tar"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cloud-linux-arm64.tar.sha256"), []byte(strings.Repeat("a", 64)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := openCloudPayload(dir, "arm64"); err == nil {
		t.Fatal("expected error for empty arm64 archive")
	}

	// Invalid checksum format must be rejected without falsely claiming ARM64 kit is absent.
	if err := os.WriteFile(filepath.Join(dir, "cloud-linux-arm64.tar"), []byte("arm64-kit"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cloud-linux-arm64.tar.sha256"), []byte("not-a-sha256\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := openCloudPayload(dir, "arm64"); err == nil {
		t.Fatal("expected error for malformed sha256")
	} else {
		var structured *Error
		if !errors.As(err, &structured) || structured.Code != "payload_missing" || !strings.Contains(structured.Message, "校验文件无效") {
			t.Fatalf("malformed sha256 error = %#v, want payload_missing mentioning 校验文件无效", err)
		}
	}

	// Unsupported arch must fail closed.
	if _, _, _, err := openCloudPayload(dir, "riscv64"); err == nil {
		t.Fatal("expected error for unsupported architecture")
	}
}

type deploySSHFixture struct {
	mu           sync.Mutex
	probeOutput  string
	installExit  uint32
	uploaded     []byte
	installCmd   string
	commands     []string
	manifestJSON []byte
	client       *ssh.Client
}

func newDeploySSHFixture(t *testing.T, probeOutput string, installExit uint32) *deploySSHFixture {
	t.Helper()
	_, hostPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPrivate)
	if err != nil {
		t.Fatal(err)
	}
	_, clientPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientSigner, err := ssh.NewSignerFromKey(clientPrivate)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })

	manifestBytes, _ := json.Marshal(ServerManifest{
		APIProtocol: APIProtocol,
		InstanceID:  strings.Repeat("b", 64),
		Version:     "0.2.2",
		Platform:    "linux",
		Runtime:     "container",
		Origin:      "http://127.0.0.1:17890",
		Ticket:      strings.Repeat("c", 64),
	})
	f := &deploySSHFixture{
		probeOutput:  probeOutput,
		installExit:  installExit,
		manifestJSON: manifestBytes,
	}
	serverCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if !bytes.Equal(key.Marshal(), clientSigner.PublicKey().Marshal()) {
				return nil, errors.New("unexpected key")
			}
			return nil, nil
		},
	}
	serverCfg.AddHostKey(hostSigner)

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		sconn, chans, reqs, err := ssh.NewServerConn(conn, serverCfg)
		if err != nil {
			return
		}
		defer sconn.Close()
		go ssh.DiscardRequests(reqs)
		for ch := range chans {
			if ch.ChannelType() != "session" {
				ch.Reject(ssh.UnknownChannelType, "unsupported")
				continue
			}
			channel, requests, err := ch.Accept()
			if err != nil {
				return
			}
			go f.handleSession(channel, requests)
		}
	}()

	clientCfg := &ssh.ClientConfig{
		User:            "ubuntu",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(clientSigner)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	}
	client, err := ssh.Dial("tcp", listener.Addr().String(), clientCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	f.client = client
	return f
}

func (f *deploySSHFixture) handleSession(channel ssh.Channel, requests <-chan *ssh.Request) {
	defer channel.Close()
	for req := range requests {
		if req.Type != "exec" {
			req.Reply(false, nil)
			continue
		}
		var payload struct{ Command string }
		_ = ssh.Unmarshal(req.Payload, &payload)
		req.Reply(true, nil)

		f.mu.Lock()
		f.commands = append(f.commands, payload.Command)
		f.mu.Unlock()

		var code uint32
		switch {
		case strings.Contains(payload.Command, "'cage-cloud' 'probe'"):
			_, _ = io.WriteString(channel, f.probeOutput)
			code = 0
		case strings.Contains(payload.Command, "'cage-cloud' 'install'"):
			data, _ := io.ReadAll(channel)
			f.mu.Lock()
			f.uploaded = data
			f.installCmd = payload.Command
			code = f.installExit
			f.mu.Unlock()
		case strings.Contains(payload.Command, "'cage-cloud' 'entry'"):
			_, _ = channel.Write(f.manifestJSON)
			code = 0
		case strings.Contains(payload.Command, "server-entry --json"):
			code = 1
		default:
			code = 2
		}
		_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{code}))
		return
	}
}

func writeFixtureKit(t *testing.T, dir, arch string, body []byte) string {
	t.Helper()
	sum := sha256.Sum256(body)
	hexSum := hex.EncodeToString(sum[:])
	base := filepath.Join(dir, "cloud-linux-"+arch+".tar")
	if err := os.WriteFile(base, body, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(base+".sha256", []byte(hexSum+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return hexSum
}

func TestCloudEntrySelectsMatchingArchPayloadOverSSH(t *testing.T) {
	profile := HostProfile{Name: "arm64-vps", Host: "127.0.0.1", User: "ubuntu", Platform: "linux", Auth: AuthConfig{Kind: "agent"}, Executable: "cage"}

	t.Run("missing arm64 without deploy requests confirmation", func(t *testing.T) {
		f := newDeploySSHFixture(t, "missing:arm64", 0)
		_, err := cloudEntryWithPayloadDir(context.Background(), f.client, profile, false, func(string) {}, t.TempDir())
		var structured *Error
		if !errors.As(err, &structured) || structured.Code != "deployment_required" {
			t.Fatalf("err = %#v, want deployment_required", err)
		}
	})

	t.Run("missing arm64 refuses amd64 kit fallback", func(t *testing.T) {
		dir := t.TempDir()
		writeFixtureKit(t, dir, "amd64", []byte("amd64-only-kit"))
		f := newDeploySSHFixture(t, "missing:arm64", 0)
		_, err := cloudEntryWithPayloadDir(context.Background(), f.client, profile, true, func(string) {}, dir)
		var structured *Error
		if !errors.As(err, &structured) || structured.Code != "payload_missing" || !strings.Contains(structured.Message, "ARM64") {
			t.Fatalf("err = %#v, want payload_missing mentioning ARM64", err)
		}
		if len(f.uploaded) != 0 {
			t.Fatalf("uploaded %d bytes to arm64 host when only amd64 kit existed", len(f.uploaded))
		}
	})

	t.Run("missing arm64 uploads arm64 kit and completes handshake", func(t *testing.T) {
		dir := t.TempDir()
		writeFixtureKit(t, dir, "amd64", []byte("amd64-kit-bytes"))
		armBody := []byte("arm64-kit-bytes-verified")
		armDigest := writeFixtureKit(t, dir, "arm64", armBody)

		f := newDeploySSHFixture(t, "missing:arm64", 0)
		var phases []string
		out, err := cloudEntryWithPayloadDir(context.Background(), f.client, profile, true, func(p string) {
			phases = append(phases, p)
		}, dir)
		if err != nil {
			t.Fatalf("cloudEntryWithPayloadDir(arm64): %v", err)
		}
		if !bytes.Equal(f.uploaded, armBody) {
			t.Fatalf("uploaded = %q, want %q", f.uploaded, armBody)
		}
		if !strings.Contains(f.installCmd, "'"+armDigest+"'") {
			t.Fatalf("install command did not include expected digest %s: %s", armDigest, f.installCmd)
		}
		if !bytes.Equal(out, f.manifestJSON) {
			t.Fatalf("manifest = %q, want %q", out, f.manifestJSON)
		}
		joined := strings.Join(phases, ",")
		for _, want := range []string{"cloud_detect", "cloud_upload_0", "cloud_install", "server_handshake"} {
			if !strings.Contains(joined, want) {
				t.Errorf("phases %q missing %q", joined, want)
			}
		}
	})

	t.Run("legacy missing and missing:amd64 upload amd64 kit", func(t *testing.T) {
		for _, probe := range []string{"missing", "missing:amd64"} {
			t.Run(probe, func(t *testing.T) {
				dir := t.TempDir()
				amdBody := []byte("amd64-kit-for-" + probe)
				writeFixtureKit(t, dir, "amd64", amdBody)
				writeFixtureKit(t, dir, "arm64", []byte("wrong-arm64-kit"))

				f := newDeploySSHFixture(t, probe, 0)
				if _, err := cloudEntryWithPayloadDir(context.Background(), f.client, profile, true, func(string) {}, dir); err != nil {
					t.Fatalf("cloudEntryWithPayloadDir(%s): %v", probe, err)
				}
				if !bytes.Equal(f.uploaded, amdBody) {
					t.Fatalf("uploaded = %q, want %q", f.uploaded, amdBody)
				}
			})
		}
	})

	t.Run("architecture mismatch exit 78 returns clear error", func(t *testing.T) {
		dir := t.TempDir()
		writeFixtureKit(t, dir, "arm64", []byte("corrupted-arch-kit"))
		f := newDeploySSHFixture(t, "missing:arm64", 78)
		_, err := cloudEntryWithPayloadDir(context.Background(), f.client, profile, true, func(string) {}, dir)
		var structured *Error
		if !errors.As(err, &structured) || structured.Code != "cloud_setup_failed" || !strings.Contains(structured.Message, "架构不匹配") {
			t.Fatalf("exit 78 error = %#v, want cloud_setup_failed mentioning architecture mismatch", err)
		}
	})

	t.Run("missing cgroup delegation exit 77 keeps upstream guidance", func(t *testing.T) {
		dir := t.TempDir()
		writeFixtureKit(t, dir, "arm64", []byte("unused-kit"))
		f := newDeploySSHFixture(t, "missing:arm64", 77)
		_, err := cloudEntryWithPayloadDir(context.Background(), f.client, profile, true, func(string) {}, dir)
		var structured *Error
		if !errors.As(err, &structured) || structured.Code != "cloud_setup_failed" || !strings.Contains(structured.Message, "Delegate=cpu memory pids") {
			t.Fatalf("exit 77 error = %#v, want cloud_setup_failed mentioning Delegate=cpu memory pids", err)
		}
	})

	t.Run("unsupported platform exit 61 mentions x86_64 and ARM64", func(t *testing.T) {
		dir := t.TempDir()
		writeFixtureKit(t, dir, "arm64", []byte("unused-kit"))
		f := newDeploySSHFixture(t, "missing:arm64", 61)
		_, err := cloudEntryWithPayloadDir(context.Background(), f.client, profile, true, func(string) {}, dir)
		var structured *Error
		if !errors.As(err, &structured) || structured.Code != "cloud_setup_failed" || !strings.Contains(structured.Message, "ARM64") {
			t.Fatalf("exit 61 error = %#v, want cloud_setup_failed mentioning ARM64", err)
		}
	})
}
