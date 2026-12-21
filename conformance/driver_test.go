package conformance

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// Driver generates and starts the function server of one language backend.
// It is the only part of the suite that knows the language: the cases, the
// tokens, the JWKS and the assertions are shared.
//
// The generated function is built with a stub implementation of every
// operation, which:
//   - answers the operation's first declared 2xx response, with the zero (or
//     an empty) body;
//   - sets the response header X-Conformance-Handler: ran, so the suite can
//     tell its answer from anyone else's;
//   - reports what the runtime told it about the caller: X-Conformance-Entitled
//     ("true" when a non-empty security alternative admitted the call, the
//     Go runtime's UserContextKey), X-Conformance-Verified ("true" when any
//     presented token verified, VerifiedTokenContextKey) and
//     X-Conformance-Sub (the verified token's sub), on a secured function.
//
// The server reads the runtime's environment contract, which the suite sets:
// PORT, AUDIENCE, ISSUER, JWKS_URL, FUNCTION_BASEPATH, and per case
// CLOCK_SKEW_SECONDS, DEBUG and ANONYMOUS_ENTITLEMENTS.
type Driver interface {
	// Language is the backend's name, as a case's languages list names it.
	Language() string
	// Generate generates the function for the OpenAPI spec at specPath,
	// with the stub implementation, into a fresh directory, and builds it
	// there, once per fixture. It returns the directory.
	Generate(t *testing.T, specPath string) string
	// Start starts the function generated in dir on a free port with
	// exactly env (plus PORT), and returns once it accepts connections.
	Start(t *testing.T, dir string, env []string) (*Server, error)
}

// drivers is every backend the suite runs against. Phase 3 of #33 adds the
// nodejs backend's driver here; nothing else changes.
func drivers() []Driver {
	return []Driver{&goDriver{}}
}

// Server is one running function server.
type Server struct {
	// BaseURL is http://host:port, without a trailing slash.
	BaseURL string
	cmd     *exec.Cmd
	out     *syncBuffer
	exited  chan struct{}
	stop    sync.Once
}

// Output is everything the server has written to stdout and stderr so far.
func (s *Server) Output() string { return s.out.String() }

// Stop asks the server to drain (SIGTERM), kills it if it hasn't exited
// after five seconds, and waits for it.
func (s *Server) Stop() {
	s.stop.Do(func() {
		_ = s.cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-s.exited:
		case <-time.After(5 * time.Second):
			_ = s.cmd.Process.Kill()
			<-s.exited
		}
	})
}

// startProcess runs cmd with env plus PORT, a free port, capturing its
// stdout and stderr, and returns once the port accepts connections. A
// process that exits first is an error carrying its output. Drivers whose
// server is a single process share it.
func startProcess(t *testing.T, cmd *exec.Cmd, env []string) (*Server, error) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	addr := l.Addr().String()
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()

	out := &syncBuffer{}
	cmd.Env = append(append([]string{}, env...), fmt.Sprintf("PORT=%d", port))
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	s := &Server{BaseURL: "http://" + addr, cmd: cmd, out: out, exited: make(chan struct{})}
	go func() {
		_ = cmd.Wait()
		close(s.exited)
	}()
	t.Cleanup(s.Stop)

	for deadline := time.Now().Add(20 * time.Second); ; {
		select {
		case <-s.exited:
			return nil, fmt.Errorf("the server exited before listening:\n%s", out.String())
		default:
		}
		if c, err := net.Dial("tcp", addr); err == nil {
			_ = c.Close()
			return s, nil
		}
		if time.Now().After(deadline) {
			s.Stop()
			return nil, errors.New("the server did not listen within 20s:\n" + out.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// syncBuffer is a bytes.Buffer safe for the concurrent writes of a process's
// stdout and stderr.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// run runs name with args in dir and fails t with its output on error.
func run(t *testing.T, dir, name string, args ...string) {
	t.Helper()
	c := exec.Command(name, args...)
	c.Dir = dir
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
}
