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
	// exactly env (plus PORT), and returns once it listens there.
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

// freePort picks a port no listener holds now; a test replaces it.
var freePort = func() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := l.Addr().(*net.TCPAddr).Port
	return port, l.Close()
}

// startProcess runs the command newCmd returns with env plus PORT, a free
// port, capturing its stdout and stderr, and returns once the server listens
// on it. A process that exits first is an error carrying its output. Drivers
// whose server is a single process share it.
//
// The port is only free when picked: another listener of the run (a
// parallel fixture's server or JWKS host) can take it before the server
// binds it. Then the server exits, unable to bind, and a dial may meanwhile
// reach the other listener. So a server is ready only once it is still
// running startSettle after its port accepted a connection, and one that
// exits unable to bind is started again on another port, up to startAttempts
// times. A generic backend that kept running after failing to bind would
// still pass for ready (see docs/conformance.md).
func startProcess(t *testing.T, newCmd func() *exec.Cmd, env []string) (*Server, error) {
	t.Helper()
	var err error
	for range startAttempts {
		var s *Server
		s, err = startOnce(t, newCmd(), env)
		if !errors.Is(err, errPortTaken) {
			return s, err
		}
	}
	return nil, err
}

const (
	startAttempts = 3
	startSettle   = 100 * time.Millisecond
)

// errPortTaken is startOnce's error for a server that could not bind its
// port.
var errPortTaken = errors.New("the server's port was taken")

// bindFailures are what a server's output says when its port is taken: Go's
// net error, and Node's code.
var bindFailures = []string{"address already in use", "EADDRINUSE"}

// startOnce starts cmd on a port freePort picks; see startProcess.
func startOnce(t *testing.T, cmd *exec.Cmd, env []string) (*Server, error) {
	t.Helper()
	port, err := freePort()
	if err != nil {
		return nil, err
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)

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

	exitedEarly := func() error {
		for _, f := range bindFailures {
			if strings.Contains(out.String(), f) {
				return fmt.Errorf("%w (%s):\n%s", errPortTaken, addr, out.String())
			}
		}
		return fmt.Errorf("the server exited before listening:\n%s", out.String())
	}
	for deadline := time.Now().Add(20 * time.Second); ; {
		select {
		case <-s.exited:
			return nil, exitedEarly()
		default:
		}
		if c, err := net.Dial("tcp", addr); err == nil {
			_ = c.Close()
			select {
			case <-s.exited:
				return nil, exitedEarly()
			case <-time.After(startSettle):
				return s, nil
			}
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
