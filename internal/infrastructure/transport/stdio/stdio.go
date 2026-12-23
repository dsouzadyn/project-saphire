package stdio

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"

	"sapphire/internal/application/proxy"
	"sapphire/internal/domain/session"
)

// ServerProxy runs an upstream MCP command as a child process and acts as an inline stdio proxy.
type ServerProxy struct {
	pipeline *proxy.Pipeline
	session  *session.Session
	command  string
	args     []string
}

// NewServerProxy creates a new stdio proxy for an MCP upstream command.
func NewServerProxy(
	pipeline *proxy.Pipeline,
	session *session.Session,
	command string,
	args ...string,
) *ServerProxy {
	return &ServerProxy{
		pipeline: pipeline,
		session:  session,
		command:  command,
		args:     args,
	}
}

// Run attaches clientIn/clientOut (typically os.Stdin/os.Stdout) and starts the upstream process.
func (p *ServerProxy) Run(ctx context.Context, clientIn io.Reader, clientOut io.Writer) error {
	cmd := exec.CommandContext(ctx, p.command, p.args...)

	upstreamIn, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("failed to create upstream stdin pipe: %w", err)
	}
	defer upstreamIn.Close()

	upstreamOut, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("failed to create upstream stdout pipe: %w", err)
	}
	defer upstreamOut.Close()

	// Direct child stderr to proxy stderr for debug logs
	cmd.Stderr = os.Stderr

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("failed to start upstream command %q: %w", p.command, err)
	}

	var wg sync.WaitGroup
	var clientOutMu sync.Mutex

	safeClientWrite := func(data []byte) error {
		clientOutMu.Lock()
		defer clientOutMu.Unlock()
		_, err := clientOut.Write(data)
		if err == nil && len(data) > 0 && data[len(data)-1] != '\n' {
			_, err = clientOut.Write([]byte{'\n'})
		}
		return err
	}

	errChan := make(chan error, 2)

	// Goroutine 1: Client -> Upstream (Inbound)
	wg.Add(1)
	go func() {
		defer wg.Done()
		scanner := bufio.NewScanner(clientIn)
		// Max message size 16MB
		scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)

		for scanner.Scan() {
			line := scanner.Bytes()
			if len(line) == 0 {
				continue
			}

			res, err := p.pipeline.InspectInbound(ctx, p.session, line)
			if err != nil {
				// Fatal proxy error
				errChan <- fmt.Errorf("inbound inspection error: %w", err)
				return
			}

			if res.Action == proxy.ActionBlockWithError {
				// Return synthetic JSON-RPC error directly to client
				_ = safeClientWrite(res.Payload)
				continue
			}

			// Forward to upstream child process
			if _, err := upstreamIn.Write(append(res.Payload, '\n')); err != nil {
				errChan <- fmt.Errorf("failed writing to upstream stdin: %w", err)
				return
			}
		}
		if err := scanner.Err(); err != nil && err != io.EOF {
			errChan <- fmt.Errorf("client scanner error: %w", err)
		}
		_ = upstreamIn.Close()
	}()

	// Goroutine 2: Upstream -> Client (Outbound)
	wg.Add(1)
	go func() {
		defer wg.Done()
		scanner := bufio.NewScanner(upstreamOut)
		scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)

		for scanner.Scan() {
			line := scanner.Bytes()
			if len(line) == 0 {
				continue
			}

			res, err := p.pipeline.InspectOutbound(ctx, p.session, line)
			if err != nil {
				errChan <- fmt.Errorf("outbound inspection error: %w", err)
				return
			}

			// Forward sanitized or error payload to client
			if err := safeClientWrite(res.Payload); err != nil {
				errChan <- fmt.Errorf("failed writing to client stdout: %w", err)
				return
			}
		}
		if err := scanner.Err(); err != nil && err != io.EOF {
			errChan <- fmt.Errorf("upstream scanner error: %w", err)
		}
	}()

	// Wait for process exit or stream completion
	waitErr := cmd.Wait()
	wg.Wait()

	close(errChan)
	for e := range errChan {
		if e != nil {
			return e
		}
	}

	return waitErr
}
