// Command hermes-web is the web channel plugin. It speaks hermes/0 with the core over stdio,
// serves the UI, and relays the browser's API calls and event streams to the core.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"
)

const protocol = "hermes/0"

// message is any JSON-RPC message: a request or notification (Method set), or a response.
type message struct {
	ID     json.RawMessage `json:"id,omitempty"`
	Method string          `json:"method,omitempty"`
	Params json.RawMessage `json:"params,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *rpcError) Error() string { return e.Message }

type plugin struct {
	core *core
	hub  hub
	// origin is where the owner signs in (hermes.toml [identity] origin), the only host served.
	origin *url.URL
	ln     net.Listener
	srv    *http.Server
}

func main() {
	log.SetPrefix("hermes-web: ")
	log.SetFlags(0)
	p := &plugin{core: newCore(os.Stdout)}
	p.serveCore(os.Stdin)
	// stdin closed: the core is stopping us.
	p.hub.end(func(*stream) bool { return true })
	if p.srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = p.srv.Shutdown(ctx)
	}
}

// serveCore handles the core's messages until it closes the stream.
func (p *plugin) serveCore(r io.Reader) {
	in := bufio.NewScanner(r)
	// shortcut: an events.subscribe reply holds a session's whole stored history on one line, so a
	// session over 64 MB breaks the connection; page that reply when sessions get that long.
	in.Buffer(make([]byte, 64*1024), maxBacklog)
	for in.Scan() {
		var m message
		if err := json.Unmarshal(in.Bytes(), &m); err != nil {
			_ = p.core.send(map[string]any{"jsonrpc": "2.0", "id": nil, "error": rpcError{-32700, "parse error"}})
			continue
		}
		if m.Method == "" {
			p.core.resolve(m)
			continue
		}
		result, rerr := p.handle(m)
		if m.ID == nil {
			continue // notification
		}
		reply := map[string]any{"jsonrpc": "2.0", "id": m.ID}
		if rerr != nil {
			reply["error"] = rerr
		} else {
			reply["result"] = result
		}
		if err := p.core.send(reply); err != nil {
			break
		}
	}
	p.core.close()
}

// handle answers the core's requests and notifications.
func (p *plugin) handle(m message) (any, *rpcError) {
	switch m.Method {
	case "initialize":
		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
			Origin          string `json:"origin"`
			Config          struct {
				Listen string `json:"listen"`
				UIDir  string `json:"ui_dir"`
			} `json:"config"`
		}
		if err := json.Unmarshal(m.Params, &params); err != nil {
			return nil, &rpcError{-32602, "invalid params: " + err.Error()}
		}
		if params.ProtocolVersion != protocol {
			return nil, &rpcError{-32602, fmt.Sprintf("unsupported protocol %q, want %q", params.ProtocolVersion, protocol)}
		}
		origin, err := url.Parse(params.Origin)
		if err != nil || (origin.Scheme != "http" && origin.Scheme != "https") || origin.Host == "" {
			return nil, &rpcError{-32602, fmt.Sprintf("origin %q must be an http(s) URL", params.Origin)}
		}
		if p.ln != nil {
			return nil, &rpcError{-32600, "already initialized"}
		}
		p.origin = origin
		// Bind now so a taken port fails the handshake instead of failing later.
		ln, err := net.Listen("tcp", params.Config.Listen)
		if err != nil {
			return nil, &rpcError{-32000, err.Error()}
		}
		p.ln = ln
		p.srv = &http.Server{Handler: p.handler(params.Config.UIDir), ReadHeaderTimeout: 10 * time.Second}
		return map[string]any{
			"protocolVersion": protocol,
			"kind":            "channel",
			"info":            map[string]string{"name": "hermes-web", "version": "0.1.0"},
			// What it bound, so the core can tell whether other machines can reach the setup page.
			"listen": ln.Addr().String(),
		}, nil
	case "initialized":
		if p.srv != nil {
			log.Printf("serving %s", p.origin)
			go func() {
				if err := p.srv.Serve(p.ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
					log.Fatal(err)
				}
			}()
		}
		return nil, nil
	case "event":
		p.hub.publish(m.Params)
		return nil, nil
	}
	return nil, &rpcError{-32601, "method not found"}
}

var errCoreGone = errors.New("the core is not running")

// core is our side of the JSON-RPC connection to hermesd. Calls run concurrently; replies are matched by id.
type core struct {
	wmu sync.Mutex // guards w
	w   io.Writer

	mu      sync.Mutex
	pending map[int64]chan message // nil once the core is gone
	next    int64
}

func newCore(w io.Writer) *core {
	return &core{w: w, pending: map[int64]chan message{}}
}

func (c *core) send(v any) error {
	line, err := json.Marshal(v)
	if err != nil {
		return err
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_, err = c.w.Write(append(line, '\n'))
	return err
}

func (c *core) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	c.mu.Lock()
	if c.pending == nil {
		c.mu.Unlock()
		return nil, errCoreGone
	}
	c.next++
	id, reply := c.next, make(chan message, 1)
	c.pending[id] = reply
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
	}()
	if err := c.send(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params}); err != nil {
		return nil, err
	}
	select {
	case m, ok := <-reply:
		if !ok {
			return nil, errCoreGone
		}
		if m.Error != nil {
			return nil, m.Error
		}
		return m.Result, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *core) resolve(m message) {
	var id int64
	if json.Unmarshal(m.ID, &id) != nil {
		return
	}
	c.mu.Lock()
	reply := c.pending[id]
	delete(c.pending, id)
	c.mu.Unlock()
	if reply != nil {
		reply <- m
	}
}

// close fails every waiting call and any later one.
func (c *core) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, reply := range c.pending {
		close(reply)
	}
	c.pending = nil
}
