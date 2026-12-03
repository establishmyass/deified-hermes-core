// Command hermes-web is the web channel plugin: it speaks hermes/0 on stdio and serves the UI over HTTP.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"time"
)

const protocol = "hermes/0"

type request struct {
	ID     json.RawMessage `json:"id,omitempty"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type plugin struct {
	ln  net.Listener
	srv *http.Server
}

func main() {
	log.SetPrefix("hermes-web: ")
	log.SetFlags(0)
	p := &plugin{}
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 64*1024), 16*1024*1024)
	out := json.NewEncoder(os.Stdout) // Encode appends the newline the protocol needs
	for in.Scan() {
		var req request
		if err := json.Unmarshal(in.Bytes(), &req); err != nil {
			_ = out.Encode(map[string]any{"jsonrpc": "2.0", "id": nil, "error": rpcError{-32700, "parse error"}})
			continue
		}
		result, rerr := p.handle(req)
		if req.ID == nil {
			continue // notification
		}
		reply := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		if rerr != nil {
			reply["error"] = rerr
		} else {
			reply["result"] = result
		}
		if err := out.Encode(reply); err != nil {
			break
		}
	}
	// stdin closed: the core is stopping us.
	if p.srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = p.srv.Shutdown(ctx)
	}
}

func (p *plugin) handle(req request) (any, *rpcError) {
	switch req.Method {
	case "initialize":
		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
			Config          struct {
				Listen string `json:"listen"`
				UIDir  string `json:"ui_dir"`
			} `json:"config"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return nil, &rpcError{-32602, "invalid params: " + err.Error()}
		}
		if params.ProtocolVersion != protocol {
			return nil, &rpcError{-32602, fmt.Sprintf("unsupported protocol %q, want %q", params.ProtocolVersion, protocol)}
		}
		if p.ln != nil {
			return nil, &rpcError{-32600, "already initialized"}
		}
		// Bind now so a taken port fails the handshake instead of failing later.
		ln, err := net.Listen("tcp", params.Config.Listen)
		if err != nil {
			return nil, &rpcError{-32000, err.Error()}
		}
		p.ln = ln
		p.srv = &http.Server{Handler: handler(params.Config.UIDir), ReadHeaderTimeout: 10 * time.Second}
		return map[string]any{
			"protocolVersion": protocol,
			"kind":            "channel",
			"info":            map[string]string{"name": "hermes-web", "version": "0.1.0"},
		}, nil
	case "initialized":
		if p.srv != nil {
			log.Printf("serving http://%s", p.ln.Addr())
			go func() {
				if err := p.srv.Serve(p.ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
					log.Fatal(err)
				}
			}()
		}
		return nil, nil
	}
	return nil, &rpcError{-32601, "method not found"}
}

func handler(uiDir string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mux.Handle("GET /", http.FileServer(http.Dir(uiDir)))
	return mux
}
