package rpc

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sort"
	"time"

	"agent-broker/internal/ops"
)

func encode(w io.Writer, resp Response) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(resp)
}

func write(conn *net.UnixConn, resp Response, deadline time.Time) error {
	if err := conn.SetWriteDeadline(deadline); err != nil {
		return err
	}
	if !resp.logFrame {
		return encode(conn, resp)
	}

	var buf bytes.Buffer
	if err := encode(&buf, resp); err != nil {
		return err
	}
	if buf.Len() > ops.MaxOutput {
		out, ok := resp.Result.(ops.Output)
		if !ok {
			return errors.New("invalid log output")
		}
		runes := []rune(out.Text)
		out.Truncated = true
		// Measure the same envelope and delimiter that go on the wire.
		setPrefix := func(n int) {
			out.Text = string(runes[:n])
			resp.Result = out
			buf.Reset()
			_ = encode(&buf, resp) // Validated ID, typed output and an in-memory buffer.
		}
		firstOver := sort.Search(len(runes), func(n int) bool {
			setPrefix(n)
			return buf.Len() > ops.MaxOutput
		})
		setPrefix(firstOver - 1) // The validated RPC ID is at most 256 bytes.
	}
	_, err := buf.WriteTo(conn)
	return err
}
