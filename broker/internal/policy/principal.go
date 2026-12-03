package policy

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// The host issuer signs the compact JSON string array below. The RPC ID is
// its original JSON literal; Lines is the effective limit (default 50).
func (c *Config) validPrincipalToken(token string, id json.RawMessage, method string, p Params) bool {
	exp, sig, ok := strings.Cut(token, ".")
	if !ok || len(c.principalKey) != 32 || len(exp) > 19 || len(sig) != 2*sha256.Size {
		return false
	}
	deadline, err := strconv.ParseInt(exp, 10, 64)
	now := time.Now().Unix()
	if err != nil || deadline <= now || deadline > now+120 {
		return false
	}
	got, err := hex.DecodeString(sig)
	if err != nil {
		return false
	}
	// Every dispatch argument is a separate JSON string, including each script argument.
	scope := []string{"agent-broker/principal/v1", exp, string(id), method, p.Actor, p.Role, p.Workspace, p.Unit, p.ID, p.Preset, strconv.Itoa(p.Lines)}
	message, _ := json.Marshal(append(scope, p.Args...))
	mac := hmac.New(sha256.New, c.principalKey)
	mac.Write(message)
	return hmac.Equal(got, mac.Sum(nil))
}
