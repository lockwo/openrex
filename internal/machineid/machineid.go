// Package machineid names this machine to the state directories it uses,
// as Rex's does: an owner token that another machine sharing the same
// home directory, over NFS say, never has. It is derived from the
// platform's machine ID, which it does not reveal.
package machineid

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync"
)

// ownerKey is the message Rex keys with the machine ID.
const ownerKey = "6c0b1bd5f1a04d67a3e2a8f0de5c7b19"

// Owner is this machine's owner token: 32 hex digits, or "" when the
// platform has no usable machine ID.
var Owner = sync.OnceValue(func() string { return derive(platformID()) })

// derive is the first half of HMAC-SHA256 keyed with the normalized ID.
func derive(id string) string {
	id = normalize(id)
	if id == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(id))
	mac.Write([]byte(ownerKey))
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

// normalize lowercases id without spaces or dashes. An ID that is not
// hexadecimal, or is all zeros, is no ID.
func normalize(id string) string {
	id = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(id), "-", ""))
	if strings.Trim(id, "0") == "" || strings.Trim(id, "0123456789abcdef") != "" {
		return ""
	}
	return id
}
