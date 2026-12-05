package pairing

import (
	"errors"
	"net/url"
	"strings"

	"github.com/lockwo/openrex/internal/pairing/tunnel"
)

// Link is a pairing link: the server's tunnel address, the name the device
// saves the server under, and the window's one-time token.
type Link struct {
	Address tunnel.Address
	Name    string
	Token   string
}

// String formats the link as rex://pair?a=ADDRESS&n=NAME&t=TOKEN, leaving
// n out when there is no name.
func (l Link) String() string {
	s := "rex://pair?a=" + l.Address.String()
	if l.Name != "" {
		s += "&n=" + strings.ReplaceAll(url.QueryEscape(l.Name), "+", "%20")
	}
	return s + "&t=" + url.QueryEscape(l.Token)
}

// ParseLink reads a pairing link.
func ParseLink(s string) (Link, error) {
	bad := errors.New("this is not a pairing link")
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.Scheme != "rex" || u.Host != "pair" && u.Opaque != "pair" {
		return Link{}, bad
	}
	q := u.Query()
	a, err := tunnel.ParseAddress(q.Get("a"))
	if err != nil {
		return Link{}, err
	}
	l := Link{Address: a, Name: CleanName(q.Get("n")), Token: q.Get("t")}
	if l.Token == "" {
		return Link{}, bad
	}
	return l, nil
}
