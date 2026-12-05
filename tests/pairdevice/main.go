// Command pairdevice is a scripted device for tests: it dials a server's
// pairing tunnel from a pairing link, as the stock Rex app does, with a
// node key it keeps in a file.
//
//	pairdevice -key FILE LINK address
//	    print the link's parts: the address's fields and the relays
//	pairdevice -key FILE [-name NAME] LINK pair
//	    ask to pair: print "code CODE", then the owner's answer
//	pairdevice -key FILE LINK request METHOD [BODY]
//	    send METHOD /pair and print the status and the reply
//	pairdevice -key FILE LINK relays
//	    print the first relay update the tunnel sends
//	pairdevice -key FILE LINK forward ADDR
//	    relay each connection to ADDR to the tunnel's HTTP port, as a
//	    paired device's API connection, and print where it listens
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/lockwo/openrex/internal/pairing"
	"github.com/lockwo/openrex/internal/pairing/relaylist"
	"github.com/lockwo/openrex/internal/pairing/tunnel"
	"github.com/tailscale/tailcat"
	"tailscale.com/types/key"
)

func main() {
	// Its output is compared between servers: no timestamps.
	log.SetFlags(0)
	keyFile := flag.String("key", "", "the file that keeps the device's node key")
	name := flag.String("name", "", "the name the device asks to pair under")
	timeout := flag.Duration("timeout", 2*time.Minute, "give up after this long")
	relayList := flag.String("relay-list", relaylist.URL, "the relay list, as the server's --pairing-relay-list names it")
	flag.Parse()
	raw := flag.Arg(0)
	// Flags may also follow the link.
	if flag.NArg() > 0 {
		_ = flag.CommandLine.Parse(flag.Args()[1:])
	}
	if *keyFile == "" || raw == "" || flag.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "usage: pairdevice -key FILE [-name NAME] LINK address|pair|request|relays|forward ...")
		os.Exit(2)
	}
	link, err := pairing.ParseLink(raw)
	if err != nil {
		log.Fatal(err)
	}
	command, args := flag.Arg(0), flag.Args()[1:]
	if command == "address" {
		printAddress(link)
		return
	}
	priv, err := loadKey(*keyFile)
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	c, err := dial(ctx, link.Address, priv, *relayList)
	if err != nil {
		log.Fatal(err)
	}
	defer c.Close()
	switch command {
	case "pair":
		os.Exit(pair(ctx, c, link, *name))
	case "request":
		if len(args) < 1 {
			log.Fatal("request needs a method")
		}
		body := ""
		if len(args) > 1 {
			body = args[1]
		}
		status, reply, err := request(ctx, c, args[0], body)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("%d %s\n", status, reply)
	case "relays":
		conn, err := c.DialTCPPort(ctx, tunnel.RelayUpdatesPort)
		if err != nil {
			log.Fatal(err)
		}
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			log.Fatal(err)
		}
		fmt.Print(line)
	case "forward":
		if len(args) < 1 {
			log.Fatal("forward needs an address")
		}
		forward(c, args[0])
	default:
		log.Fatalf("unknown command %q", command)
	}
}

func printAddress(l pairing.Link) {
	a := l.Address
	fmt.Printf("server %d bytes\n", len(a.Server.AppendTo(nil)))
	fmt.Printf("disco %d bytes\n", len(a.Disco.AppendTo(nil)))
	fmt.Printf("preshared key %d bytes\n", len(a.PresharedKey))
	fmt.Printf("relays %d\n", len(a.Relays))
	fmt.Printf("name %q\n", l.Name)
	fmt.Printf("token %d characters\n", len(l.Token))
}

func loadKey(path string) (key.NodePrivate, error) {
	var priv key.NodePrivate
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		priv = key.NewNode()
		text, _ := priv.MarshalText()
		return priv, os.WriteFile(path, text, 0o600)
	}
	if err != nil {
		return priv, err
	}
	return priv, priv.UnmarshalText(bytes.TrimSpace(b))
}

// dial reaches the tunnel through the first of the address's relays, in
// its order, that answers, looked up in the relay list at listURL.
func dial(ctx context.Context, a tunnel.Address, priv key.NodePrivate, listURL string) (*tailcat.Client, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, listURL, nil)
	if err != nil {
		return nil, err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil {
		return nil, err
	}
	list, err := relaylist.Parse(body)
	if err != nil {
		return nil, err
	}
	err = errors.New("the relay list has none of the address's relays")
	for _, id := range a.Relays {
		r, ok := list.Relay(id)
		if !ok {
			continue
		}
		ci := a.ConnInfo(relaylist.Region(r))
		c := &tailcat.Client{Server: ci.Addr(), Key: priv, Logf: func(string, ...any) {}}
		if _, err = c.Ping(ctx); err == nil {
			return c, nil
		}
		c.Close()
		err = fmt.Errorf("reaching the tunnel: %w", err)
	}
	return nil, err
}

func httpClient(c *tailcat.Client) *http.Client {
	return &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return c.DialTCPPort(ctx, tunnel.HTTPPort)
	}}}
}

func request(ctx context.Context, c *tailcat.Client, method, body string) (int, string, error) {
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://rex"+pairing.Path, r)
	if err != nil {
		return 0, "", err
	}
	res, err := httpClient(c).Do(req)
	if err != nil {
		return 0, "", err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	return res.StatusCode, strings.TrimSpace(string(b)), err
}

// pair asks to pair and polls for the owner's answer, as the app does.
func pair(ctx context.Context, c *tailcat.Client, l pairing.Link, name string) int {
	body, _ := json.Marshal(map[string]string{"token": l.Token, "name": name})
	status, reply, err := request(ctx, c, http.MethodPost, string(body))
	if err != nil {
		log.Fatal(err)
	}
	var st struct{ State, Code string }
	if status != http.StatusOK || json.Unmarshal([]byte(reply), &st) != nil {
		fmt.Printf("%d %s\n", status, reply)
		return 1
	}
	if st.State == "waiting" {
		fmt.Printf("code %s\n", st.Code)
	}
	for st.State == "waiting" {
		if status, reply, err = request(ctx, c, http.MethodGet, ""); err != nil {
			log.Fatal(err)
		}
		if status != http.StatusOK || json.Unmarshal([]byte(reply), &st) != nil {
			fmt.Printf("%d %s\n", status, reply)
			return 1
		}
	}
	fmt.Println(st.State)
	if st.State != "allowed" {
		return 1
	}
	return 0
}

func forward(c *tailcat.Client, addr string) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(ln.Addr())
	for {
		lc, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			rc, err := c.DialTCPPort(context.Background(), tunnel.HTTPPort)
			if err != nil {
				lc.Close()
				return
			}
			tailcat.ProxyConns(lc, rc)
		}()
	}
}
