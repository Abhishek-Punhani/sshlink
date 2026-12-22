// Package discover finds computers that are pairing right now, with multicast
// DNS (RFC 6762). A computer answers only while it shows a code. Answers are
// hints: anybody on the network can forge one, so nothing here is trusted. The
// code is what proves who is there.
package discover

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/ipv4"

	"github.com/Abhishek-Punhani/sshlink/internal/names"
)

const (
	service  = "_sshlink._tcp.local."
	maxFound = 32
)

var group = &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}

type Found struct {
	Name string
	OS   string
	Addr netip.AddrPort
}

// interfaces returns the network cards to use; only names one of them.
func interfaces(only string) ([]net.Interface, error) {
	all, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []net.Interface
	for _, i := range all {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagMulticast == 0 {
			continue
		}
		if only != "" && i.Name != only || only == "" && i.Flags&net.FlagLoopback != 0 {
			continue
		}
		if a, _ := i.Addrs(); len(a) > 0 {
			out = append(out, i)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no network found")
	}
	return out, nil
}

// Announce answers searches until ctx ends. instance is random for each run, so
// that a computer cannot be followed from network to network by it.
func Announce(ctx context.Context, only, instance, name, os string, port int) error {
	ifs, err := interfaces(only)
	if err != nil {
		return err
	}
	open := 0
	for _, i := range ifs {
		c, err := net.ListenMulticastUDP("udp4", &i, group)
		if err != nil {
			continue
		}
		open++
		go func() { <-ctx.Done(); c.Close() }()
		go func() {
			buf := make([]byte, 9000)
			for {
				n, from, err := c.ReadFromUDPAddrPort(buf)
				if err != nil {
					return
				}
				id, ok := asksForUs(buf[:n])
				if !ok || !local(from.Addr()) {
					continue
				}
				if b, err := answer(id, instance, name, os, port); err == nil {
					c.WriteToUDPAddrPort(b, from)
				}
			}
		}()
	}
	if open == 0 {
		return errors.New("could not listen for searches")
	}
	return nil
}

// local keeps answers inside the local network.
func local(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast()
}

func asksForUs(b []byte) (uint16, bool) {
	var p dnsmessage.Parser
	h, err := p.Start(b)
	if err != nil || h.Response {
		return 0, false
	}
	for range 8 {
		q, err := p.Question()
		if err != nil {
			return 0, false
		}
		if strings.EqualFold(q.Name.String(), service) && (q.Type == dnsmessage.TypePTR || q.Type == dnsmessage.TypeALL) {
			return h.ID, true
		}
	}
	return 0, false
}

func question() dnsmessage.Question {
	return dnsmessage.Question{Name: dnsmessage.MustNewName(service), Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET}
}

func answer(id uint16, instance, name, os string, port int) ([]byte, error) {
	inst, err := dnsmessage.NewName(instance + "." + service)
	if err != nil {
		return nil, err
	}
	host, err := dnsmessage.NewName(instance + ".local.")
	if err != nil {
		return nil, err
	}
	head := func(n dnsmessage.Name) dnsmessage.ResourceHeader {
		return dnsmessage.ResourceHeader{Name: n, Class: dnsmessage.ClassINET, TTL: 10}
	}
	m := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, Response: true, Authoritative: true},
		Questions: []dnsmessage.Question{question()},
		Answers: []dnsmessage.Resource{
			{Header: head(dnsmessage.MustNewName(service)), Body: &dnsmessage.PTRResource{PTR: inst}},
		},
		Additionals: []dnsmessage.Resource{
			{Header: head(inst), Body: &dnsmessage.SRVResource{Port: uint16(port), Target: host}},
			{Header: head(inst), Body: &dnsmessage.TXTResource{TXT: []string{"name=" + names.Display(name), "os=" + os}}},
		},
	}
	return m.Pack()
}

func parse(b []byte) (f Found, ok bool) {
	var m dnsmessage.Message
	if m.Unpack(b) != nil || !m.Response {
		return f, false
	}
	port := 0
	for _, r := range append(m.Answers, m.Additionals...) {
		if !strings.HasSuffix(strings.ToLower(r.Header.Name.String()), service) {
			continue
		}
		switch v := r.Body.(type) {
		case *dnsmessage.SRVResource:
			port = int(v.Port)
		case *dnsmessage.TXTResource:
			for _, t := range v.TXT {
				if s, is := strings.CutPrefix(t, "name="); is {
					f.Name = s
				} else if s, is := strings.CutPrefix(t, "os="); is {
					f.OS = s
				}
			}
		}
	}
	f.Name, f.OS = names.Display(f.Name), names.Display(f.OS)
	f.Addr = netip.AddrPortFrom(netip.Addr{}, uint16(port))
	return f, port > 0
}

// Search asks the network and collects answers for as long as wait.
func Search(ctx context.Context, only string, wait time.Duration) ([]Found, error) {
	ifs, err := interfaces(only)
	if err != nil {
		return nil, err
	}
	c, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	q := dnsmessage.Message{Questions: []dnsmessage.Question{question()}}
	b, err := q.Pack()
	if err != nil {
		return nil, err
	}
	pc := ipv4.NewPacketConn(c)
	pc.SetMulticastTTL(1) // never past the first router
	pc.SetMulticastLoopback(true)
	ask := func() {
		for _, i := range ifs {
			if pc.SetMulticastInterface(&i) == nil {
				pc.WriteTo(b, nil, group)
			}
		}
	}
	end := time.Now().Add(wait)
	ask()
	second := time.AfterFunc(wait/3, ask) // Wi-Fi often loses the first one
	defer second.Stop()

	seen := map[netip.AddrPort]Found{}
	buf := make([]byte, 9000)
	c.SetReadDeadline(end)
	for len(seen) < maxFound && ctx.Err() == nil {
		n, from, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			break
		}
		if f, ok := parse(buf[:n]); ok && local(from.Addr()) {
			// The sender's own address, not one that the message claims.
			f.Addr = netip.AddrPortFrom(from.Addr().Unmap(), f.Addr.Port())
			seen[f.Addr] = f
		}
	}
	out := make([]Found, 0, len(seen))
	for _, f := range seen {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Addr.Compare(out[j].Addr) < 0 })
	return out, nil
}
