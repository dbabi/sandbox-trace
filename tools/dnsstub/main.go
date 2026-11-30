// Command dnsstub is a stand-in DNS server and client for validating DNS
// wait attribution. It never talks to a real resolver: the server answers
// every query on 127.0.0.1 with an empty response after a fixed delay, and
// the client sends one query to it and waits for the answer.
//
//	dnsstub -serve -addr 127.0.0.1:18141 -delay 50ms
//	dnsstub -addr 127.0.0.1:18141          # one query
package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"time"
)

// query builds a minimal DNS query for name with the given id.
func query(id uint16, name string) []byte {
	b := []byte{byte(id >> 8), byte(id), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	start := 0
	for i := 0; i <= len(name); i++ {
		if i == len(name) || name[i] == '.' {
			if i > start {
				b = append(b, byte(i-start))
				b = append(b, name[start:i]...)
			}
			start = i + 1
		}
	}
	return append(b, 0, 0, 1, 0, 1) // root label, type A, class IN
}

// response turns a query into an answer with no records: same id and
// question, QR set, NOERROR.
func response(q []byte) ([]byte, error) {
	if len(q) < 12 {
		return nil, errors.New("short query")
	}
	r := append([]byte(nil), q...)
	r[2] |= 0x80 // QR
	r[3] = 0x80  // RA, rcode 0
	return r, nil
}

func main() {
	serve := flag.Bool("serve", false, "run the server")
	addr := flag.String("addr", "127.0.0.1:18141", "server address (loopback only)")
	delay := flag.Duration("delay", 50*time.Millisecond, "server answer delay")
	flag.Parse()
	host, _, err := net.SplitHostPort(*addr)
	if err != nil || !net.ParseIP(host).IsLoopback() {
		log.Fatalf("addr %q must be a loopback host:port", *addr)
	}
	if *serve {
		pc, err := net.ListenPacket("udp", *addr)
		if err != nil {
			log.Fatal(err)
		}
		buf := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				log.Fatal(err)
			}
			r, err := response(buf[:n])
			if err != nil {
				continue
			}
			go func(r []byte, to net.Addr) {
				time.Sleep(*delay)
				pc.WriteTo(r, to)
			}(r, from)
		}
	}
	c, err := net.Dial("udp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	start := time.Now()
	if _, err := c.Write(query(0x1234, "sandbox-trace.test")); err != nil {
		log.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	if err != nil {
		log.Fatal(err)
	}
	if n < 12 || buf[0] != 0x12 || buf[1] != 0x34 || buf[2]&0x80 == 0 {
		fmt.Fprintln(os.Stderr, "bad answer")
		os.Exit(1)
	}
	fmt.Printf("answer in %v\n", time.Since(start).Round(time.Microsecond))
}
