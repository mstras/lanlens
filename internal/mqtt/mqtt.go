// Package mqtt is a minimal MQTT 3.1.1 publisher (QoS 0, retained messages, last will),
// enough to feed Home Assistant without pulling in a client library.
package mqtt

import (
	"bufio"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"sync"
	"time"
)

type Client struct {
	URL       string // mqtt://user:pass@host:1883 or mqtts://…
	WillTopic string // published "offline" (retained) if we disconnect uncleanly
	OnConnect func()

	mu   sync.Mutex
	conn net.Conn
	w    *bufio.Writer
}

func encLen(n int) []byte {
	var b []byte
	for {
		d := byte(n % 128)
		n /= 128
		if n > 0 {
			d |= 0x80
		}
		b = append(b, d)
		if n == 0 {
			return b
		}
	}
}

func str(s string) []byte { return append([]byte{byte(len(s) >> 8), byte(len(s))}, s...) }

func packet(typ byte, body []byte) []byte {
	return append(append([]byte{typ}, encLen(len(body))...), body...)
}

func (c *Client) dial() error {
	u, err := url.Parse(c.URL)
	if err != nil {
		return err
	}
	host := u.Host
	if u.Port() == "" {
		if u.Scheme == "mqtts" {
			host += ":8883"
		} else {
			host += ":1883"
		}
	}
	var conn net.Conn
	if u.Scheme == "mqtts" {
		conn, err = tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", host, &tls.Config{ServerName: u.Hostname()})
	} else {
		conn, err = net.DialTimeout("tcp", host, 10*time.Second)
	}
	if err != nil {
		return err
	}
	id := make([]byte, 4)
	_, _ = rand.Read(id)
	flags := byte(0x02) // clean session
	payload := str("lanlens-" + hex.EncodeToString(id))
	if c.WillTopic != "" {
		flags |= 0x04 | 0x20 // will flag + will retain, QoS 0
		payload = append(payload, str(c.WillTopic)...)
		payload = append(payload, str("offline")...)
	}
	if u.User != nil {
		flags |= 0x80
		payload = append(payload, str(u.User.Username())...)
		if pw, ok := u.User.Password(); ok {
			flags |= 0x40
			payload = append(payload, str(pw)...)
		}
	}
	body := append(str("MQTT"), 4, flags, 0, 60) // protocol level 4, keepalive 60s
	body = append(body, payload...)
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(packet(0x10, body)); err != nil {
		conn.Close()
		return err
	}
	ack := make([]byte, 4)
	if _, err := io.ReadFull(conn, ack); err != nil {
		conn.Close()
		return err
	}
	if ack[0] != 0x20 || ack[3] != 0 {
		conn.Close()
		return fmt.Errorf("broker refused connection (code %d)", ack[3])
	}
	_ = conn.SetDeadline(time.Time{})
	c.mu.Lock()
	c.conn, c.w = conn, bufio.NewWriter(conn)
	c.mu.Unlock()
	go func() { // drain PINGRESPs etc.; a read error means the connection is gone
		_, _ = io.Copy(io.Discard, conn)
		c.mu.Lock()
		if c.conn == conn {
			c.conn = nil
		}
		c.mu.Unlock()
	}()
	return nil
}

// Run keeps the connection alive, reconnecting with backoff.
func (c *Client) Run() {
	backoff := 2 * time.Second
	for {
		if err := c.dial(); err != nil {
			log.Printf("mqtt: %v", err)
			time.Sleep(backoff)
			backoff = min(backoff*2, time.Minute)
			continue
		}
		backoff = 2 * time.Second
		log.Printf("mqtt: connected")
		if c.OnConnect != nil {
			c.OnConnect()
		}
		for c.Connected() {
			time.Sleep(30 * time.Second)
			_ = c.write(packet(0xC0, nil)) // PINGREQ
		}
		log.Printf("mqtt: disconnected")
	}
}

func (c *Client) Connected() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.conn != nil }

func (c *Client) write(p []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return errors.New("not connected")
	}
	_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.w.Write(p); err != nil {
		c.conn.Close()
		c.conn = nil
		return err
	}
	if err := c.w.Flush(); err != nil {
		c.conn.Close()
		c.conn = nil
		return err
	}
	return nil
}

// Publish sends a QoS 0 message.
func (c *Client) Publish(topic string, payload []byte, retain bool) error {
	typ := byte(0x30)
	if retain {
		typ |= 0x01
	}
	return c.write(packet(typ, append(str(topic), payload...)))
}
