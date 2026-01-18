package main

import (
	"net"
	"sync"
	"time"
)

type Bot struct {
	uid     int
	conn    net.Conn
	version string
	arch    string
	source  string
	mutex   sync.Mutex
}

func NewBot(conn net.Conn, version string, arch string, source string) *Bot {
	return &Bot{-1, conn, version, arch, source, sync.Mutex{}}
}

func (this *Bot) Handle() {
	clientList.AddClient(this)
	defer clientList.DelClient(this)

	buf := make([]byte, 2)
	for {
		this.conn.SetDeadline(time.Now().Add(180 * time.Second))
		if n, err := this.conn.Read(buf); err != nil || n != len(buf) {
			return
		}
		if n, err := this.conn.Write(buf); err != nil || n != len(buf) {
			return
		}
	}
}

func (this *Bot) QueueBuf(buf []byte) {
	this.mutex.Lock()
	defer this.mutex.Unlock()
	this.conn.Write(buf)
}
