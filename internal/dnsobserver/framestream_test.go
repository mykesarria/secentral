package dnsobserver

import (
	"bufio"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestServeFrameStreamHandshakeAndData(t *testing.T) {
	server, client := net.Pipe()
	defer client.Close()
	frames := make(chan []byte, 1)
	errors := make(chan error, 1)
	go func() {
		errors <- serveFrameStream(server, func(frame []byte) { frames <- append([]byte(nil), frame...) })
	}()

	reader := bufio.NewReader(client)
	writer := bufio.NewWriter(client)
	if err := writeControlFrame(writer, controlFrame{Type: frameControlReady, ContentTypes: [][]byte{dnstapContentType}}); err != nil {
		t.Fatal(err)
	}
	accept, err := readControlFrame(reader, true)
	if err != nil || accept.Type != frameControlAccept {
		t.Fatalf("ACCEPT = %#v, %v", accept, err)
	}
	if err := writeControlFrame(writer, controlFrame{Type: frameControlStart, ContentTypes: [][]byte{dnstapContentType}}); err != nil {
		t.Fatal(err)
	}
	payload := []byte("dnstap-frame")
	if err := binary.Write(writer, binary.BigEndian, uint32(len(payload))); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := writer.Flush(); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-frames:
		if string(got) != string(payload) {
			t.Fatalf("frame = %q", got)
		}
	case <-time.After(time.Second):
		t.Fatal("frame callback timed out")
	}
	if err := writeControlFrame(writer, controlFrame{Type: frameControlStop}); err != nil {
		t.Fatal(err)
	}
	finish, err := readControlFrame(reader, true)
	if err != nil || finish.Type != frameControlFinish {
		t.Fatalf("FINISH = %#v, %v", finish, err)
	}
	if err := <-errors; err != nil {
		t.Fatalf("serveFrameStream: %v", err)
	}
}
