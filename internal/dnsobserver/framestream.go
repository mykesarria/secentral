package dnsobserver

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"
)

const (
	frameControlAccept    = 1
	frameControlStart     = 2
	frameControlStop      = 3
	frameControlReady     = 4
	frameControlFinish    = 5
	frameFieldContentType = 1
	maxControlFrameLength = 512
	maxDataFrameLength    = 1 << 20
)

var dnstapContentType = []byte("protobuf:dnstap.Dnstap")

type controlFrame struct {
	Type         uint32
	ContentTypes [][]byte
}

func serveFrameStream(conn net.Conn, onFrame func([]byte)) error {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	reader := bufio.NewReader(conn)
	writer := bufio.NewWriter(conn)

	ready, err := readControlFrame(reader, true)
	if err != nil {
		return fmt.Errorf("read READY: %w", err)
	}
	if ready.Type != frameControlReady || !containsContentType(ready.ContentTypes, dnstapContentType) {
		return fmt.Errorf("unexpected Frame Streams READY")
	}
	if err := writeControlFrame(writer, controlFrame{Type: frameControlAccept, ContentTypes: [][]byte{dnstapContentType}}); err != nil {
		return fmt.Errorf("write ACCEPT: %w", err)
	}

	start, err := readControlFrame(reader, true)
	if err != nil {
		return fmt.Errorf("read START: %w", err)
	}
	if start.Type != frameControlStart || !containsContentType(start.ContentTypes, dnstapContentType) {
		return fmt.Errorf("unexpected Frame Streams START")
	}
	_ = conn.SetDeadline(time.Time{})

	for {
		var frameLength uint32
		if err := binary.Read(reader, binary.BigEndian, &frameLength); err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		if frameLength == 0 {
			control, err := readControlFrame(reader, false)
			if err != nil {
				return err
			}
			if control.Type == frameControlStop {
				return writeControlFrame(writer, controlFrame{Type: frameControlFinish})
			}
			continue
		}
		if frameLength > maxDataFrameLength {
			if _, err := io.CopyN(io.Discard, reader, int64(frameLength)); err != nil {
				return err
			}
			continue
		}
		frame := make([]byte, frameLength)
		if _, err := io.ReadFull(reader, frame); err != nil {
			return err
		}
		onFrame(frame)
	}
}

func readControlFrame(reader io.Reader, includeEscape bool) (controlFrame, error) {
	var result controlFrame
	if includeEscape {
		var escape uint32
		if err := binary.Read(reader, binary.BigEndian, &escape); err != nil {
			return result, err
		}
		if escape != 0 {
			return result, fmt.Errorf("missing control frame escape")
		}
	}
	var length uint32
	if err := binary.Read(reader, binary.BigEndian, &length); err != nil {
		return result, err
	}
	if length < 4 || length > maxControlFrameLength {
		return result, fmt.Errorf("invalid control frame length %d", length)
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(reader, payload); err != nil {
		return result, err
	}
	result.Type = binary.BigEndian.Uint32(payload[:4])
	payload = payload[4:]
	for len(payload) > 0 {
		if len(payload) < 8 {
			return result, fmt.Errorf("truncated control field")
		}
		fieldType := binary.BigEndian.Uint32(payload[:4])
		fieldLength := int(binary.BigEndian.Uint32(payload[4:8]))
		payload = payload[8:]
		if fieldLength > len(payload) {
			return result, fmt.Errorf("truncated control field value")
		}
		if fieldType == frameFieldContentType {
			result.ContentTypes = append(result.ContentTypes, append([]byte(nil), payload[:fieldLength]...))
		}
		payload = payload[fieldLength:]
	}
	return result, nil
}

func writeControlFrame(writer *bufio.Writer, frame controlFrame) error {
	length := 4
	for _, contentType := range frame.ContentTypes {
		length += 8 + len(contentType)
	}
	if err := binary.Write(writer, binary.BigEndian, uint32(0)); err != nil {
		return err
	}
	if err := binary.Write(writer, binary.BigEndian, uint32(length)); err != nil {
		return err
	}
	if err := binary.Write(writer, binary.BigEndian, frame.Type); err != nil {
		return err
	}
	for _, contentType := range frame.ContentTypes {
		if err := binary.Write(writer, binary.BigEndian, uint32(frameFieldContentType)); err != nil {
			return err
		}
		if err := binary.Write(writer, binary.BigEndian, uint32(len(contentType))); err != nil {
			return err
		}
		if _, err := writer.Write(contentType); err != nil {
			return err
		}
	}
	return writer.Flush()
}

func containsContentType(values [][]byte, wanted []byte) bool {
	for _, value := range values {
		if string(value) == string(wanted) {
			return true
		}
	}
	return false
}
