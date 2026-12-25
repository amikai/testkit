package amqp_test

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amikai/testkit/wiretest"
	amqp "github.com/rabbitmq/amqp091-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Connection.CloseDeadline documents: "Accepts a deadline for waiting the
// server response. ... In the event of an I/O timeout, connection-closed
// listeners are NOT informed."
//
// In fact, when the read deadline expires in reader(), reader() calls
// shutdown(&Error{Code: FrameError, ...}), which sends that error to NotifyClose
// listeners. Worse, if the server keeps sending heartbeats without
// connection.close-ok, heartbeater() resets the socket read deadline on every
// frame and CloseDeadline hangs indefinitely.
func TestAMQP091CloseDeadlineContract(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in rabbitmq/amqp091-go v1.17.0, not reported yet: CloseDeadline notifies NotifyClose on I/O timeout and hangs when heartbeats keep arriving")
	}
	t.Run("timeout_must_not_notify_close", func(t *testing.T) {
		conn, serverConn := dialAMQP(t, 0)
		defer serverConn.Close()
		closeCh := conn.NotifyClose(make(chan *amqp.Error, 1))

		// Server reads connection.close but never sends connection.close-ok.
		go io.Copy(io.Discard, serverConn)

		_ = conn.CloseDeadline(time.Now().Add(50 * time.Millisecond))

		select {
		case err, ok := <-closeCh:
			if ok && err != nil {
				t.Errorf("NotifyClose received error %v on CloseDeadline timeout, want no error", err)
			}
		case <-time.After(200 * time.Millisecond):
		}
	})

	t.Run("heartbeats_must_not_erase_close_deadline", func(t *testing.T) {
		conn, serverConn := dialAMQP(t, 10)
		defer serverConn.Close()

		stopHB := make(chan struct{})
		defer close(stopHB)
		go func() {
			go io.Copy(io.Discard, serverConn)
			hb := []byte{8, 0, 0, 0, 0, 0, 0, 0xCE}
			tk := time.NewTicker(25 * time.Millisecond)
			defer tk.Stop()
			for {
				select {
				case <-stopHB:
					return
				case <-tk.C:
					if _, err := serverConn.Write(hb); err != nil {
						return
					}
				}
			}
		}()

		done := make(chan error, 1)
		go func() { done <- conn.CloseDeadline(time.Now().Add(80 * time.Millisecond)) }()

		select {
		case <-done:
		case <-time.After(500 * time.Millisecond):
			t.Error("CloseDeadline remained blocked past its 80ms deadline because server heartbeats reset the read deadline")
			_ = serverConn.Close()
			<-done
		}
	})
}

// Channel.NotifyPublish documents: "There will be one and only one Confirmation
// Publishing starting with the delivery tag of 1 and progressing sequentially
// until the total number of Publishings have been seen by the server."
// confirms.Multiple loops until c.expecting <= DeliveryTag without capping to
// c.published, so a multiple ack past the published count fabricates
// confirmations for messages that were never published.
func TestAMQP091ConfirmsMultipleBeyondPublished(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in rabbitmq/amqp091-go v1.17.0, not reported yet: confirms.Multiple fabricates confirmations past the number of published messages")
	}
	conn, serverConn := dialAMQP(t, 0)
	defer conn.Close()
	defer serverConn.Close()

	go serveChannelConfirm(serverConn)

	ch, err := conn.Channel()
	require.NoError(t, err)
	require.NoError(t, ch.Confirm(false))
	confirms := ch.NotifyPublish(make(chan amqp.Confirmation, 10))

	require.NoError(t, ch.Publish("", "q", false, false, amqp.Publishing{Body: []byte("m1")}))

	// Wait briefly for the server's basic.ack(deliveryTag=5, multiple=true) to be processed.
	c1 := <-confirms
	assert.Equal(t, uint64(1), c1.DeliveryTag)

	select {
	case extra := <-confirms:
		t.Errorf("received fabricated confirmation for unpublished DeliveryTag %d after publishing only 1 message", extra.DeliveryTag)
	case <-time.After(150 * time.Millisecond):
	}
}

// Connection.sendUnflushed documents: "It is otherwise equivalent to send(),
// and we provide a separate flush() function to explicitly flush the buffer
// after all Frames are written." Unlike send(), flush() does not shut down the
// connection on a transport write error, leaving IsClosed()==false and
// NotifyClose silent while bufio.Writer permanently sticks the error.
func TestAMQP091FlushWriteErrorClosesConnection(t *testing.T) {
	if os.Getenv("TESTKIT_UPSTREAM_BUGS") == "" {
		t.Skip("upstream bug in rabbitmq/amqp091-go v1.17.0, not reported yet: flush write failure during Publish leaves Connection open and silent on NotifyClose")
	}
	serverConn, rawClient := wiretest.NewPipePair()

	var failWrites atomic.Bool
	clientConn := &faultWriteConn{Conn: rawClient, failWrites: &failWrites}

	go serveAMQPHandshake(serverConn, 0)
	conn, err := amqp.Open(clientConn, amqp.Config{
		Heartbeat: 0,
		SASL:      []amqp.Authentication{&amqp.PlainAuth{Username: "guest", Password: "guest"}},
	})
	require.NoError(t, err)
	defer conn.Close()
	defer serverConn.Close()

	go serveChannelOpenOnly(serverConn)
	ch, err := conn.Channel()
	require.NoError(t, err)
	closeCh := conn.NotifyClose(make(chan *amqp.Error, 1))

	// Break writes while reads stay open; Publish's small payload hits Write only inside flush().
	failWrites.Store(true)
	err = ch.Publish("", "q", false, false, amqp.Publishing{Body: []byte("small")})
	require.Error(t, err)

	select {
	case <-closeCh:
	case <-time.After(200 * time.Millisecond):
		t.Errorf("connection stayed open (IsClosed=%v) and NotifyClose never fired after flush write error", conn.IsClosed())
	}
}

type faultWriteConn struct {
	net.Conn
	failWrites *atomic.Bool
}

func (c *faultWriteConn) Write(p []byte) (int, error) {
	if c.failWrites.Load() {
		return 0, errors.New("injected write error")
	}
	return c.Conn.Write(p)
}

func dialAMQP(t *testing.T, heartbeat uint16) (*amqp.Connection, net.Conn) {
	t.Helper()
	serverConn, clientConn := wiretest.NewPipePair()
	go serveAMQPHandshake(serverConn, heartbeat)
	conn, err := amqp.Open(clientConn, amqp.Config{
		Heartbeat: time.Duration(heartbeat) * time.Second,
		SASL:      []amqp.Authentication{&amqp.PlainAuth{Username: "guest", Password: "guest"}},
	})
	require.NoError(t, err)
	return conn, serverConn
}

func serveAMQPHandshake(c net.Conn, heartbeat uint16) {
	// Read 8-byte AMQP protocol header.
	var hdr [8]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return
	}
	// connection.start (class 10, method 10)
	var start []byte
	start = append(start, 0, 9) // version 0.9
	start = binary.BigEndian.AppendUint32(start, 0)
	start = appendLongStr(start, "PLAIN")
	start = appendLongStr(start, "en_US")
	writeMethodFrame(c, 0, 10, 10, start)

	// Read connection.start-ok
	if _, _, err := readAMQPFrame(c); err != nil {
		return
	}
	// connection.tune (class 10, method 30)
	var tune [8]byte
	binary.BigEndian.PutUint16(tune[0:2], 2047)
	binary.BigEndian.PutUint32(tune[2:6], 131072)
	binary.BigEndian.PutUint16(tune[6:8], heartbeat)
	writeMethodFrame(c, 0, 10, 30, tune[:])

	// Read connection.tune-ok and connection.open
	if _, _, err := readAMQPFrame(c); err != nil {
		return
	}
	if _, _, err := readAMQPFrame(c); err != nil {
		return
	}
	// connection.open-ok (class 10, method 41)
	writeMethodFrame(c, 0, 10, 41, []byte{0})
}

func serveChannelOpenOnly(c net.Conn) {
	for {
		ft, ch, payload, err := readAMQPFrameFull(c)
		if err != nil {
			return
		}
		if ft == 1 && len(payload) >= 4 {
			classID := binary.BigEndian.Uint16(payload[0:2])
			methodID := binary.BigEndian.Uint16(payload[2:4])
			if classID == 20 && methodID == 10 { // channel.open
				writeMethodFrame(c, ch, 20, 11, []byte{0, 0, 0, 0})
				return
			}
		}
	}
}

func serveChannelConfirm(c net.Conn) {
	for {
		ft, ch, payload, err := readAMQPFrameFull(c)
		if err != nil {
			return
		}
		if ft == 1 && len(payload) >= 4 {
			classID := binary.BigEndian.Uint16(payload[0:2])
			methodID := binary.BigEndian.Uint16(payload[2:4])
			switch {
			case classID == 20 && methodID == 10: // channel.open -> channel.open-ok
				writeMethodFrame(c, ch, 20, 11, []byte{0, 0, 0, 0})
			case classID == 85 && methodID == 10: // confirm.select -> confirm.select-ok
				writeMethodFrame(c, ch, 85, 11, nil)
			case classID == 60 && methodID == 40: // basic.publish: drain header + body, then ack tag=5 multiple=true
				_, _, _, _ = readAMQPFrameFull(c) // content header
				_, _, _, _ = readAMQPFrameFull(c) // content body
				var ack [9]byte
				binary.BigEndian.PutUint64(ack[0:8], 5)
				ack[8] = 1 // multiple=true
				writeMethodFrame(c, ch, 60, 80, ack[:])
			}
		}
	}
}

func appendLongStr(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

func writeMethodFrame(w io.Writer, channel, classID, methodID uint16, args []byte) {
	payload := make([]byte, 4+len(args))
	binary.BigEndian.PutUint16(payload[0:2], classID)
	binary.BigEndian.PutUint16(payload[2:4], methodID)
	copy(payload[4:], args)

	frame := make([]byte, 7+len(payload)+1)
	frame[0] = 1 // method frame
	binary.BigEndian.PutUint16(frame[1:3], channel)
	binary.BigEndian.PutUint32(frame[3:7], uint32(len(payload)))
	copy(frame[7:], payload)
	frame[len(frame)-1] = 0xCE
	_, _ = w.Write(frame)
}

func readAMQPFrame(r io.Reader) (byte, []byte, error) {
	ft, _, p, err := readAMQPFrameFull(r)
	return ft, p, err
}

func readAMQPFrameFull(r io.Reader) (byte, uint16, []byte, error) {
	var hdr [7]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, 0, nil, err
	}
	ft := hdr[0]
	ch := binary.BigEndian.Uint16(hdr[1:3])
	size := binary.BigEndian.Uint32(hdr[3:7])
	buf := make([]byte, size+1)
	if _, err := io.ReadFull(r, buf); err != nil {
		return 0, 0, nil, err
	}
	return ft, ch, buf[:size], nil
}
