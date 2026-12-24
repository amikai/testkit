package modbustest

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"net"
	"time"
)

func Example() {
	srv := NewUnstartedServer(nil)
	srv.Start()
	defer srv.Close()

	regs := Float32Registers(BigEndian, 24.5)
	srv.SetHoldingRegisters(100, regs[:]...)

	conn, err := net.Dial("tcp", srv.Addr)
	if err != nil {
		panic(err)
	}
	defer conn.Close()

	reqWire, err := (Frame{
		Header:   MBAPHeader{TransactionID: 1, UnitID: 1},
		Function: FuncReadHoldingRegisters,
		Data:     []byte{0x00, 0x64, 0x00, 0x02},
	}).MarshalBinary()
	if err != nil {
		panic(err)
	}
	if _, err := conn.Write(reqWire); err != nil {
		panic(err)
	}

	resp, _, err := ReadFrame(conn, MaxPDULength)
	if err != nil {
		panic(err)
	}
	vals, err := UnpackRegisters(resp.Data[1:])
	if err != nil {
		panic(err)
	}
	temp := DecodeFloat32(BigEndian, [2]uint16{vals[0], vals[1]})
	fmt.Printf("tx=%d temp=%.1f\n", resp.Header.TransactionID, temp)
	// Output:
	// tx=1 temp=24.5
}

func ExampleServer_WaitForRequest() {
	srv := NewUnstartedServer(nil)
	srv.Start()
	defer srv.Close()

	conn, err := net.Dial("tcp", srv.Addr)
	if err != nil {
		panic(err)
	}
	defer conn.Close()

	var payload [4]byte
	binary.BigEndian.PutUint16(payload[0:2], 400)
	binary.BigEndian.PutUint16(payload[2:4], 0xCAFE)
	reqWire, _ := (Frame{
		Header:   MBAPHeader{TransactionID: 7, UnitID: 1},
		Function: FuncWriteSingleRegister,
		Data:     payload[:],
	}).MarshalBinary()
	_, _ = conn.Write(reqWire)
	_, _, _ = ReadFrame(conn, MaxPDULength)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	rec, err := srv.WaitForRequest(ctx, func(r RecordedRequest) bool {
		return r.Request.Function == FuncWriteSingleRegister
	})
	if err != nil {
		panic(err)
	}
	fmt.Printf("fn=%s reg=0x%04X\n", rec.Request.Function, srv.HoldingRegisters(400, 1)[0])
	// Output:
	// fn=WriteSingleRegister(0x06) reg=0xCAFE
}

func ExampleNewUnstartedServer_mtls() {
	srv := NewUnstartedServer(nil)
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		ClientAuth: tls.RequireAndVerifyClientCert,
	}
	srv.Start()
	defer srv.Close()
	srv.SetHoldingRegisters(0, 9001)
	srv.SetOnRequest(func(ex *Exchange) {
		if ex.ClientRole() != "Operator" && ex.Request.Function == FuncWriteSingleRegister {
			ex.ReplyException(ExceptionIllegalFunction)
		}
	})

	viewerCfg := srv.ClientTLSConfig()
	viewerCfg.Certificates = []tls.Certificate{srv.IssueClientCertWithRole("hmi-ro", "Viewer")}
	conn, err := tls.Dial("tcp", srv.Addr, viewerCfg)
	if err != nil {
		panic(err)
	}
	defer conn.Close()

	reqWire, _ := (Frame{
		Header:   MBAPHeader{TransactionID: 1, UnitID: 1},
		Function: FuncWriteSingleRegister,
		Data:     []byte{0x00, 0x00, 0x00, 0x01},
	}).MarshalBinary()
	_, _ = conn.Write(reqWire)
	resp, _, err := ReadFrame(conn, MaxPDULength)
	if err != nil {
		panic(err)
	}
	fmt.Printf("exc=%s reg=%d\n", resp.Exception(), srv.HoldingRegisters(0, 1)[0])
	// Output:
	// exc=IllegalFunction(0x01) reg=9001
}
