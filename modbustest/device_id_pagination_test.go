package modbustest

import (
	"net"
	"testing"
)

func TestReadDeviceIdentification256ObjectsPagination(t *testing.T) {
	t.Parallel()
	srv := NewUnstartedServer(t)
	srv.MaxPDULength = 600
	objs := make(map[uint8]string, 256)
	for i := range 256 {
		objs[uint8(i)] = ""
	}
	srv.SetDeviceIdentification(objs)
	srv.Start()

	conn, err := net.Dial("tcp", srv.Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	sendDevID := func(txID uint16, objID uint8) Frame {
		t.Helper()
		req := Frame{
			Header:   MBAPHeader{TransactionID: txID, UnitID: 1},
			Function: FuncEncapsulatedInterface,
			Data:     []byte{MEIReadDeviceID, ReadDevIDExtended, objID},
		}
		raw, err := req.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write(raw); err != nil {
			t.Fatal(err)
		}
		resp, _, err := ReadFrame(conn, 600)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	page1 := sendDevID(1, 0x00)
	if page1.IsException() || len(page1.Data) != 6+255*2 {
		t.Fatalf("page1 len=%d exc=%v, want %d", len(page1.Data), page1.Exception(), 6+255*2)
	}
	if page1.Data[3] != 0xFF || page1.Data[4] != 0xFF || page1.Data[5] != 255 {
		t.Fatalf("page1 header = [More=0x%02X Next=0x%02X Count=%d], want [0xFF 0xFF 255]",
			page1.Data[3], page1.Data[4], page1.Data[5])
	}

	page2 := sendDevID(2, page1.Data[4])
	if page2.IsException() || len(page2.Data) != 6+2 {
		t.Fatalf("page2 len=%d exc=%v, want 8", len(page2.Data), page2.Exception())
	}
	if page2.Data[3] != 0x00 || page2.Data[4] != 0x00 || page2.Data[5] != 1 || page2.Data[6] != 0xFF {
		t.Fatalf("page2 data = %x, want final object 0xFF with Count=1", page2.Data)
	}
}
