package wgbridge

import "testing"

func TestExtractReserved(t *testing.T) {
	in := "private_key=aa\nlisten_port=0\nreserved=12,34,56\npublic_key=bb\n"
	out, r, ok := extractReserved(in)
	if !ok {
		t.Fatalf("未识别 reserved")
	}
	if r != [3]byte{12, 34, 56} {
		t.Fatalf("值不对: %v", r)
	}
	if want := "private_key=aa\nlisten_port=0\npublic_key=bb\n"; out != want {
		t.Fatalf("剥离后不对:\n%q", out)
	}
}

func TestExtractReservedAbsent(t *testing.T) {
	in := "private_key=aa\nlisten_port=0\n"
	out, _, ok := extractReserved(in)
	if ok || out != in {
		t.Fatalf("无 reserved 时不应改动")
	}
}
