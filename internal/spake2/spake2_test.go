package spake2

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// All four vectors of RFC 9382, Appendix B.
func TestRFC9382Vectors(t *testing.T) {
	for _, v := range []struct{ a, b, w, x, pA, y, pB, k, ke, confA, confB string }{
		{"server", "client",
			"2ee57912099d31560b3a44b1184b9b4866e904c49d12ac5042c97dca461b1a5f",
			"43dd0fd7215bdcb482879fca3220c6a968e66d70b1356cac18bb26c84a78d729",
			"04a56fa807caaa53a4d28dbb9853b9815c61a411118a6fe516a8798434751470f9010153ac33d0d5f2047ffdb1a3e42c9b4e6be662766e1eeb4116988ede5f912c",
			"dcb60106f276b02606d8ef0a328c02e4b629f84f89786af5befb0bc75b6e66be",
			"0406557e482bd03097ad0cbaa5df82115460d951e3451962f1eaf4367a420676d09857ccbc522686c83d1852abfa8ed6e4a1155cf8f1543ceca528afb591a1e0b7",
			"0412af7e89717850671913e6b469ace67bd90a4df8ce45c2af19010175e37eed69f75897996d539356e2fa6a406d528501f907e04d97515fbe83db277b715d3325",
			"0e0672dc86f8e45565d338b0540abe69",
			"58ad4aa88e0b60d5061eb6b5dd93e80d9c4f00d127c65b3b35b1b5281fee38f0",
			"d3e2e547f1ae04f2dbdbf0fc4b79f8ecff2dff314b5d32fe9fcef2fb26dc459b"},
		{"", "client",
			"0548d8729f730589e579b0475a582c1608138ddf7054b73b5381c7e883e2efae",
			"403abbe3b1b4b9ba17e3032849759d723939a27a27b9d921c500edde18ed654b",
			"04a897b769e681c62ac1c2357319a3d363f610839c4477720d24cbe32f5fd85f44fb92ba966578c1b712be6962498834078262caa5b441ecfa9d4a9485720e918a",
			"903023b6598908936ea7c929bd761af6039577a9c3f9581064187c3049d87065",
			"04e0f816fd1c35e22065d5556215c097e799390d16661c386e0ecc84593974a61b881a8c82327687d0501862970c64565560cb5671f696048050ca66ca5f8cc7fc",
			"048f83ec9f6e4f87cc6f9dc740bdc2769725f923364f01c84148c049a39a735ebda82eac03e00112fd6a5710682767cff5361f7e819e53d8d3c3a2922e0d837aa6",
			"642f05c473c2cd79909f9a841e2f30a7",
			"47d29e6666af1b7dd450d571233085d7a9866e4d49d2645e2df975489521232b",
			"3313c5cefc361d27fb16847a91c2a73b766ffa90a4839122a9b70a2f6bd1d6df"},
		{"server", "",
			"626e0cdc7b14c9db3e52a0b1b3a768c98e37852d5db30febe0497b14eae8c254",
			"07adb3db6bc623d3399726bfdbfd3d15a58ea776ab8a308b00392621291f9633",
			"04f88fb71c99bfffaea370966b7eb99cd4be0ff1a7d335caac4211c4afd855e2e15a873b298503ad8ba1d9cbb9a392d2ba309b48bfd7879aefd0f2cea6009763b0",
			"b6a4fc8dbb629d4ba51d6f91ed1532cf87adec98f25dd153a75accafafedec16",
			"040c269d6be017dccb15182ac6bfcd9e2a14de019dd587eaf4bdfd353f031101e7cca177f8eb362a6e83e7d5e729c0732e1b528879c086f39ba0f31a9661bd34db",
			"0445ee233b8ecb51ebd6e7da3f307e88a1616bae2166121221fdc0dadb986afaf3ec8a988dc9c626fa3b99f58a7ca7c9b844bb3e8dd9554aafc5b53813504c1cbe",
			"005184ff460da2ce59062c87733c299c",
			"bc9f9bbe99f26d0b2260e6456e05a86196a3307ec6663a18bf6ac825736533b2",
			"c2370e1bf813b086dff0d834e74425a06e6390f48f5411900276dcccc5a297ec"},
		{"", "",
			"7bf46c454b4c1b25799527d896508afd5fc62ef4ec59db1efb49113063d70cca",
			"8cef65df64bb2d0f83540c53632de911b5b24b3eab6cc74a97609fd659e95473",
			"04a65b367a3f613cf9f0654b1b28a1e3a8a40387956c8ba6063e8658563890f46ca1ef6a676598889fc28de2950ab8120b79a5ef1ea4c9f44bc98f585634b46d66",
			"d7a66f64074a84652d8d623a92e20c9675c61cb5b4f6a0063e4648a2fdc02d53",
			"04589f13218822710d98d8b2123a079041052d9941b9cf88c6617ddb2fcc0494662eea8ba6b64692dc318250030c6af045cb738bc81ba35b043c3dcb46adf6f58d",
			"041a3c03d51b452537ca2a1fea6110353c6d5ed483c4f0f86f4492ca3f378d40a994b4477f93c64d928edbbcd3e85a7c709b7ea73ee97986ce3d1438e135543772",
			"fc6374762ba5cf11f4b2caa08b2cd1b9",
			"dfb4db8d48ae5a675963ea5e6c19d98d4ea028d8e898dad96ea19a80ade95dca",
			"d0f0609d1613138d354f7e95f19fb556bf52d751947241e8c7118df5ef0ae175"},
	} {
		a := start(true, unhex(t, v.w), unhex(t, v.x), v.a, v.b, nil)
		b := start(false, unhex(t, v.w), unhex(t, v.y), v.a, v.b, nil)
		eq := func(what string, got []byte, want string) {
			t.Helper()
			if !bytes.Equal(got, unhex(t, want)) {
				t.Errorf("A=%q B=%q %s = %x, want %s", v.a, v.b, what, got, want)
			}
		}
		eq("pA", a.Message(), v.pA)
		eq("pB", b.Message(), v.pB)
		k, _, err := a.transcript(b.Message())
		if err != nil {
			t.Fatal(err)
		}
		eq("K", k, v.k)
		ka, err := a.Finish(b.Message())
		if err != nil {
			t.Fatal(err)
		}
		kb, err := b.Finish(a.Message())
		if err != nil {
			t.Fatal(err)
		}
		eq("Ke at A", ka.Shared, v.ke)
		eq("Ke at B", kb.Shared, v.ke)
		eq("confirmation of A", ka.Confirmation(), v.confA)
		eq("confirmation of B", kb.Confirmation(), v.confB)
		if ka.Verify(kb.Confirmation()) != nil || kb.Verify(ka.Confirmation()) != nil {
			t.Error("confirmations refused")
		}
	}
}

func run(t *testing.T, codeA, codeB, aadB string) (*Keys, *Keys) {
	t.Helper()
	a, err := New(true, codeA, "A", "B", []byte("v1"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := New(false, codeB, "A", "B", []byte(aadB))
	if err != nil {
		t.Fatal(err)
	}
	ka, err := a.Finish(b.Message())
	if err != nil {
		t.Fatal(err)
	}
	kb, err := b.Finish(a.Message())
	if err != nil {
		t.Fatal(err)
	}
	return ka, kb
}

func TestDifferentInputsFail(t *testing.T) {
	if a, b := run(t, "123456", "123456", "v1"); a.Verify(b.Confirmation()) != nil {
		t.Fatal("same code refused")
	}
	if a, b := run(t, "123456", "123457", "v1"); a.Verify(b.Confirmation()) == nil ||
		b.Verify(a.Confirmation()) == nil || bytes.Equal(a.Shared, b.Shared) {
		t.Fatal("wrong code accepted")
	}
	if a, b := run(t, "123456", "123456", "v0"); a.Verify(b.Confirmation()) == nil {
		t.Fatal("different protocol version accepted")
	}
}

// Points that are off the curve, the point at infinity and other encodings are
// refused: they are the classic way to leak a secret scalar.
func TestBadPoints(t *testing.T) {
	a, _ := New(true, "1", "A", "B", nil)
	good := append([]byte(nil), a.Message()...)
	off := append([]byte(nil), good...)
	off[64] ^= 1
	big := bytes.Repeat([]byte{0xff}, 65)
	big[0] = 4
	zero := make([]byte, 65)
	zero[0] = 4
	for name, p := range map[string][]byte{
		"empty": nil, "infinity": {0}, "off curve": off, "too large": big,
		"zero": zero, "compressed": append([]byte{2}, good[1:33]...), "long": append(good, 0),
	} {
		if _, err := a.Finish(p); err == nil {
			t.Errorf("%s point accepted", name)
		}
	}
	// The peer cancels our mask so that the shared point is infinity.
	mask := pointN.mul(a.w).bytes()
	if _, err := a.Finish(mask); err == nil {
		t.Error("identity as shared point accepted")
	}
}
