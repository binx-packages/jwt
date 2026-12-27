// Tokens exchanged with github.com/golang-jwt/jwt and go-jose: see run.sh.
//
//	go run . make 2000 folder    keys, and what Go signs, encrypts and refuses
//	go run . check folder        what BinX wrote
package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	crand "crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
)

// The time every check is made at.
const now = 1_800_000_000

type Key struct {
	Alg     string `json:"alg"`
	Private string `json:"private"` // PEM, or an HMAC secret in base64url
	Public  string `json:"public"`
	Jwk     string `json:"jwk"`
}

// Kind: "token" (golang-jwt), "verdict" (golang-jwt, with rules), "jws",
// "jws-json" and "jwe" (go-jose).
type Line struct {
	Kind  string `json:"kind"`
	Alg   string `json:"alg"`
	Data  string `json:"data"` // the claims, or the payload in base64url
	Text  string `json:"text"`
	Taken bool   `json:"taken"`
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func newKey(alg string) (any, any) {
	switch alg {
	case "HS256", "HS384", "HS512", "dir", "A256GCMKW":
		n := map[string]int{"HS256": 32, "HS384": 48, "HS512": 64}[alg]
		if n == 0 {
			n = 32
		}
		b := make([]byte, n)
		must(crand.Read(b))
		return b, b
	case "ES256", "ES384", "ES512":
		c := map[string]elliptic.Curve{"ES256": elliptic.P256(), "ES384": elliptic.P384(), "ES512": elliptic.P521()}[alg]
		k := must(ecdsa.GenerateKey(c, crand.Reader))
		return k, &k.PublicKey
	case "EdDSA":
		pub, k, err := ed25519.GenerateKey(crand.Reader)
		if err != nil {
			panic(err)
		}
		return k, pub
	}
	k := must(rsa.GenerateKey(crand.Reader, 2048))
	return k, &k.PublicKey
}

func written(alg string, private, public any) Key {
	jwk := string(must(jose.JSONWebKey{Key: private, Algorithm: alg}.MarshalJSON()))
	if b, ok := private.([]byte); ok {
		return Key{alg, base64.RawURLEncoding.EncodeToString(b), "", jwk}
	}
	pri := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: must(x509.MarshalPKCS8PrivateKey(private))})
	pub := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: must(x509.MarshalPKIXPublicKey(public))})
	return Key{alg, string(pri), string(pub), jwk}
}

func read(k Key) (any, any) {
	if k.Public == "" {
		b := must(base64.RawURLEncoding.DecodeString(k.Private))
		return b, b
	}
	pri, _ := pem.Decode([]byte(k.Private))
	pub, _ := pem.Decode([]byte(k.Public))
	return must(x509.ParsePKCS8PrivateKey(pri.Bytes)), must(x509.ParsePKIXPublicKey(pub.Bytes))
}

var words = []string{"Montréal", "Québec", "Laval", "a\"b\\c", "</script>", "\u2028", "日本", "🍁", "", "tab\there", "{}"}

func randomValue(depth int) any {
	switch n := rand.Intn(8); {
	case n == 0:
		return rand.Int63n(1 << 50)
	case n == 1:
		return -rand.Float64() * 1000
	case n == 2:
		return rand.Intn(2) == 0
	case n == 3:
		return nil
	case n == 4 && depth > 0:
		list := []any{}
		for range rand.Intn(5) {
			list = append(list, randomValue(depth-1))
		}
		return list
	case n == 5 && depth > 0:
		m := map[string]any{}
		for i := range rand.Intn(5) {
			m[words[rand.Intn(len(words))]+strconv.Itoa(i)] = randomValue(depth - 1)
		}
		return m
	}
	return words[rand.Intn(len(words))] + strconv.Itoa(rand.Intn(1000))
}

func randomBytes() []byte {
	b := make([]byte, rand.Intn(300))
	must(crand.Read(b))
	return b
}

// Times around the limits, names that fit or don't, and the wrong kinds.
func randomRules() jwt.MapClaims {
	c := jwt.MapClaims{}
	around := func() any {
		switch rand.Intn(40) {
		case 0:
			return "soon"
		case 1:
			return float64(now) + 0.5
		}
		return now + rand.Intn(130) - 65
	}
	if rand.Intn(8) > 0 {
		c["exp"] = around()
		if rand.Intn(2) == 0 {
			c["exp"] = now + rand.Intn(5000)
		}
	}
	if rand.Intn(3) == 0 {
		c["nbf"] = around()
	}
	if rand.Intn(3) == 0 {
		c["iat"] = around()
	}
	if rand.Intn(20) > 0 {
		c["iss"] = []any{"shop", "shop", "shop", "shop", "shop", "shop", "shop", "shop", "Shop", 5}[rand.Intn(10)]
	}
	if rand.Intn(20) > 0 {
		c["aud"] = "montreal"
		if rand.Intn(3) == 0 {
			c["aud"] = []any{[]string{"laval", "montreal"}, []string{"laval"}, "laval", []any{}, 5}[rand.Intn(5)]
		}
	}
	return c
}

func verdict(text, alg string, public any) bool {
	p := jwt.NewParser(
		jwt.WithValidMethods([]string{alg}), jwt.WithExpirationRequired(), jwt.WithLeeway(60*time.Second),
		jwt.WithIssuer("shop"), jwt.WithAudience("montreal"), jwt.WithIssuedAt(),
		jwt.WithTimeFunc(func() time.Time { return time.Unix(now, 0) }), jwt.WithStrictDecoding())
	_, err := p.Parse(text, func(*jwt.Token) (any, error) { return public, nil })
	return err == nil
}

func makeAll(n int, dir string) {
	algs := []string{"HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"}
	keys := []Key{}
	private := map[string]any{}
	public := map[string]any{}
	for _, a := range append(append([]string{}, algs...), "dir", "A256GCMKW", "RSA-OAEP") {
		private[a], public[a] = newKey(a)
		keys = append(keys, written(a, private[a], public[a]))
	}
	must(0, os.WriteFile(filepath.Join(dir, "keys.json"), must(json.Marshal(keys)), 0o600))

	f := must(os.Create(filepath.Join(dir, "go.jsonl")))
	defer f.Close()
	w := bufio.NewWriter(f)
	defer w.Flush()
	out := json.NewEncoder(w)
	for i := range n {
		a := algs[i%len(algs)]
		method := jwt.GetSigningMethod(a)

		c := jwt.MapClaims{"exp": now + 1000, "x": randomValue(4), "y": randomValue(2)}
		text := must(jwt.NewWithClaims(method, c).SignedString(private[a]))
		out.Encode(Line{"token", a, string(must(json.Marshal(c))), text, true})

		c = randomRules()
		text = must(jwt.NewWithClaims(method, c).SignedString(private[a]))
		if rand.Intn(20) == 0 {
			text = text[:len(text)-5] + "AAAAA"
		}
		out.Encode(Line{"verdict", a, string(must(json.Marshal(c))), text, verdict(text, a, public[a])})

		data := randomBytes()
		b64 := base64.RawURLEncoding.EncodeToString(data)
		s := must(jose.NewSigner(jose.SigningKey{Algorithm: jose.SignatureAlgorithm(a), Key: private[a]}, nil))
		jws := must(s.Sign(data))
		out.Encode(Line{"jws", a, b64, must(jws.CompactSerialize()), true})
		out.Encode(Line{"jws-json", a, b64, jws.FullSerialize(), true})

		other := algs[rand.Intn(len(algs))]
		both := must(jose.NewMultiSigner([]jose.SigningKey{
			{Algorithm: jose.SignatureAlgorithm(other), Key: private[other]},
			{Algorithm: jose.SignatureAlgorithm(a), Key: private[a]}}, nil))
		out.Encode(Line{"jws-json", a, b64, must(both.Sign(data)).FullSerialize(), true})

		for _, wrap := range []string{"dir", "A256GCMKW"} {
			e := must(jose.NewEncrypter(jose.A256GCM, jose.Recipient{Algorithm: jose.KeyAlgorithm(wrap), Key: private[wrap]}, nil))
			jwe := must(e.EncryptWithAuthData(data, nil))
			out.Encode(Line{"jwe", wrap, b64, must(jwe.CompactSerialize()), true})
			jwe = must(e.EncryptWithAuthData(data, []byte("beside")))
			out.Encode(Line{"jwe", wrap, b64, jwe.FullSerialize(), true})
		}
	}
}

func check(dir string) {
	var keys []Key
	must(0, json.Unmarshal(must(os.ReadFile(filepath.Join(dir, "keys.json"))), &keys))
	private := map[string]any{}
	public := map[string]any{}
	for _, k := range keys {
		private[k.Alg], public[k.Alg] = read(k)
	}

	counts := map[string]int{}
	in := bufio.NewScanner(must(os.Open(filepath.Join(dir, "binx.jsonl"))))
	in.Buffer(nil, 1<<22)
	for in.Scan() {
		var l Line
		must(0, json.Unmarshal(in.Bytes(), &l))
		fail := func(err any) {
			fmt.Println("not the same:", l.Kind, l.Alg, err, l.Text)
			os.Exit(1)
		}
		if l.Kind == "token" {
			p := jwt.NewParser(jwt.WithValidMethods([]string{l.Alg}), jwt.WithStrictDecoding(), jwt.WithTimeFunc(func() time.Time { return time.Unix(now, 0) }))
			t, err := p.Parse(l.Text, func(*jwt.Token) (any, error) { return public[l.Alg], nil })
			if err != nil {
				fail(err)
			}
			var c map[string]any
			must(0, json.Unmarshal([]byte(l.Data), &c))
			if string(must(json.Marshal(c))) != string(must(json.Marshal(t.Claims))) {
				fail(t.Claims)
			}
		} else if l.Kind == "jwe" && l.Data == "" {
			// go-jose 4.1.4 can't open an empty message, its own included.
			l.Kind = "jwe, empty: skipped"
		} else {
			var got []byte
			var err error
			if l.Kind == "jwe" {
				var e *jose.JSONWebEncryption
				e, err = jose.ParseEncrypted(l.Text, []jose.KeyAlgorithm{jose.KeyAlgorithm(l.Alg), jose.A256GCMKW}, []jose.ContentEncryption{jose.A256GCM})
				if err == nil && len(e.Header.KeyID) == 0 && e.Header.Algorithm == "" {
					_, _, got, err = e.DecryptMulti(private[l.Alg])
				} else if err == nil {
					got, err = e.Decrypt(private[l.Alg])
				}
			} else {
				var s *jose.JSONWebSignature
				all := []jose.SignatureAlgorithm{}
				for _, k := range keys {
					all = append(all, jose.SignatureAlgorithm(k.Alg))
				}
				s, err = jose.ParseSigned(l.Text, all)
				if err == nil {
					_, _, got, err = s.VerifyMulti(public[l.Alg])
				}
			}
			if err != nil {
				fail(err)
			}
			if base64.RawURLEncoding.EncodeToString(got) != l.Data {
				fail("another payload")
			}
		}
		counts[l.Kind]++
	}
	fmt.Println("Go read what BinX wrote:", counts)
}

func main() {
	if os.Args[1] == "make" {
		makeAll(must(strconv.Atoi(os.Args[2])), os.Args[3])
		return
	}
	check(os.Args[2])
}
